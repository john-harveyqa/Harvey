// M8 (mutation testing / test intent) — shapes StrykerJS's JSON reporter output
// (mutation-testing-elements schema: https://github.com/stryker-mutator/mutation-testing-elements)
// into the summary shape §3b of the audit report needs: mutation score overall + per module,
// and a ranked surviving-mutant list. Pure transforms only; src/cli/mutation-scan.ts does the
// process invocation and file I/O.
//
// Score formula mirrors Stryker's own published metric (mutation-testing-elements/packages/
// metrics/src/calculateMetrics.ts — MEASURED 2026-07-25; this comment previously claimed the
// mirror while diverging on RuntimeError, corrected by #1076): a mutant is "valid" unless its
// status is Ignored or Pending (never actually run), or CompileError or RuntimeError (ran, but its
// outcome reflects a build/runtime failure rather than test quality — upstream excludes both from
// scoring the same way). score = detected / valid, where detected = Killed + Timeout. NoCoverage
// and Survived count against the score — each is a mutant the suite had the opportunity to kill
// and did not.

import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { readBytesInside } from "./fs-walk.js";
import { checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { redactedPath } from "./scan/evidence-label.js";
import { ROW_PATHS_NAMED } from "./quality-scan.js";
import type { SourceInventoryGap } from "./source-inventory.js";
import { heldCredentials, hideDottedPasswdThrough, isOrdinaryHeld, redactSecrets, redactSecretsWithoutQuotedValues, safeNativeDiagnostic } from "./secret-redact.js";
import { FORMER_REMOVED_BY_LINE, heldRedactor, HOLDS_CONTROL, leavesOutLink, NODE_PARTLY_REMOVED, NOTHING_REMOVED, type PartOfLine, redactTerminalText, REMOVED_BY_LINE, stripTerminalControls, withControls, withFormerRemoval } from "./terminal-controls.js";
import { childOutputText, clientPathText, joinedExcerpt } from "./terminal-text.js";
import ts from "typescript";
import type { Finding, TestQuality, TestQualityRow } from "./findings.js";
import { assertCommandExecutionReceipt, commandReceiptSucceeded, type CommandExecutionReceipt } from "./producer-execution-receipt.js";

export type MutantStatus =
  | "Killed"
  | "Survived"
  | "NoCoverage"
  | "Timeout"
  | "CompileError"
  | "RuntimeError"
  | "Ignored"
  | "Pending";

// #1076: RuntimeError added — MEASURED 2026-07-25 against upstream's calculateMetrics.ts, which
// puts RuntimeError in totalInvalid alongside CompileError (both excluded from the valid/scored
// set); Harvey previously counted a RuntimeError mutant as valid-but-undetected, silently pulling
// the score down whenever one occurred (runtimeErrors was 0 in the one real capture measured, so
// this has never actually bitten a real report — but the header comment claimed the mirror while
// the code diverged).
// #1356: this set is the ONE definition of "valid" — the score, the summary's `valid` count, the
// receipt-policy threshold check and the corpus reader's reconstruction of a retained artifact
// all derive from it. A second spelling (`totalMutants - ignored - compileErrors`) scored a
// report with one Killed, one RuntimeError and one Pending mutant as 100% over a denominator of
// 3, and the corpus consumer then rejected a correct 1/1 baseline as `got 1/3 (100%)`.
type NotValidStatus = "Ignored" | "CompileError" | "Pending" | "RuntimeError";
const NOT_VALID: ReadonlySet<MutantStatus> = new Set<NotValidStatus>(["Ignored", "CompileError", "Pending", "RuntimeError"]);
const DETECTED: ReadonlySet<MutantStatus> = new Set(["Killed", "Timeout"]);
const SURVIVING: ReadonlySet<MutantStatus> = new Set(["Survived", "NoCoverage"]);

function validMutants(mutants: readonly StrykerMutant[]): StrykerMutant[] {
  return mutants.filter((m) => !NOT_VALID.has(m.status));
}

export interface StrykerMutant {
  id: string;
  mutatorName: string;
  status: MutantStatus;
  replacement?: string;
  statusReason?: string;
  location: { start: { line: number; column: number }; end: { line: number; column: number } };
  coveredBy?: string[];
  killedBy?: string[];
  /** Number of tests the runner completed while this mutant was active. Stryker 9.6.1 emits
   * this for executed mutants. A `Survived` result is not test evidence unless this is positive. */
  testsCompleted?: number;
  // #1100: MEASURED against a real `npx stryker run` capture (targets/calibration/test-quality,
  // Stryker 9.6.1) — upstream's mutation-testing-report-schema.json describes it as "loaded once
  // during initialization" (a module-level mutant Stryker can only run once for the whole suite,
  // not per covering test). A live probe (a top-level `const LIMIT = 10 * 2`) confirmed the real
  // shape: coveredBy is empty ([]) on a static mutant even when it still gets killed — perTest
  // coverage tracking cannot attribute it to any one test, so it is weaker evidence than an
  // ordinary per-test mutant regardless of its final status.
  static?: boolean;
}

// #1100: upstream's TestFileDefinitionDictionary (mutation-testing-report-schema.json's `testFiles`,
// MEASURED against the same live capture) — resolves the opaque test ids coveredBy/killedBy already
// carry into a file path + test name, so a vacuous-test detector can join on them. Not exported
// (same rule as the other not-exported shapes in this file): nothing outside needs to name it —
// callers get it as StrykerTestFile.tests' element type, or vacuousTestFiles' inferred return.
interface StrykerTestDefinition {
  id: string;
  name: string;
}

export interface StrykerTestFile {
  source?: string;
  tests: StrykerTestDefinition[];
}

export interface StrykerFileReport {
  language?: string;
  mutants: StrykerMutant[];
}

export interface StrykerReport {
  schemaVersion?: string;
  framework?: { name?: string; version?: string };
  thresholds?: { high: number; low: number };
  files: Record<string, StrykerFileReport>;
  // #1076: "Free-format object that represents the configuration used to run mutation testing"
  // (mutation-testing-report-schema.json, MEASURED 2026-07-25) — the EFFECTIVE config, including
  // its resolved `mutate` globs, sits in the JSON report already loaded. verifyMutationScope's
  // caller (src/cli/mutation-scan.ts) reads config.mutate as the primary scope source, so a target
  // using a non-JSON stryker.conf.mjs/.js (previously "not statically readable") is no longer
  // scope-blind.
  config?: Record<string, unknown>;
  // #1100: keyed by test file path — see StrykerTestFile above.
  testFiles?: Record<string, StrykerTestFile>;
}

/** A break-threshold result is completed execution; parent interruption never is. */
export function mutationCommandFailureReason(value: unknown, report?: StrykerReport): string | undefined {
  try { assertCommandExecutionReceipt(value); }
  catch (error) { return `Mutation command receipt is invalid: ${(error as Error).message}; no mutation score is certified`; }
  if (commandReceiptSucceeded(value)) return undefined;
  const { outcome } = value;
  // Stryker's mutation-test-report-helper sets exit 1 when the final score is below
  // config.thresholds.break. Require that report evidence instead of guessing that any
  // nonzero command with a JSON file must have completed mutation testing.
  if (outcome.state === "exited" && outcome.exitCode === 1 && value.artifactFailures.length === 0 && report?.files) {
    const threshold = (report.config?.thresholds as { break?: unknown } | undefined)?.break;
    const mutants = Object.values(report.files).flatMap(file => file.mutants);
    const valid = validMutants(mutants);
    const detected = valid.filter(mutant => DETECTED.has(mutant.status)).length;
    if (typeof threshold === "number" && Number.isFinite(threshold) && threshold >= 0 && threshold <= 100
      && valid.length > 0 && !mutants.some(mutant => mutant.status === "Pending") && 100 * detected / valid.length < threshold) return undefined;
  }
  const details = [
    `state ${outcome.state}`, `exit ${outcome.exitCode ?? "null"}`,
    ...(outcome.observedExitCode === undefined ? [] : [`observed exit ${outcome.observedExitCode}`]),
    `signal ${outcome.signal ?? "null"}`, ...(outcome.errorCode ? [`error ${outcome.errorCode}`] : []),
    ...value.artifactFailures.map(artifact => `${artifact.role} ${artifact.reason}: ${artifact.path}`),
  ];
  return `Mutation command did not complete an accepted execution (${details.join(", ")}); retained artifacts are diagnostic evidence, no mutation score is certified`;
}

/** Reject contradictory retained artifacts at every scoring/import boundary, including older runs. */
export function mutationExecutionFailureReason(artifact: unknown): string | undefined {
  if (!artifact || typeof artifact !== "object") return undefined;
  const run = artifact as { executionReceipt?: unknown; rawReport?: StrykerReport; workspaces?: { id: string; state: string; receipts?: unknown[]; artifact?: unknown }[] };
  if ("executionReceipt" in run && run.executionReceipt !== undefined) {
    const reason = mutationCommandFailureReason(run.executionReceipt, run.rawReport);
    if (reason) return reason;
  }
  for (const workspace of run.workspaces ?? []) {
    // Failed workspaces are already excluded from a new aggregate's score. Inspect the
    // workspaces it claims to have scored so healthy siblings keep their measured rows.
    if (!["complete", "bounded"].includes(workspace.state)) continue;
    for (const receipt of workspace.receipts ?? []) {
      const reason = mutationCommandFailureReason(receipt);
      if (reason) return `${projectWorkspaceId(workspace.id)}: ${reason}`;
    }
    const reason = mutationExecutionFailureReason(workspace.artifact);
    if (reason) return `${projectWorkspaceId(workspace.id)}: ${reason}`;
  }
  return undefined;
}

export interface NativeMutationComparison {
  command: string[];
  selectedTests: string[];
  exitCode: number | null;
  signal: string | null;
  completedTests: number;
  suiteErrors: string[];
  stdoutSha256: string;
  stderrSha256: string;
  receipt?: CommandExecutionReceipt;
}

export interface MutationRunnerValidityIssue {
  file: string;
  mutantId: string;
  reportedStatus: "Survived";
  effectiveStatus: "RuntimeError";
  testsCompleted: number | null;
  suiteErrors: string[];
  reason: string;
  nativeComparison?: NativeMutationComparison;
}

export interface MutationRunnerValidity {
  schemaVersion: 1;
  status: "valid" | "uncheckable";
  completedTestEvidence: {
    killed: number;
    survived: number;
    zeroCompletedSurvivors: number;
    missingCompletedCountSurvivors: number;
  };
  issues: MutationRunnerValidityIssue[];
}

/** Carry the effective runner limitation wherever the mutation measurement is consumed. */
export function mutationRunnerValidityReason(artifact: unknown): string | undefined {
  if (!artifact || typeof artifact !== "object") return undefined;
  const validity = (artifact as { runnerValidity?: MutationRunnerValidity }).runnerValidity;
  if (validity?.status !== "uncheckable") return undefined;
  const reasons = [...new Set(validity.issues.map((issue) => issue.reason))];
  return `Mutation runner results are uncheckable for ${validity.issues.length} mutant(s): ${reasons.join(" ")} [MEASURED from completed-test evidence; falsifier: repair suite loading and rerun the affected mutants with positive completed-test counts].`;
}

interface MutationStability {
  schemaVersion: 1;
  status: "not-assessed" | "stable" | "unstable";
  reason: string;
  invocationIds: string[];
  comparedMutants: number;
  changes: { file: string; mutantId: string; previous: MutantStatus | null; current: MutantStatus | null }[];
}

/** Compare the full mutant population only after source, selection and tool identities match. */
export function compareMutationRuns(current: { rawReport: StrykerReport; executionReceipt?: CommandExecutionReceipt }, previous?: { rawReport: StrykerReport; executionReceipt?: CommandExecutionReceipt }): MutationStability {
  if (!previous) return { schemaVersion: 1, status: "not-assessed", reason: "Mutation status stability was not assessed: no prior bound invocation was supplied. Falsifier: rerun the same source and selection with --compare-run <retained M8 artifact>.", invocationIds: current.executionReceipt ? [current.executionReceipt.invocationId] : [], comparedMutants: 0, changes: [] };
  for (const run of [current, previous]) {
    assertCommandExecutionReceipt(run.executionReceipt);
    const executionReason = mutationCommandFailureReason(run.executionReceipt, run.rawReport);
    if (executionReason) throw new Error(executionReason);
    if (!run.executionReceipt.comparisonIdentity || !run.rawReport?.files) throw new Error("Mutation comparison requires complete original command, report and comparison identities");
  }
  const receipt = current.executionReceipt!, prior = previous.executionReceipt!;
  if (receipt.invocationId === prior.invocationId) throw new Error("Mutation comparison requires two distinct command invocations");
  for (const key of ["sourceSha256", "selectionSha256", "toolchainSha256"] as const) if (receipt.comparisonIdentity![key] !== prior.comparisonIdentity![key]) throw new Error(`Mutation comparison ${key} mismatch; source, selection and tools must match exactly`);
  const population = (report: StrykerReport) => {
    const effective = validateMutationRunnerReport(report).report;
    const entries = Object.entries(effective.files).flatMap(([file, entry]) => entry.mutants.map((mutant) => [JSON.stringify([file, mutant.location, mutant.mutatorName, mutant.replacement ?? null]), { file, mutantId: mutant.id, status: mutant.status }] as const));
    const unique = new Map(entries);
    if (unique.size !== entries.length || unique.size === 0) throw new Error("Mutation comparison needs a nonempty, unambiguous mutant population");
    return unique;
  };
  const currentPopulation = population(current.rawReport), previousPopulation = population(previous.rawReport);
  const keys = [...new Set([...currentPopulation.keys(), ...previousPopulation.keys()])].sort();
  const changes = keys.flatMap((key) => {
    const currentMutant = currentPopulation.get(key), previousMutant = previousPopulation.get(key);
    return currentMutant?.status === previousMutant?.status ? [] : [{ file: (currentMutant ?? previousMutant)!.file, mutantId: (currentMutant ?? previousMutant)!.mutantId, previous: previousMutant?.status ?? null, current: currentMutant?.status ?? null }];
  });
  return { schemaVersion: 1, status: changes.length ? "unstable" : "stable", reason: changes.length ? `Mutation status is unstable: ${changes.length} of ${keys.length} mutant outcomes changed across two bound invocations. Affected mutants: ${changes.map((change) => `${projectPath(change.file)}#${change.mutantId} ${change.previous ?? "absent"}→${change.current ?? "absent"}`).join("; ")}. Repeat these mutants under the same timeout policy before treating their score as settled.` : `All ${keys.length} mutant outcomes matched across these two bound invocations; this comparison does not establish future stability.`, invocationIds: [prior.invocationId, receipt.invocationId], comparedMutants: keys.length, changes };
}

/**
 * Stryker 9.6.1's Vitest adapter can return `Complete` after a suite-load failure collected no
 * tests. Core then records a static mutant as `Survived` with `testsCompleted: 0`. Keep the raw
 * report untouched for provenance, but score a cloned effective report where a survivor without
 * positive completed-test evidence is an explicit RuntimeError (uncheckable), never test quality.
 */
export function validateMutationRunnerReport(
  report: StrykerReport,
  /** By `<file>\0<mutant id>`. A live run gives each such survivor its comparison, or why there is none (260-R2-1); a replayed report has neither. */
  nativeComparisons: ReadonlyMap<string, NativeMutationComparison | { declined: string }> = new Map(),
): { report: StrykerReport; validity: MutationRunnerValidity } {
  const effective = structuredClone(report);
  const issues: MutationRunnerValidityIssue[] = [];
  let killed = 0;
  let survived = 0;
  let zeroCompletedSurvivors = 0;
  let missingCompletedCountSurvivors = 0;

  for (const [file, fileReport] of Object.entries(effective.files)) {
    for (const mutant of fileReport.mutants) {
      if (mutant.status === "Killed") killed++;
      if (mutant.status !== "Survived") continue;
      const completed = mutant.testsCompleted;
      if (Number.isSafeInteger(completed) && Number(completed) > 0) {
        survived++;
        continue;
      }
      if (completed === 0) zeroCompletedSurvivors++;
      else missingCompletedCountSurvivors++;
      const bound = nativeComparisons.get(`${file}\0${mutant.id}`);
      const nativeComparison = bound && !("declined" in bound) ? bound : undefined;
      const suiteErrors = nativeComparison?.suiteErrors ?? [];
      const count = completed === undefined ? "no completed-test count" : `${completed} completed tests`;
      const comparison = nativeComparison
        ? ` Native ${nativeComparison.command[0]} exited ${nativeComparison.exitCode ?? nativeComparison.signal ?? "without status"} after ${nativeComparison.completedTests} completed tests${suiteErrors.length ? `: ${suiteErrors.join(" | ")}` : "."}`
        : bound && "declined" in bound
          ? ` It was not compared under native Vitest: ${bound.declined.replace(/\.?\s*$/, ".")}`
          : " No native comparison was bound to this replayed report.";
      const reason = `Runner reported Survived with ${count}; the result is uncheckable because survival requires at least one completed test.${comparison}`;
      mutant.status = "RuntimeError";
      mutant.statusReason = reason;
      issues.push({
        file,
        mutantId: mutant.id,
        reportedStatus: "Survived",
        effectiveStatus: "RuntimeError",
        testsCompleted: completed ?? null,
        suiteErrors,
        reason,
        ...(nativeComparison ? { nativeComparison } : {}),
      });
    }
  }

  return {
    report: effective,
    validity: {
      schemaVersion: 1,
      status: issues.length ? "uncheckable" : "valid",
      completedTestEvidence: { killed, survived, zeroCompletedSurvivors, missingCompletedCountSurvivors },
      issues,
    },
  };
}

/** Apply one Stryker report replacement to the exact one-based source range it names. */
export function applyReportedMutation(source: string, mutant: StrykerMutant): string {
  if (mutant.replacement === undefined) throw new Error(`mutant ${mutant.id} has no replacement`);
  const lines = source.split("\n");
  const { start, end } = mutant.location;
  if (start.line < 1 || end.line < start.line || !lines[start.line - 1] || !lines[end.line - 1]) {
    throw new Error(`mutant ${mutant.id} has an out-of-range source location`);
  }
  const before = lines.slice(0, start.line - 1).join("\n") + (start.line > 1 ? "\n" : "");
  const startLine = lines[start.line - 1]!;
  const endLine = lines[end.line - 1]!;
  const selected = start.line === end.line
    ? startLine.slice(start.column - 1, end.column - 1)
    : [startLine.slice(start.column - 1), ...lines.slice(start.line, end.line - 1), endLine.slice(0, end.column - 1)].join("\n");
  if (!selected.length) throw new Error(`mutant ${mutant.id} names an empty source range`);
  const after = endLine.slice(end.column - 1) + (end.line < lines.length ? `\n${lines.slice(end.line).join("\n")}` : "");
  return `${before}${startLine.slice(0, start.column - 1)}${mutant.replacement}${after}`;
}

interface StrykerPhaseDurations {
  testBaselineMs: number;
  mutationMs: number;
}

// Stryker does not expose these two phase clocks in its JSON reporter, but its own INFO lines carry
// wall-clock timestamps around the initial unmutated suite and the mutation executor. Parse those
// measured boundaries so corpus-m8 can distinguish an expensive baseline from expensive mutants.
export function strykerPhaseDurations(output: string): StrykerPhaseDurations | undefined {
  const stamp = (marker: RegExp): number | undefined => {
    const match = output.match(new RegExp(`(\\d{2}):(\\d{2}):(\\d{2})(?:\\.\\d+)?[^\\n]*${marker.source}`, marker.flags));
    if (!match) return undefined;
    return Number(match[1]) * 3_600_000 + Number(match[2]) * 60_000 + Number(match[3]) * 1000;
  };
  const baselineStart = stamp(/Starting initial test run/);
  const baselineEnd = stamp(/Initial test run succeeded/);
  const mutationEnd = stamp(/MutationTestExecutor.*Done in/);
  if (baselineStart === undefined || baselineEnd === undefined || mutationEnd === undefined) return undefined;
  const elapsed = (start: number, end: number) => end >= start ? end - start : end + 86_400_000 - start;
  const reportedBaseline = output.match(/Initial test run succeeded\. Ran \d+ tests? in [\d.]+ seconds \(net ([\d.]+) ms, overhead ([\d.]+) ms\)/);
  const testBaselineMs = reportedBaseline
    ? Number(reportedBaseline[1]) + Number(reportedBaseline[2])
    : elapsed(baselineStart, baselineEnd);
  return { testBaselineMs, mutationMs: elapsed(baselineEnd, mutationEnd) };
}

// Not exported: nothing outside this file needs to name these shapes — callers get them as
// the (fully-typed) inferred return of summarizeMutationReport/toReportRows.
interface ModuleMutationSummary {
  module: string;
  totalMutants: number;
  killed: number;
  survived: number;
  noCoverage: number;
  timeout: number;
  runtimeErrors: number;
  ignored: number;
  compileErrors: number;
  // #1356: counted so a retained artifact can be re-derived; a completed run has 0 (Stryker only
  // leaves Pending behind when it was interrupted, and the receipt gate refuses those upstream).
  pending: number;
  // #1356: the score's own denominator, written out so no consumer has to rebuild it from the
  // status counts — every rebuild before this one got the population wrong.
  valid: number;
  mutationScore: number;
  // #1076: Stryker's OTHER published headline metric — detected / (detected + survived), i.e. the
  // score over only the mutants a test actually reached (excludes NoCoverage from the denominator,
  // unlike mutationScore above). Recomputed from the committed ATC capture: 58.1% here vs. 27.8%
  // for mutationScore — "your tests are bad" and "your tests are decent but reach half the code"
  // are different findings, and Stryker's own report shows both.
  mutationScoreBasedOnCoveredCode: number;
}

interface SurvivingMutant {
  file: string;
  line: number;
  column: number;
  mutatorName: string;
  status: "Survived" | "NoCoverage";
  replacement?: string;
  hotspot: boolean;
  // #1100: threaded through so survivingMutantFindings can downgrade confidence when a
  // boundary-concentrated file's survivors are mostly mutants Stryker only ran once, statically.
  static: boolean;
}

// #386 layer 2: the mutator families that encode negation/boundary logic. Survivors
// concentrated here mean "the suite never tested the denial branch" — a distinct, higher-
// priority signal than scattered coverage gaps, and the sentence the report needs.
const BOUNDARY_MUTATORS: ReadonlySet<string> = new Set(["ConditionalExpression", "EqualityOperator", "BooleanLiteral"]);

interface FileMutatorBreakdown {
  file: string;
  // Survived + NoCoverage counts per mutator type — both are mutants the suite never disproved.
  survivorsByMutator: Record<string, number>;
  boundarySurvivors: number;
  otherSurvivors: number;
  // Concentration needs a majority AND at least two boundary-family survivors — a single
  // surviving ConditionalExpression is an ordinary gap, not a denial-branch pattern.
  denialBoundaryConcentrated: boolean;
}

interface MutationSummary {
  overall: ModuleMutationSummary;
  byModule: ModuleMutationSummary[];
  survivingMutants: SurvivingMutant[];
  mutatorBreakdown: FileMutatorBreakdown[];
  // #319: the files Stryker actually mutated — its `mutate` scope, read straight from the report.
  // The overall score is a percentage OF THIS SET, not of the repo. When the set is a handful of
  // files a scoped config named (the corpus's launch.ts/server-common.ts case), a high score is
  // "the covered files are tested well", not "the repo is tested" — and that distinction is only
  // legible if the covered scope travels with the score. Callers that surface the score MUST
  // surface this alongside it (see coveredScopeLine); the deliverable renderer requires it.
  coveredScope: string[];
}

export function mutationScore(mutants: StrykerMutant[]): number {
  const valid = validMutants(mutants);
  if (valid.length === 0) return 0;
  const detected = valid.filter((m) => DETECTED.has(m.status)).length;
  return Math.round((detected / valid.length) * 1000) / 10;
}

// #1076: upstream's mutationScoreBasedOnCoveredCode (MEASURED 2026-07-25): detected / (detected +
// survived) — i.e. valid mutants MINUS the ones with no coverage at all. Harvey computed only the
// first score; this is the second one Stryker's own report always shows alongside it.
export function mutationScoreBasedOnCoveredCode(mutants: StrykerMutant[]): number {
  const valid = validMutants(mutants);
  if (valid.length === 0) return 0;
  const detected = valid.filter((m) => DETECTED.has(m.status)).length;
  const covered = valid.filter((m) => m.status !== "NoCoverage").length;
  if (covered === 0) return 0;
  return Math.round((detected / covered) * 1000) / 10;
}

function summarize(module: string, mutants: StrykerMutant[]): ModuleMutationSummary {
  const count = (s: MutantStatus) => mutants.filter((m) => m.status === s).length;
  return {
    module,
    totalMutants: mutants.length,
    killed: count("Killed"),
    survived: count("Survived"),
    noCoverage: count("NoCoverage"),
    timeout: count("Timeout"),
    runtimeErrors: count("RuntimeError"),
    ignored: count("Ignored"),
    compileErrors: count("CompileError"),
    pending: count("Pending"),
    valid: validMutants(mutants).length,
    mutationScore: mutationScore(mutants),
    mutationScoreBasedOnCoveredCode: mutationScoreBasedOnCoveredCode(mutants),
  };
}

// Groups files by directory — the closest generic proxy for "module" a whole-repo scan can use
// without client-specific config. A client that wants a finer/coarser grouping can post-process
// this array (it's already keyed by directory string).
function moduleOf(file: string): string {
  const dir = dirname(file);
  return dir === "." ? file : dir;
}

export function summarizeMutationReport(report: StrykerReport, hotspotFiles: readonly string[] = []): MutationSummary {
  const hotspots = new Set(hotspotFiles);
  const allMutants: StrykerMutant[] = [];
  const byModuleMutants = new Map<string, StrykerMutant[]>();
  const survivingMutants: SurvivingMutant[] = [];

  for (const [file, fileReport] of Object.entries(report.files)) {
    allMutants.push(...fileReport.mutants);
    const mod = moduleOf(file);
    const bucket = byModuleMutants.get(mod) ?? [];
    bucket.push(...fileReport.mutants);
    byModuleMutants.set(mod, bucket);

    for (const m of fileReport.mutants) {
      if (!SURVIVING.has(m.status)) continue;
      survivingMutants.push({
        file,
        line: m.location.start.line,
        column: m.location.start.column,
        mutatorName: m.mutatorName,
        status: m.status as "Survived" | "NoCoverage",
        replacement: m.replacement,
        hotspot: hotspots.has(file),
        static: m.static ?? false,
      });
    }
  }

  const byModule = [...byModuleMutants.entries()]
    .map(([mod, mutants]) => summarize(mod, mutants))
    .sort((a, b) => a.mutationScore - b.mutationScore);

  const byFileSurvivors = new Map<string, SurvivingMutant[]>();
  for (const s of survivingMutants) {
    const bucket = byFileSurvivors.get(s.file) ?? [];
    bucket.push(s);
    byFileSurvivors.set(s.file, bucket);
  }
  const mutatorBreakdown: FileMutatorBreakdown[] = [...byFileSurvivors.entries()]
    .map(([file, survivors]) => {
      const survivorsByMutator: Record<string, number> = {};
      for (const s of survivors) survivorsByMutator[s.mutatorName] = (survivorsByMutator[s.mutatorName] ?? 0) + 1;
      const boundarySurvivors = survivors.filter((s) => BOUNDARY_MUTATORS.has(s.mutatorName)).length;
      const otherSurvivors = survivors.length - boundarySurvivors;
      return {
        file,
        survivorsByMutator,
        boundarySurvivors,
        otherSurvivors,
        denialBoundaryConcentrated: boundarySurvivors >= 2 && boundarySurvivors > otherSurvivors,
      };
    })
    .sort((a, b) => b.boundarySurvivors - a.boundarySurvivors || (a.file < b.file ? -1 : 1));

  // Hotspot-flagged survivors first (the cross-reference against M1/M3 that makes them top
  // remediation priority), then by file/line for a stable, reviewable order.
  survivingMutants.sort((a, b) => {
    if (a.hotspot !== b.hotspot) return a.hotspot ? -1 : 1;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    return a.line - b.line;
  });

  return {
    overall: summarize("(overall)", allMutants),
    byModule,
    survivingMutants,
    mutatorBreakdown,
    coveredScope: Object.keys(report.files).sort(),
  };
}

// #319: the sentence that keeps the overall score honest wherever it is printed — the score is a
// percentage of the mutated file set, never a repo-level coverage claim, and that is only obvious
// once the reader sees how few files it covers. A one-file scope reading 100% is exactly the
// misrepresentation this guards against (proposit in the corpus).
export function coveredScopeLine(summary: MutationSummary): string {
  const n = summary.coveredScope.length;
  const files = `${projectPaths(summary.coveredScope.slice(0, 3)).join(", ")}${n > 3 ? ` +${n - 3} more` : ""}`;
  return `score is over ${n} mutated file(s) (${files}) — a scoped subset, NOT a whole-repo coverage claim`;
}

interface ReportRow {
  module: string;
  // #819: undefined only when line coverage genuinely could not be auto-pulled for this module
  // (see src/cli/mutation-scan.ts's runLineCoverage) — the CLI always discloses WHY at the
  // top-level `lineCoverage` verdict rather than letting an undefined column read as "0%".
  lineCoverage?: number;
  mutationScore: number;
  survivingCount: number;
  hotspotSurvivingCount: number;
}

// Formats the per-module rows for the §3b Test-quality table (docs/audit-report-skeleton.md):
// | Module / file | Line cov | Mutation score | Surviving mutants (critical) | Action |
// #819: `lineCoverageByModule` (from summarizeLineCoverage, keyed the same way as byModule) is
// merged in here so the two numbers land on one row; omit it (or a missing module key) when the
// target's own coverage tool couldn't be run — the CLI's top-level `lineCoverage` verdict carries
// the reason so the gap is disclosed, never silently read as 0%.
export function toReportRows(summary: MutationSummary, lineCoverageByModule?: Record<string, number>): ReportRow[] {
  return summary.byModule.map((m) => {
    const forModule = summary.survivingMutants.filter((s) => moduleOf(s.file) === m.module);
    return {
      module: m.module,
      ...(lineCoverageByModule?.[m.module] !== undefined ? { lineCoverage: lineCoverageByModule[m.module] } : {}),
      mutationScore: m.mutationScore,
      survivingCount: forModule.length,
      hotspotSurvivingCount: forModule.filter((s) => s.hotspot).length,
    };
  });
}

// How many surviving mutants the deliverable lists individually. The rest are disclosed by count
// (survivorTotal) — the no-silent-cap rule the rollup already applies to findings (#935).
const SURVIVOR_LIST_MAX = 10;

// #1045: the §3b Test-quality payload the deliverable renders, assembled from src/cli/mutation-scan.ts's
// --out artifact (the only place the summary, the per-module rows, the #504 scope verdict and the
// #819 line-coverage verdict exist together). Undefined when the artifact is not a real mutation
// run — the no-test-suite and blocked branches write no `summary`, and M8's coverage row carries
// the reason, so the report states why rather than rendering an empty table.
export function testQualityFromArtifact(artifact: unknown): TestQuality | undefined {
  if (typeof artifact !== "object" || artifact === null) return undefined;
  if (mutationExecutionFailureReason(artifact)) return undefined;
  const a = artifact as {
    summary?: MutationSummary;
    reportRows?: TestQualityRow[];
    scope?: MutationScope;
    lineCoverage?: TestQuality["lineCoverage"];
    mutationStability?: MutationStability;
    clientSandbox?: { note?: unknown };
    installCopy?: { packages?: unknown };
    perTestCoverage?: { note?: unknown };
  };
  if (!a.summary?.overall || !Array.isArray(a.reportRows)) return undefined;
  // GitLab #2522, #2525: whether the client's tests ran sandboxed, and where --install put their runner, said in the scope
  // statement the report renders.
  const told = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
  const runnerReason = mutationRunnerValidityReason(artifact);
  const survivors = a.summary.survivingMutants ?? [];
  return {
    mutationScore: a.summary.overall.mutationScore,
    // #1076: absent ⇒ this artifact predates the metric (an older run's JSON) rather than a value
    // invented here — same optional-when-not-computed convention as cwe/owasp/references elsewhere.
    // GitLab #3312: with no coverage analysis nothing is known to be uncovered, so the covered-code score is not shown.
    ...(a.summary.overall.mutationScoreBasedOnCoveredCode !== undefined && a.perTestCoverage === undefined
      ? { mutationScoreBasedOnCoveredCode: a.summary.overall.mutationScoreBasedOnCoveredCode }
      : {}),
    coveredScope: a.summary.coveredScope ?? [],
    // An UNVERIFIABLE scope is not a whole-repo claim: only a verified, unscoped run earns `true`.
    wholeRepo: Boolean(a.scope?.verified && !a.scope.scoped && !runnerReason && a.mutationStability?.status !== "unstable"),
    scopeNote: [a.scope?.note ?? "the scan reported no mutate-scope verdict — treat the score as covering only the listed files", runnerReason, told(a.perTestCoverage?.note), a.mutationStability?.reason, told(a.installCopy?.packages), told(a.clientSandbox?.note)].filter(Boolean).join(". "),
    rows: a.reportRows,
    lineCoverage: a.lineCoverage ?? { status: "partial", reason: "the scan reported no line-coverage verdict (#819)" },
    survivors: survivors.slice(0, SURVIVOR_LIST_MAX).map((s) => ({ file: s.file, line: s.line, mutator: s.mutatorName, hotspot: s.hotspot })),
    survivorTotal: survivors.length,
  };
}

/**
 * The three numbers corpus-drift scores a target's M8 baseline on, read out of mutation-scan's
 * `--out` artifact.
 *
 * #1419: corpus-drift read `summary.overall` UNGUARDED, so an artifact from any of the degraded
 * rungs — no test suite (#503), root-workspace-unreachable (#623), workspace-suites-not-reachable
 * (#932) — all of which write `{ finding, moduleRecord }` and no `summary`, surfaced as
 * a `TypeError` reading `overall` off `undefined`. mutation-scan prints its own
 * diagnosis immediately above, so nothing was lost; what a reader saw first was a crash in the
 * harness rather than a handled degradation of ONE target, which is a different triage.
 *
 * It still THROWS — a degraded target has no partial M8 score to salvage, and swallowing it would be
 * the silent skip the coverage guard forbids. What changes is that the throw names the target and
 * says why.
 */
export function mutationRunFromArtifact(slug: string, artifact: unknown): { mutationScore: number; killed: number; valid: number } {
  const executionReason = mutationExecutionFailureReason(artifact);
  if (executionReason) throw new Error(`${slug}: ${executionReason}`);
  const a = (typeof artifact === "object" && artifact !== null ? artifact : {}) as {
    // Partial because a retained artifact may predate a count (#1356's `valid`/`pending`).
    summary?: { overall?: Partial<ModuleMutationSummary> & Pick<ModuleMutationSummary, "mutationScore" | "killed" | "totalMutants"> };
    moduleRecord?: { status?: string; note?: string };
    finding?: { title?: string };
  };
  const o = a.summary?.overall;
  if (!o) {
    const why = a.moduleRecord?.note ?? a.finding?.title ?? "the artifact carries neither a `summary` nor a `moduleRecord` explaining why";
    throw new Error(
      `${slug}: mutation-scan degraded and wrote no mutation score — ${why} `
      + `(mutation-scan's own diagnosis is in this job's log immediately above). This target cannot be scored against its M8 baseline; `
      + `either provision what the degradation names, or move it off the m8-scoreable list with that reason recorded.`,
    );
  }
  // "valid" is Stryker's own denominator for the score: everything it could actually judge.
  return { mutationScore: o.mutationScore, killed: o.killed, valid: o.valid ?? retainedValidCount(o) };
}

// #1356: the status-count key each NOT_VALID status is tallied under, so a retained artifact that
// predates `summary.overall.valid` is rebuilt from the SAME population the score used — the
// subtraction is driven by the set, not spelt out a second time. `pending` is absent on the
// pre-#1356 captures (reports/atc/captures/*.json); those came from completed runs, where it is 0.
const NOT_VALID_COUNT_KEY: Record<NotValidStatus, "ignored" | "compileErrors" | "pending" | "runtimeErrors"> = {
  Ignored: "ignored",
  CompileError: "compileErrors",
  Pending: "pending",
  RuntimeError: "runtimeErrors",
};

function retainedValidCount(o: Partial<ModuleMutationSummary> & { totalMutants: number }): number {
  let valid = o.totalMutants;
  for (const key of Object.values(NOT_VALID_COUNT_KEY)) valid -= o[key] ?? 0;
  return valid;
}

// #819: the Istanbul `coverage-summary.json` shape (the json-summary reporter, produced by both
// @vitest/coverage-v8 and Jest's built-in istanbul coverage) — the one machine-readable coverage
// format both of Harvey's scaffoldable runners can be made to emit, so this reads one schema
// regardless of which runner produced it.
export interface IstanbulCoverageSummary {
  [file: string]: { lines: { total: number; covered: number; skipped: number; pct: number } };
}

// Aggregates the file-level Istanbul summary into the SAME per-directory "module" buckets
// toReportRows/byModule already use for mutation score, so line coverage lands on the identical
// row without a separate join key. `targetDir` un-absolutes any absolute paths the coverage tool
// wrote (Jest/vitest report keys are usually absolute; report keyed already-relative if the tool
// ran with a relative rootDir).
export function summarizeLineCoverage(coverage: IstanbulCoverageSummary, targetDir: string): Record<string, number> {
  const byModule = new Map<string, { covered: number; total: number }>();
  for (const [file, data] of Object.entries(coverage)) {
    if (file === "total") continue;
    const rel = (isAbsolute(file) ? relative(targetDir, file) : file).split(sep).join("/");
    const bucket = byModule.get(moduleOf(rel)) ?? { covered: 0, total: 0 };
    bucket.covered += data.lines.covered;
    bucket.total += data.lines.total;
    byModule.set(moduleOf(rel), bucket);
  }
  // Client folder names key this: in an ordinary object a key named __proto__ is silently not stored (GitLab#3927).
  const result = Object.create(null) as Record<string, number>;
  for (const [mod, { covered, total }] of byModule) {
    result[mod] = total === 0 ? 0 : Math.round((covered / total) * 1000) / 10;
  }
  return result;
}

// #820: Stryker's json reporter path is configurable (`jsonReporter.fileName`); #262 only
// confirmed this wrapper's assumed default against one pinned version (9.6.1), not that every
// major writes there. Reading the path back out of whichever config actually ran (falling back to
// that assumed default) means a differing major doesn't need a version pin, just a readable config.
export function resolveJsonReporterPath(cfg: { jsonReporter?: { fileName?: string } } | undefined): string {
  return cfg?.jsonReporter?.fileName ?? "reports/mutation/mutation.json";
}

// #224: a target with no test script, no known test-runner dependency, and no Stryker config
// can't run Stryker at all — src/cli/mutation-scan.ts used to have nothing to do but error out.
// That absence is itself a finding (a security-critical codebase with zero automated regression
// coverage), so the CLI checks this before invoking Stryker and reports it instead of failing.
export interface PackageJsonForTestDetection {
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  // #623: a `workspaces` field (npm/yarn) marks a monorepo root — used to tell "this app has no
  // tests" from "this app's tests live at the workspace root".
  workspaces?: string[] | { packages?: string[] };
}

const KNOWN_TEST_RUNNER_DEPS = ["vitest", "jest", "mocha", "ava", "tape", "jasmine", "karma", "cypress", "@japa/runner", "uvu", "tap"];
// npm/pnpm init's default placeholder — present but not a real test suite.
const PLACEHOLDER_TEST_SCRIPT = /Error: no test specified/;
const TEST_SCRIPT_KEY = /^test(:|$)/;

// #252: the boundary between "has a test suite" and "has a harness but no suite". A configured
// runner with zero test files, or with a single spec that is itself a placeholder (no test cases,
// no assertions, or only constant-literal assertions like `expect(true).toBe(true)`) is NOT a
// suite — it must draw #224's zero-coverage finding, not pass as covered. A single MEANINGFUL
// spec (proposit's one real vitest spec, multi-tenant-starter's one real RLS test) still counts
// as a suite: the ruling's threshold is "≤1 placeholder", not "≤1 file".
// The dotted words after a head are bounded: unbounded, a long `assert.assert.…` run was read again from each of its words.
const TEST_CASE_RE = /\b(?:it|test)(?:\.\w+){0,8}\s*\(/g;
const ASSERTION_HEAD_RE = /\b(?:expect|assert(?:\.\w+){0,8})\s*\(/g;
const CONSTANT_ASSERTION_ARG = /^(?:|true|false|null|undefined|-?\d+(?:\.\d+)?|'[^']*'|"[^"]*"|`[^`]*`)$/;

// First (balanced-paren) argument of the call whose opening parenthesis ends at `from`.
function firstArgument(text: string, from: number): string {
  let depth = 1;
  let arg = "";
  for (let i = from; i < text.length && depth > 0 && arg.length < 200; i++) {
    const c = text[i]!;
    if (c === "(") depth++;
    else if (c === ")") depth--;
    if (depth > 0 && !(depth === 1 && c === ",")) arg += c;
    if (depth === 1 && c === ",") break;
  }
  return arg.trim();
}

// First argument of every assertion in the file: expect(...), assert.*(...), and the assertion methods ava, tap and
// tape put on the test callback's parameter (or on the runner's own import).
function assertionArgs(text: string): string[] {
  const args = [...text.matchAll(ASSERTION_HEAD_RE)].map((m) => firstArgument(text, m.index + m[0].length));
  return [...args, ...methodAssertionArgs(text)];
}

// A check ava, tap or tape names. `t.plan`, `t.end`, `t.log` and the like check nothing and are not here.
const ASSERTION_METHOD = "pass|fail|ok|notOk|true|false|truthy|falsy|is|isNot|isnt|not|equal|equals|isEqual|notEqual|inequal|strictEqual|notStrictEqual|looseEqual|notLooseEqual|deepEqual|notDeepEqual|deepStrictEqual|notDeepStrictEqual|deepLooseEqual|same|notSame|strictSame|strictNotSame|like|match|notMatch|doesNotMatch|regex|notRegex|has|notHas|hasStrict|hasProp|hasProps|hasOwnProp|hasOwnProps|matchOnly|matchStrict|type|throws|throwsAsync|notThrows|notThrowsAsync|doesNotThrow|rejects|doesNotReject|resolves|resolveMatch|resolveMatchSnapshot|emits|error|ifError|ifErr|snapshot|matchSnapshot";
const PARAMETER = String.raw`([A-Za-z_$][\w$]{0,40})`;
const TITLE = String.raw`(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\.|[^\x60\\])*\x60|[A-Za-z_$][\w$.]{0,80})`;

/** The names a test callback gives its one parameter, or the names it takes out of it (`({ is }) => …`). */
function callbackParameters(text: string, runners: readonly string[]): { objects: string[]; methods: string[] } {
  // Any call is matched and its name looked up after, so the pattern does not grow with the names a file chooses.
  const named = new Set(["it", "test", ...runners]);
  const head = new RegExp(
    String.raw`(?<![\w$.])([\w$]+(?:\.[\w$]+)*)\s*\(\s*(?:${TITLE}\s*,\s*)?(?:\{[^{}]{0,300}\}\s*,\s*)?(?:async\b\s*)?` +
      String.raw`(?:function\b(?:\s*\*)?(?:\s+[\w$]+)?\s*\(\s*${PARAMETER}|\(\s*${PARAMETER}\s*(?::[^()=]{0,100})?\)\s*(?::[^=(){}]{0,100})?=>|${PARAMETER}\s*=>|\(\s*\{([^{}]{0,300})\})`,
    "g",
  );
  const found = [...text.matchAll(head)].filter((m) => m[1]!.split(".").some((part) => named.has(part)));
  return {
    objects: [...new Set(found.flatMap((m) => m[2] ?? m[3] ?? m[4] ?? []))],
    methods: [...new Set(found.flatMap((m) => m[5]?.match(new RegExp(String.raw`(?<![\w$:])(?:${ASSERTION_METHOD})(?![\w$])`, "g")) ?? []))],
  };
}

function methodAssertionArgs(text: string): string[] {
  const runners = runnerNames(text);
  const { objects, methods } = callbackParameters(text, runners);
  const receivers = new Set([...objects, ...runners]);
  const onParameter = receivers.size ? [...text.matchAll(new RegExp(String.raw`(?<![.\w$])([\w$]+)\.(${ASSERTION_METHOD})\s*\(`, "g"))].filter((m) => receivers.has(m[1]!)) : [];
  const takenOut = methods.length ? [...text.matchAll(new RegExp(String.raw`(?<![.\w$])()(${methods.join("|")})\s*\(`, "g"))] : [];
  return [...onParameter, ...takenOut].map((m) => {
    // `pass()` checks nothing that can fail; `fail()` is reached only when a check around it says so.
    if (m[2] === "pass") return "";
    return m[2] === "fail" ? "fail()" : firstArgument(text, m.index + m[0].length);
  });
}

export function isPlaceholderSpec(text: string): { placeholder: boolean; why?: string } {
  const own = new Set(runnerNames(text).filter((name) => name !== "it" && name !== "test"));
  const titled = own.size ? [...text.matchAll(new RegExp(String.raw`(?<![.\w$])([\w$]+)(?:\.(?:only|skip|serial|todo|concurrent|failing))?${TITLE_ARGUMENT}`, "g"))].filter((m) => own.has(m[1]!)).length : 0;
  const cases = (text.match(TEST_CASE_RE)?.length ?? 0) + titled;
  const args = assertionArgs(text);
  // tap also runs checks made on its import outside any test case.
  if (cases === 0 && methodAssertionArgs(text).every((a) => CONSTANT_ASSERTION_ARG.test(a))) return { placeholder: true, why: "it declares no test cases (no it()/test() calls)" };
  if (args.length === 0) return { placeholder: true, why: `its ${cases} test case(s) contain zero assertions` };
  if (args.every((a) => CONSTANT_ASSERTION_ARG.test(a))) {
    return { placeholder: true, why: "every assertion is over a constant literal (e.g. expect(true)) — tautological" };
  }
  return { placeholder: false };
}

const TEST_SUFFIX = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
const TEST_LOCATION = /(?:\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)(?:__tests__|test|tests)\/)/;

/** Named or placed as a test: the workspace planner keeps every such path out of its production sources. */
export function inTestLocation(relPath: string): boolean {
  return TEST_LOCATION.test(relPath);
}

/**
 * The one definition of a test file (GitLab #3612), for the single-package census and the workspace planner: a script
 * named *.test.* or *.spec.*, or one under __tests__/, test/ or tests/ (mocha's default layout needs no suffix).
 */
export function isSuiteTestFile(relPath: string): boolean {
  return inTestLocation(relPath) && /\.[cm]?[jt]sx?$/.test(relPath) && !/\.d\.[cm]?ts$/.test(relPath);
}

const TEST_CASE_CALL = /(?<![.\w$])(?:it|test|fit|specify)(?:(?:\.\w+)*\s*\(|(?:\.\w+)*\.each\s*\x60)/;
// A title and then more arguments: a regular expression's own test() takes one, so it is not read as a test case.
const TITLE_ARGUMENT = String.raw`\s*\(\s*(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\x60(?:\\.|[^\x60\\])*\x60)\s*,`;
const DOTTED_TEST_CALL = new RegExp(String.raw`\.(?:it|test)(?:\.\w+){0,8}${TITLE_ARGUMENT}`);
const RUNNER_MODULE = String.raw`["'](?:${[...KNOWN_TEST_RUNNER_DEPS, "@jest/globals", "node:test"].join("|")})["']`;
const RUNNER_IMPORT = new RegExp(String.raw`(?:\bfrom|\brequire\s*\(|\bimport\s*\(?)\s*${RUNNER_MODULE}`);
const RUNNER_BINDINGS = [
  String.raw`\bimport\s+(?:\*\s*as\s+)?(\w+)\s*(?:,\s*\{[^{}]*\}\s*)?from\s*${RUNNER_MODULE}`,
  String.raw`\b(?:const|let|var|import)\s+(\w+)\s*=\s*require\s*\(\s*${RUNNER_MODULE}`,
];
const RUNNER_NAMED_LIST = String.raw`\{([^{}]*)\}\s*(?:from\s*|=\s*require\s*\(\s*)${RUNNER_MODULE}`;

// What the file calls what it loads from a runner: `import t from "tap"`, `const tape = require("tape")`, `{ test as check }`.
function runnerNames(text: string): string[] {
  const names = RUNNER_BINDINGS.flatMap((pattern) => [...text.matchAll(new RegExp(pattern, "g"))].map((m) => m[1]!));
  for (const list of text.matchAll(new RegExp(RUNNER_NAMED_LIST, "g"))) names.push(...[...list[1]!.matchAll(/\b(?:test|it)\s*(?:\sas\s|:)\s*(\w+)/g)].map((m) => m[1]!));
  return [...new Set(names)];
}

// A titled call to what the file loads from a runner under its own name: `tape("adds", …)`, `check("adds", …)`.
function callsItsRunner(text: string): boolean {
  return runnerNames(text).some((name) => new RegExp(String.raw`(?<![.\w$])${name}(?:\.(?:only|skip|serial|todo|concurrent|failing))?${TITLE_ARGUMENT}`).test(text));
}
const holdsTestCase = (text: string): boolean => TEST_CASE_CALL.test(text) || DOTTED_TEST_CALL.test(text) || callsItsRunner(text);
const countedByFolderAlone = (path: string): boolean => !TEST_SUFFIX.test(path) && !/(^|\/)__tests__\//.test(path);
const hasLiveAssertion = (text: string): boolean => assertionArgs(text).some((a) => !CONSTANT_ASSERTION_ARG.test(a));

/**
 * Whether the single-package census counts a file. One that only its test/ or tests/ folder makes a candidate also has to
 * hold a test-case call or a non-constant assertion: those folders hold helpers, fixtures and route files too.
 */
export function isCensusTestFile(path: string, text: string): boolean {
  return isSuiteTestFile(path) && (!countedByFolderAlone(path) || holdsTestCase(text) || hasLiveAssertion(text));
}

// A file counted for its folder alone can be a plain assertion script with no it()/test() call, which is not a placeholder.
function isPlainAssertionScript(file: { path: string; text: string }): boolean {
  return countedByFolderAlone(file.path) && hasLiveAssertion(file.text);
}

// GitLab #3985: what one lone test's loads are followed through, at most, however they are reached.
const FOLLOW_FILES = 64;
const FOLLOW_BYTES = 4 * 1024 * 1024;
const LOCAL = String.raw`["'\x60](\.{1,2}(?:[/\\][^"'\x60\n]*)?)["'\x60]`;
const ANY_LOCAL_LOAD = new RegExp(String.raw`(?:\bfrom|\brequire\s{0,20}\(|\bimport\s{0,20}\(?)\s{0,20}${LOCAL}`, "g");
// The statements that bind names to a load. Only one of these, with none of its names used, drops a load of the test.
// Every quantifier that could start over is bounded or anchored, so a long run in a scanned file is read once.
const BINDINGS = [
  new RegExp(String.raw`(?:^|;)[ \t]*import\s([^;'"\x60()/]{1,300}?)\bfrom\s{0,20}${LOCAL}`, "gm"),
  new RegExp(String.raw`\b(?:const|let|var)\s{1,20}([\w$]{1,80}|\{[^{}]{0,300}\})\s{0,20}=\s{0,20}(?:await\s{1,20})?(?:require|import)\s{0,20}\(\s{0,20}${LOCAL}\s{0,20}\)(?=[ \t]{0,200}(?:;|\r?\n(?!\s{0,200}[.(\[\x60])|(?![\s\S])))`, "g"),
];
const ASSERTION_LIBRARY = /(?:\bfrom|\brequire\s{0,20}\()\s{0,20}["'](?:node:)?(?:assert(?:\/strict)?|chai|expect)["']/;
const SOURCE_EXTENSIONS = ["js", "ts", "cjs", "mjs", "jsx", "tsx", "cts", "mts"];

// The relative paths a test or helper writes as text where they can load: after `from` or `import`, or as an argument
// of any call, with any comments between. A bare `.` or `..` is taken only from a loader, as `split('.')` is none.
// `code` is the text without its comments. Read a token at a time, so no parse runs on client text here.
function namedLoads(text: string): { named: string[]; code: string } {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, text);
  const named: string[] = [];
  const open: ts.SyntaxKind[] = [];
  const code: string[] = [];
  let last = ts.SyntaxKind.Unknown;
  let lastText = "";
  let callee = "";
  let unended = false;
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) {
    if (token === ts.SyntaxKind.SingleLineCommentTrivia || token === ts.SyntaxKind.MultiLineCommentTrivia) {
      code.push(scanner.getTokenText().includes("\n") ? "\n" : " ");
      continue;
    }
    if (token === ts.SyntaxKind.WhitespaceTrivia || token === ts.SyntaxKind.NewLineTrivia) {
      if (token === ts.SyntaxKind.NewLineTrivia) unended = false;
      code.push(scanner.getTokenText());
      continue;
    }
    // A `/` after a value divides (or closes a JSX tag); anywhere else it opens a regular expression, quotes and all.
    const afterValue = last === ts.SyntaxKind.Identifier || (last >= ts.SyntaxKind.FirstLiteralToken && last <= ts.SyntaxKind.LastLiteralToken) ||
      (last > ts.SyntaxKind.LastFutureReservedWord && last <= ts.SyntaxKind.LastKeyword) || [")", "]", "}", "<", "this", "super", "true", "false", "null"].includes(lastText);
    if ((token === ts.SyntaxKind.SlashToken || token === ts.SyntaxKind.SlashEqualsToken) && !afterValue) {
      // An expression with no end is read to the end of its line, so no second one is read on that line. Going on
      // without reading it could take a quote inside it for a string and lose a load, so the answer is left open.
      if (unended) throw new Error("a line holds a regular expression with no end and another after it");
      token = scanner.reScanSlashToken();
      unended = scanner.isUnterminated();
    }
    if (token === ts.SyntaxKind.CloseBraceToken && open.at(-1) === ts.SyntaxKind.TemplateHead) token = scanner.reScanTemplateToken(false);
    const word = scanner.getTokenText();
    code.push(word);
    if (token === ts.SyntaxKind.StringLiteral || token === ts.SyntaxKind.NoSubstitutionTemplateLiteral || token === ts.SyntaxKind.TemplateHead) {
      const value = scanner.getTokenValue() + (token === ts.SyntaxKind.TemplateHead ? "${}" : "");
      const loader = lastText === "from" || lastText === "import" || (lastText === "(" && /^(?:require|import|requireActual|importActual)$/.test(callee));
      const argument = (lastText === "(" || lastText === ",") && open.at(-1) === ts.SyntaxKind.OpenParenToken;
      if (/^\.{1,2}\//.test(value) ? loader || argument : loader && (value === "." || value === "..")) named.push(value);
    }
    if (token === ts.SyntaxKind.OpenParenToken || token === ts.SyntaxKind.OpenBracketToken || token === ts.SyntaxKind.OpenBraceToken || token === ts.SyntaxKind.TemplateHead) open.push(token);
    else if (token === ts.SyntaxKind.CloseParenToken || token === ts.SyntaxKind.CloseBracketToken || token === ts.SyntaxKind.CloseBraceToken || token === ts.SyntaxKind.TemplateTail) open.pop();
    if (token === ts.SyntaxKind.OpenParenToken) callee = lastText;
    last = token;
    lastText = word;
  }
  return { named, code: code.join("") };
}

// Every relative path a text loads, and how many times: the load pattern and the tokens are read together, so a shape
// one of them misses is taken from the other.
function localLoads(text: string): { loads: Map<string, number>; code: string } {
  const tally = (found: Iterable<string>): Map<string, number> => {
    const counted = new Map<string, number>();
    for (const specifier of found) counted.set(specifier, (counted.get(specifier) ?? 0) + 1);
    return counted;
  };
  const { named, code } = namedLoads(text);
  const loads = tally([...text.matchAll(ANY_LOCAL_LOAD)].map((m) => m[1]!));
  for (const [specifier, count] of tally(named)) loads.set(specifier, Math.max(count, loads.get(specifier) ?? 0));
  return { loads, code };
}

// The local specifiers a test file loads: every one, less those a binding statement gives names that are never used. A
// load in a shape not recognised here is followed. The file's names are counted once, however many statements it holds.
function testLoads(text: string): string[] {
  const counts = (part: string): Map<string, number> => {
    const found = new Map<string, number>();
    // A property (`a.check`) is not a use of the name; a spread (`...check`) is.
    for (const [name] of part.matchAll(/(?<![\w$])(?<!(?<!\.)\.)[\w$]+/g)) found.set(name, (found.get(name) ?? 0) + 1);
    return found;
  };
  const all = counts(text);
  const { loads, code } = localLoads(text);
  // The statements are looked for outside comments, so a commented-out one drops no load.
  for (const pattern of BINDINGS) {
    for (const [statement, clause, specifier] of code.matchAll(pattern)) {
      const here = counts(statement);
      const names = clause!.match(/[\w$]+/g) ?? [];
      if (names.length && names.every((name) => (all.get(name) ?? 0) <= (here.get(name) ?? 0))) loads.set(specifier!, (loads.get(specifier!) ?? 0) - 1);
    }
  }
  return [...loads].flatMap(([specifier, left]) => (left > 0 ? [specifier] : []));
}

// A file that passes others on is short and flat; any other is code under test, and is not parsed.
const PASS_ON_TEXT_LIMIT = 64 * 1024;
const PASS_ON_DEPTH = 8;
const PASS_ON_TOKENS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.Identifier, ts.SyntaxKind.StringLiteral, ts.SyntaxKind.ImportKeyword, ts.SyntaxKind.ExportKeyword, ts.SyntaxKind.DefaultKeyword,
  ts.SyntaxKind.ConstKeyword, ts.SyntaxKind.LetKeyword, ts.SyntaxKind.VarKeyword, ts.SyntaxKind.CommaToken, ts.SyntaxKind.SemicolonToken,
  ts.SyntaxKind.DotToken, ts.SyntaxKind.DotDotDotToken, ts.SyntaxKind.AsteriskToken, ts.SyntaxKind.EqualsToken, ts.SyntaxKind.ColonToken,
]);

// Whether a text holds only the words and marks a list of loads and exports is written with. It is read a token at a
// time before any parse, because the parser takes exponential time on nested `async` calls and throws on some
// malformed text.
function mayOnlyPassOn(text: string): boolean {
  if (text.length > PASS_ON_TEXT_LIMIT) return false;
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, text);
  let depth = 0;
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) {
    if (token === ts.SyntaxKind.OpenBraceToken || token === ts.SyntaxKind.OpenParenToken) {
      if (++depth > PASS_ON_DEPTH) return false;
    } else if (token === ts.SyntaxKind.CloseBraceToken || token === ts.SyntaxKind.CloseParenToken) {
      depth = Math.max(0, depth - 1);
    } else if (!PASS_ON_TOKENS.has(token)) {
      // A contextual word (`from`, `as`, `type`, `require`, `module`) is a name here; `async` and `await` are not taken.
      const contextual = token > ts.SyntaxKind.LastFutureReservedWord && token <= ts.SyntaxKind.LastKeyword;
      if (!contextual || token === ts.SyntaxKind.AsyncKeyword || token === ts.SyntaxKind.AwaitKeyword) return false;
    }
  }
  return true;
}

// The local files a file passes on, when passing on is all it does: every statement loads or exports what another file
// holds, in any number and over any line breaks. Read from the parse tree, so a comment or string that looks like a load
// is none. A property chain is walked by a loop; object nesting is held by the screen above.
function passedOn(source: string): string[] {
  // A byte order mark would keep a shebang after it from being read as one.
  const text = source.replace(/^\uFEFF/, "");
  if (!mayOnlyPassOn(text)) return [];
  const targets = new Set<string>();
  const specifier = (node: ts.Node | undefined): boolean => {
    if (!node || !ts.isStringLiteralLike(node)) return false;
    if (node.text.startsWith(".")) targets.add(node.text);
    return true;
  };
  const root = (node: ts.Expression): ts.Expression => {
    while (ts.isPropertyAccessExpression(node)) node = node.expression;
    return node;
  };
  const required = (node: ts.Expression): boolean => {
    const call = root(node);
    return ts.isCallExpression(call) && call.expression.getText() === "require" && call.arguments.length === 1 && specifier(call.arguments[0]);
  };
  // What may be handed on: a require, a name, or an object of these.
  const value = (node: ts.Expression): boolean => {
    const base = root(node);
    if (ts.isIdentifier(base) || required(base)) return true;
    return ts.isObjectLiteralExpression(base) && base.properties.every((property) =>
      ts.isShorthandPropertyAssignment(property) ||
      (ts.isSpreadAssignment(property) && value(property.expression)) ||
      (ts.isPropertyAssignment(property) && value(property.initializer)));
  };
  const exported = (node: ts.Expression): boolean => /^(?:module\.)?exports(?:\.[\w$]+)*$/.test(node.getText());
  const statement = (node: ts.Statement): boolean => {
    if (ts.isImportDeclaration(node)) return specifier(node.moduleSpecifier);
    if (ts.isExportDeclaration(node)) return !node.moduleSpecifier || specifier(node.moduleSpecifier);
    if (ts.isImportEqualsDeclaration(node)) return ts.isExternalModuleReference(node.moduleReference) && specifier(node.moduleReference.expression);
    if (ts.isExportAssignment(node)) return value(node.expression);
    if (ts.isVariableStatement(node)) return node.declarationList.declarations.every((declared) => declared.initializer !== undefined && required(declared.initializer));
    if (ts.isEmptyStatement(node)) return true;
    if (!ts.isExpressionStatement(node)) return false;
    const { expression } = node;
    if (ts.isStringLiteral(expression) || required(expression)) return true;
    if (ts.isBinaryExpression(expression)) return expression.operatorToken.kind === ts.SyntaxKind.EqualsToken && exported(expression.left) && value(expression.right);
    if (!ts.isCallExpression(expression) || expression.expression.getText() !== "Object.assign") return false;
    const [onto, ...from] = expression.arguments;
    return onto !== undefined && exported(onto) && from.every(value);
  };
  const { statements } = ts.createSourceFile("passed-on.ts", text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  return statements.every(statement) ? [...targets] : [];
}

// A `main` longer than a path can be is not followed.
const MAIN_LIMIT = 4096;

// What a specifier resolves to: the files read, and whether a folder's `main` names something that was not.
type LocalFiles = { files: { path: string; text: string }[]; partial: boolean };

// Every file a local specifier could name, with no precedence between them, so a sibling never stands in for the file
// that holds the checks. A specifier that ends at a folder (`./lib/`, `..`) names that folder alone. Each folder is
// resolved, and its package.json parsed, once, however many ways the loads spell it.
function localFiles(from: string, specifier: string, read: (path: string) => string | undefined, known: { resolved: Map<string, LocalFiles>; mains: Map<string, unknown> }): LocalFiles {
  const trimmed = (path: string): string => path.replace(/(?<!\/)\/+$/, "");
  const path = trimmed(posix.join(posix.dirname(from), specifier));
  if (path === ".." || path.startsWith("../")) return { files: [], partial: false };
  const folder = /(?:^|\/)\.{0,2}$/.test(specifier);
  const key = `${folder ? "/" : ""}${path}`;
  const before = known.resolved.get(key);
  if (before) return before;
  if (!known.mains.has(path)) {
    const manifest = read(posix.join(path, "package.json"));
    known.mains.set(path, manifest === undefined ? undefined : (JSON.parse(manifest) as { main?: unknown }).main);
  }
  const main = known.mains.get(path);
  const extended = (base: string): string[] => SOURCE_EXTENSIONS.map((extension) => `${base}.${extension}`);
  const asMain = (at: string): string[] => [at, ...extended(at), ...extended(posix.join(at, "index"))];
  const named = typeof main === "string" && main.length <= MAIN_LIMIT ? asMain(trimmed(posix.join(path, main))) : [];
  const tried = [...named, ...extended(posix.join(path, "index")), ...(folder ? [] : [path, ...extended(path.replace(/\.[cm]?jsx?$/, ""))])];
  const files = [...new Set(tried)].flatMap((candidate) => {
    const text = read(candidate);
    return text === undefined ? [] : [{ path: candidate, text }];
  });
  const found = { files, partial: typeof main === "string" && main !== "" && !files.some((file) => named.includes(file.path)) };
  known.resolved.set(key, found);
  return found;
}

/** The one way the search reads a file: listed, a regular file inside the root, and no larger than it examines. A refusal throws. */
export function helperReader(root: string, listed: ReadonlySet<string>): (path: string) => string | undefined {
  return (path) => (listed.has(path) ? readBytesInside(root, join(root, path), FOLLOW_BYTES).toString("utf8") : undefined);
}

/**
 * GitLab #3985: why a lone test file that reads as a placeholder may still check something, through a local file it
 * loads. Further loads are followed from a file named or placed as a test, and from one that only passes others on.
 * A file is not named: its path comes from the test's own text. `undefined` when every local file reached was read and
 * none holds a check. Anything thrown on the way, by a read, the parser or Harvey itself, answers not assessed, and
 * nothing inside catches.
 */
export function helperCheckGapReason(testFiles: readonly { path: string; text: string }[], read: (path: string) => string | undefined, subject: "project" | "package" = "project"): string | undefined {
  const only = testFiles.length === 1 ? testFiles[0]! : undefined;
  if (!only) return undefined;
  const gap = (why: string): string => `the only test file (${projectPath(only.path)}) holds no check of its own and ${why}, so whether this ${subject} has an automated test suite is not assessed, not absent`;
  try {
    if (!isPlaceholderSpec(only.text).placeholder || isPlainAssertionScript(only)) return undefined;
    const why = followLoads(only, read);
    return why && gap(why);
  } catch {
    return gap("Harvey could not finish reading the files it loads");
  }
}

// What keeps the answer open among the files a lone test reaches. A `throw` counts only in a file named or placed as a
// test: production code under test throws too.
function followLoads(only: { path: string; text: string }, read: (path: string) => string | undefined): string | undefined {
  // Each path is read once and each file looked into once, however many ways the loads spell it. Every file read,
  // a package.json included, is charged to the one budget, and nothing more is read once it has run out.
  const texts = new Map<string, string | undefined>();
  const left = { files: FOLLOW_FILES, bytes: FOLLOW_BYTES };
  const spent = (): boolean => left.files < 0 || left.bytes < 0;
  const readOnce = (path: string): string | undefined => {
    if (texts.has(path) || spent()) return texts.get(path);
    const text = read(path);
    if (text !== undefined) {
      left.files--;
      left.bytes -= text.length;
    }
    texts.set(path, text);
    return text;
  };
  const pending = testLoads(only.text).map((specifier) => ({ from: only.path, specifier }));
  const looked = new Set([only.path]);
  const known = { resolved: new Map<string, LocalFiles>(), mains: new Map<string, unknown>() };
  for (const { from, specifier } of pending) {
    if (/\.(?:json|css|s[ac]ss|less|svg|png|jpe?g|ya?ml|txt|html)$/i.test(specifier)) continue;
    const { files, partial } = localFiles(from, specifier, readOnce, known);
    if (spent()) return "loads more files, or larger ones, than Harvey follows";
    // A load not read whole, from the test or a helper, leaves the answer open; one from the code under test is passed over.
    if ((!files.length || partial) && (from === only.path || inTestLocation(from))) return "uses a local file that Harvey did not read";
    for (const { path, text } of files) {
      if (looked.has(path)) continue;
      looked.add(path);
      const helper = inTestLocation(path);
      if (hasLiveAssertion(text) || ASSERTION_LIBRARY.test(text) || (helper && /\bthrow\b/.test(text))) return "uses a local file that may hold its checks";
      // A file of the code under test that does something of its own passes nothing on, so its imports decide nothing.
      for (const loaded of helper ? localLoads(text).loads.keys() : passedOn(text)) pending.push({ from: path, specifier: loaded });
    }
  }
  return undefined;
}

const RUNNER_CONFIG_NAME = /^(?:(?:vitest|jest)\.(?:config|workspace)(?:\.[\w-]+)?\.(?:[cm]?[jt]s|json)|(?:ava|playwright|cypress)\.config\.[cm]?[jt]s|karma\.conf\.[cm]?[jt]s|\.mocharc(?:\.(?:[cm]?js|jsonc?|ya?ml))?)$/;
const VITE_CONFIG_NAME = /^vite\.config\.[cm]?[jt]s$/;
// A vite config is a test runner's configuration only when it says something about tests.
const VITE_TEST_BLOCK = /vitest|\btest\s*[:,}]/;
const FILE_SELECTION_KEY = /\b(?:include|testMatch|testRegex|spec|spec_files|specPattern|testDir|roots|projects|files|workspace)\b/;
const MANIFEST_RUNNER_KEYS = ["jest", "mocha", "ava"] as const;
// What Harvey reads out of a test command, per program: the options that hand it settings or file names, and whether a
// bare argument is a file or folder to run (jest's and vitest's only filter). Anything else is left unread.
const RUNNER_ARGUMENTS: Readonly<Record<string, { selects: readonly string[]; positionals: boolean }>> = {
  vitest: { selects: ["--config", "-c", "--dir", "--root"], positionals: false },
  jest: { selects: ["--config", "-c", "--testMatch", "--test-match", "--testRegex", "--test-regex", "--rootDir", "--root-dir", "--roots"], positionals: false },
  mocha: { selects: ["--config"], positionals: true },
  ava: { selects: ["--config"], positionals: true },
  jasmine: { selects: ["--config"], positionals: true },
  tap: { selects: [], positionals: true },
  tape: { selects: [], positionals: true },
  node: { selects: [], positionals: true },
  tsx: { selects: [], positionals: true },
};
const BARE_RUNNER_FLAGS: ReadonlySet<string> = new Set(["--test", "--recursive", "--exit", "--bail", "-b", "--serial", "--verbose", "--forbid-only", "--spec", "run"]);
const VALUE_RUNNER_FLAGS: ReadonlySet<string> = new Set(["--require", "-r", "--import", "--loader", "--reporter", "-R", "--timeout", "-t"]);
const SCRIPT_READ_LIMIT = 4096;
// An argument that names only places the census reads: a test folder, or files with a test or spec ending.
const USUAL_FOLDER = /(?:^|\/)(?:test|tests|__tests__|\{(?:test|tests|__tests__)(?:,(?:test|tests|__tests__))*\})(?:\/|$)/;
const USUAL_ENDING = /(?:\.(?:test|spec|\{(?:test|spec)(?:,(?:test|spec))*\})|\{\.(?:test|spec)(?:,\.(?:test|spec))*\})\.[^/]*$/;

function namesOtherPlaces(word: string): boolean {
  const place = word.replace(/^(?:\.\/)+/, "");
  return place !== "" && place !== "." && /[*/]|\.[cm]?[jt]sx?$/.test(word) && !USUAL_FOLDER.test(place) && !USUAL_ENDING.test(place);
}

// The same places as one spelling of a jest --testMatch glob or --testRegex names them (GitLab #3995).
const PATTERN_FOLDER = /(?:^|\/|\^)(?:test|tests|__tests__)\//;
const PATTERN_ENDING = /\.(?:test|spec)\.[^/]*$/;
// Jest's own default patterns also accept a bare `test.js`, and stay on the side of the absent verdict.
const JEST_DEFAULT_REGEX = /\((?:\.\|\/|\/\|\.)\)/g;
const JEST_DEFAULT_GLOB = "?(*.)";
const PATTERN_SPELLING_LIMIT = 64;

// Each spelling that a pattern's `(a|b)` and `{a,b}` lists stand for. `undefined` past the limit, or with a bracket that
// is not closed: the pattern then counts as choosing files.
function spellings(pattern: string): string[] | undefined {
  let at = 0;
  const read = (closer: string, separator: string): string[] | undefined => {
    const done: string[] = [];
    let open = [""];
    const append = (next: string[]): boolean => {
      if (done.length + open.length * next.length > PATTERN_SPELLING_LIMIT) return false;
      open = open.flatMap((start) => next.map((end) => start + end));
      return true;
    };
    while (at < pattern.length && pattern[at] !== closer) {
      const c = pattern[at++]!;
      if (c === separator) {
        done.push(...open);
        open = [""];
      } else if (c === "(" || c === "{") {
        const end = c === "(" ? ")" : "}";
        const prefix = c === "(" ? (/^[@+?*!]$/.exec(pattern[at - 2] ?? "")?.[0] ?? "") : "";
        const inner = read(end, c === "(" ? "|" : ",");
        if (!inner || pattern[at++] !== end) return undefined;
        // `+(a|b)` and `@(a|b)` pick one; `?(…)`, `*(…)`, `!(…)` or a `?` or `*` after the group also allow none of it.
        const optional = /[?*!]/.test(prefix) || /^[?*]/.test(pattern.slice(at, at + 1));
        if (inner.length === 1 && !optional) {
          if (!append([c + inner[0]! + end])) return undefined;
          continue;
        }
        if (prefix) open = open.map((start) => start.slice(0, -1));
        if (!append(optional ? [...inner, ""] : inner)) return undefined;
      } else if (c === ")" || c === "}") {
        return undefined;
      } else if (c === "[") {
        const end = pattern.indexOf("]", at);
        if (end < 0) return undefined;
        append([pattern.slice(at - 1, end + 1)]);
        at = end + 1;
      } else {
        append([c]);
      }
    }
    return done.length + open.length > PATTERN_SPELLING_LIMIT ? undefined : [...done, ...open];
  };
  return read("", "|");
}

// A negated pattern only takes files away (a list of nothing else is judged by its caller). In a regex an unescaped dot
// is any character, and `test/?` or `test/*` need not hold the slash, so neither names a usual place (GitLab #4010).
function choosesOtherFiles(pattern: string, regex: boolean): boolean {
  if (pattern.startsWith("!")) return false;
  if (/\(\?<?!/.test(pattern)) return true;
  const read = regex ? pattern.replace(/(?<![\\[])\.(?=(?:\((?:\?:)?)?(?:test|spec))/g, "\u0001").replace(/\/(?=[?*]|\{0)/g, "\u0002") : pattern;
  const written = read.replaceAll("\\", "").replaceAll("(?:", "(").replace(JEST_DEFAULT_REGEX, ".").replaceAll(JEST_DEFAULT_GLOB, "*.");
  return !spellings(written)?.every((spelling) => PATTERN_FOLDER.test(spelling) || PATTERN_ENDING.test(spelling));
}

// GitLab #3996: how many `npm run`-like steps one test command is followed through. A longer chain is not read to its
// end, so it counts as choosing files.
const SCRIPT_FOLLOW_LIMIT = 16;
// Options that point npm, pnpm or yarn at another package's scripts, which are not this package's to follow.
const OTHER_PACKAGE = /^(?:-r|--recursive|-F|--filter|-w|-ws|--workspaces?|-C|--prefix|--dir|--cwd)(?:=|$)/;
const RUNNER_PATH = /(?:^|\/)_?(jest|vitest|mocha|ava|jasmine|tap|tape)(?:\.[cm]?js)?$/;

interface Started {
  program?: string;
  args: string[];
}

// Vitest's own entry file, which `node` can be given in place of the installed command.
const VITEST_CLI = /(?:^|\/)vitest\/dist\/cli(?:-wrapper)?\.[cm]?js$/;
const installedRunner = (path: string): string | undefined => (VITEST_CLI.test(path) ? "vitest" : RUNNER_PATH.exec(path)?.[1]);

// A runner named by its installed path is that runner.
function programNamed([program, ...args]: string[]): Started {
  const installed = program?.includes("node_modules/") ? installedRunner(program) : undefined;
  return { program: installed ?? program, args };
}

const dropFlags = (words: string[], valued: readonly string[] = []): string[] => {
  let i = 0;
  while (words[i]?.startsWith("-")) i += valued.includes(words[i]!) ? 2 : 1;
  return words.slice(i);
};

// Programs that run the command written after them.
const WRAPPERS: ReadonlySet<string> = new Set(["c8", "nyc", "dotenv", "env-cmd"]);
// The commands a wrapper's own options are read past to reach.
const STARTERS: ReadonlySet<string> = new Set(["npx", "bunx", "npm", "pnpm", "yarn", "sh", "bash", "run-s", "run-p", "npm-run-all"]);
const SCRIPT_RUNNERS: ReadonlySet<string> = new Set(["run-s", "run-p", "npm-run-all"]);
const SHELL_FILE = /\.(?:ba)?sh$/;
// npm, pnpm and yarn options that take their value as the next word.
const LAUNCHER_VALUED = ["--reporter", "--loglevel"];
const FOLDER_OPTION = /^(?:-C|--prefix|--dir|--cwd)$/;
const OWN_FOLDER = /^\.\/?$/;

// `-C .` and its like name the package's own folder, so they point at no other package's scripts.
function pastOwnFolder(words: string[]): string[] {
  const end = [...words, "--"].indexOf("--");
  return words.filter((word, i) => {
    if (i >= end) return true;
    const [flag, value] = word.split(/=(.*)/);
    if (FOLDER_OPTION.test(flag!) && OWN_FOLDER.test(value ?? words[i + 1] ?? "")) return false;
    return !(OWN_FOLDER.test(word) && FOLDER_OPTION.test(words[i - 1] ?? ""));
  });
}

// What a command runs that is read in turn: a script of the package's own, a command held in one word, or a shell file.
type Followed = { script: string; args: string[] } | { command: string } | { file: string; args: string[] } | { unread: true };
interface Following {
  follow: Followed[];
}

// The package's scripts `run-s` and its like name; `*` stands for any part of a name. More names than Harvey follows
// are not matched at all, and count as choosing files.
function namedScripts(words: string[], scripts: Readonly<Record<string, unknown>>): Followed[] {
  const names = words.filter((word) => !word.startsWith("-"));
  if (names.length > SCRIPT_FOLLOW_LIMIT) return [{ unread: true }];
  return names.flatMap((word) => {
    const [name = "", ...args] = word.split(/\s+/);
    const given = args[0] === "--" ? args.slice(1) : args;
    const matching = name.includes("*") ? Object.keys(scripts).filter((key) => matchesStars(key, name.split(/\*+/))) : Object.hasOwn(scripts, name) ? [name] : [];
    return matching.map((script) => ({ script, args: given }));
  });
}

// Whether a name holds the parts of a starred pattern in order, read once: no regex built from the project's text.
function matchesStars(name: string, parts: string[]): boolean {
  const [first = "", ...rest] = parts;
  const last = rest.pop() ?? "";
  if (name.length < first.length + last.length || !name.startsWith(first) || !name.endsWith(last)) return false;
  let at = first.length;
  return rest.every((part) => {
    const found = name.indexOf(part, at);
    at = found + part.length;
    return found >= 0 && at <= name.length - last.length;
  });
}

// `node <options> <path to a runner>`: the word before the path may be an option's value. `--test` makes every path a test.
function runnerGivenToNode(words: string[]): Started | undefined {
  const at = words.findIndex((word) => word.includes("/") && installedRunner(word) !== undefined);
  if (at < 0 || words.slice(0, at).some((word, i) => word === "--test" || (!word.startsWith("-") && !/^-[^=]*$/.test(words[i - 1] ?? "")))) return undefined;
  return { program: installedRunner(words[at]!), args: words.slice(at + 1) };
}

// The program a command really starts: through a wrapper, npx, npm, pnpm, yarn, node or a shell (GitLab #3996, #4010).
// Nothing is executed; only package.json and the package's shell files are read.
function startedProgram(words: string[], scripts: Readonly<Record<string, unknown>>): Started | Following {
  const [launcher = "", ...rest] = words;
  // `npx jest@29` starts jest. `-c` and `--call` hand npx a whole command in one word.
  const installedBy = (list: string[]): Started | Following => {
    for (let i = 0; list[i]?.startsWith("-") && list[i] !== "--"; i += list[i] === "-p" || list[i] === "--package" ? 2 : 1) {
      const [flag, inline] = list[i]!.split(/=(.*)/);
      if (flag === "-c" || flag === "--call") return { follow: [{ command: inline ?? list[i + 1] ?? "" }] };
    }
    return startedProgram(dropFlags(list, ["-p", "--package"]).map((word, i) => (i === 0 ? word.replace(/(?<=.)@[^@/]*$/, "") : word)), scripts);
  };
  const ownScript = (name: string | undefined): name is string => name !== undefined && Object.hasOwn(scripts, name);
  if (launcher === "npx" || launcher === "bunx") return installedBy(rest);
  if (WRAPPERS.has(launcher)) {
    const at = rest.findIndex((word) => STARTERS.has(word) || Object.hasOwn(RUNNER_ARGUMENTS, word) || SHELL_FILE.test(word) || (word.includes("node_modules/") && installedRunner(word) !== undefined));
    return at < 0 ? { args: [] } : startedProgram(rest.slice(at), scripts);
  }
  if (SCRIPT_RUNNERS.has(launcher)) return { follow: namedScripts(rest, scripts) };
  if (launcher === "sh" || launcher === "bash") {
    const [file, ...args] = dropFlags(rest);
    if (rest.slice(0, rest.length - (file === undefined ? 0 : args.length + 1)).some((flag) => /^-[a-z]*c$/.test(flag))) return { follow: [{ command: file ?? "" }] };
    return file === undefined ? { args: [] } : { follow: [{ file, args }] };
  }
  if (SHELL_FILE.test(launcher)) return { follow: [{ file: launcher, args: rest }] };
  if (launcher === "npm" || launcher === "pnpm" || launcher === "yarn") {
    const own = pastOwnFolder(rest);
    // npm reads its options anywhere before `--`; pnpm and yarn only before the command.
    const options = launcher === "npm" ? own.slice(0, [...own, "--"].indexOf("--")) : own.slice(0, own.length - dropFlags(own, LAUNCHER_VALUED).length);
    if (options.some((word) => OTHER_PACKAGE.test(word))) return { args: [] };
    const past = dropFlags(own, LAUNCHER_VALUED);
    const [command, ...after] = past;
    if (command === "exec" || command === (launcher === "npm" ? "x" : "dlx")) return installedBy(after);
    const running = command === "run" || (launcher === "npm" && command === "run-script");
    const started = running ? dropFlags(after, LAUNCHER_VALUED) : past;
    const [name, ...given] = started;
    if (launcher === "npm") {
      // npm hands a script only what follows `--`.
      return running && ownScript(name) ? { follow: [{ script: name, args: given.includes("--") ? given.slice(given.indexOf("--") + 1) : [] }] } : { args: [] };
    }
    return ownScript(name) ? { follow: [{ script: name, args: given[0] === "--" ? given.slice(1) : given }] } : startedProgram(started, scripts);
  }
  if (launcher === "node") {
    const runner = runnerGivenToNode(rest);
    if (runner) return runner;
  }
  return programNamed(words);
}

// Whether these arguments give the program settings, or files outside the places the census reads. `plain` judges a
// jest pattern as `plainlyNamesTestFiles` needs it: by whether it mentions test or spec.
function argumentsNameTestFiles({ program, args }: Started, plain = false): boolean {
  const known = program !== undefined && Object.hasOwn(RUNNER_ARGUMENTS, program) ? RUNNER_ARGUMENTS[program]! : undefined;
  // node and tsx run whatever script they are given unless --test makes them a test runner.
  if (!known || ((program === "node" || program === "tsx") && !nodeRunsTests(args))) return false;
  let readable = known.positionals;
  // Jest matches every other file when all its globs are negated.
  const globs: string[] = [];
  const onlyNegated = (): boolean => globs.length > 0 && globs.every((glob) => glob.startsWith("!"));
  for (let i = 0; i < args.length; i++) {
    const word = args[i]!.replace(/^--spec=/, "");
    const [flag, inline] = word.split(/=(.*)/);
    const pattern = known.selects.includes(flag!) && /^--test-?(?:[Mm]atch|[Rr]egex)$/.test(flag!);
    // A jest pattern may name only what the census already reads. It takes several values, up to the next option.
    if (pattern && !plain) {
      const values = inline === undefined ? [] : [inline];
      while (inline === undefined && args[i + 1] !== undefined && !/^(?:-|&|\d*(?:>|<(?!rootDir>)))/.test(args[i + 1]!)) values.push(args[++i]!);
      const regex = /regex/i.test(flag!);
      if (!regex) globs.push(...values);
      if (values.some((value) => choosesOtherFiles(value, regex))) return true;
      continue;
    }
    if (/[<>$()]/.test(word)) return onlyNegated();
    if (pattern) return !/test|spec/i.test(inline ?? args[i + 1] ?? "test");
    if (known.selects.includes(flag!)) return true;
    if (VALUE_RUNNER_FLAGS.has(word)) i++;
    else if (word.startsWith("-") && !word.includes("=") && !BARE_RUNNER_FLAGS.has(word)) readable = false;
    else if (readable && !word.startsWith("-") && !word.startsWith("!") && namesOtherPlaces(word)) return true;
  }
  return onlyNegated();
}

const unquoted = (words: readonly string[]): string[] => words.map((word) => word.replace(/["']/g, ""));

// Also past the words a shell allows before a command.
const pastEnvironment = (words: string[]): string[] => {
  while (/^(?:cross-env|exec|time|then|do|else)$|^\w+=/.test(words[0] ?? "")) words.shift();
  return words;
};

// The first reading: split at every separator and every space, inside quotes too. That reaches a command held in a
// quoted argument (`sh -c "cd x && mocha checks/*.js"`), and it is kept as it was so that no script it answers for can
// go back to "no test suite" when the closer reading below changes.
function plainlyNamesTestFiles(script: string): boolean {
  return script.split(/&&|\|\||[;|]/).some((segment) => {
    const [program, ...args] = pastEnvironment(unquoted(segment.trim().split(/\s+/)));
    return argumentsNameTestFiles({ program, args }, true);
  });
}

// The commands of a script and the words of a command, as the shell splits them: quoted text is never split.
const COMMAND = /(?:\\.|"(?:\\.|[^"\\])*"|'[^']*'|(?<!&)&(?!&)|[^;|&"'\\])+/gs;
// The same, also split where a single `&` sends a command to the background (a redirect's `&` is kept).
const BACKGROUNDED = /(?:\\.|"(?:\\.|[^"\\])*"|'[^']*'|(?<=[<>])&(?!&)|(?<!&)&(?=>)|[^;|&"'\\])+/gs;
const WORD = /(?:\\.|"(?:\\.|[^"\\])*"|'[^']*'|[^\s"'\\])+/gs;
// One level of quoting, as the shell removes it: the quotes inside a quoted command are that command's own.
const shellWord = (word: string): string => word.replace(/"((?:\\.|[^"\\])*)"|'([^']*)'/gs, "$1$2");

// `(jest --config c.json)` runs in a subshell: a bracket a word does not close or open itself is the subshell's.
function pastSubshell(words: string[]): string[] {
  const count = (word: string, mark: string): number => word.split(mark).length - 1;
  const last = words.length - 1;
  return words.map((word, i) => {
    let read = i === 0 ? word.replace(/^\(+/, "") : word;
    while (i === last && read.endsWith(")") && count(read, ")") > count(read, "(")) read = read.slice(0, -1);
    return read;
  }).filter((word) => word !== "");
}

// What a script's reading needs of its package: its scripts and its shell files.
interface PackageCommands {
  scripts: Readonly<Record<string, unknown>>;
  shellFile: (path: string) => string | undefined;
}

// Each line of a shell file is read as a command of its own. A missing or long file, or one handed arguments, answers
// that it chooses files, which is the not-assessed side.
function shellFileNamesTestFiles({ file, args }: { file: string; args: string[] }, own: PackageCommands, follow: { left: number }): boolean {
  const text = own.shellFile(file.replace(/^(?:\.\/)+/, ""));
  if (args.length || text === undefined || text.length > SCRIPT_READ_LIMIT) return true;
  return text.replace(/\\\r?\n/g, " ").split(/\r?\n/).some((line) => !/^\s*(?:#|$)/.test(line) && scriptNamesTestFiles(line.trim(), own, [], follow));
}

function segmentNamesTestFiles(segment: string, extra: readonly string[], own: PackageCommands, follow: { left: number }): boolean {
  const words = pastSubshell((segment.match(WORD) ?? []).map(shellWord));
  const started = startedProgram(pastEnvironment([...words, ...extra]), own.scripts);
  if (!("follow" in started)) return argumentsNameTestFiles(started);
  return started.follow.some((next) => {
    if (follow.left-- <= 0 || "unread" in next) return true;
    if ("file" in next) return shellFileNamesTestFiles(next, own, follow);
    const body = "script" in next ? own.scripts[next.script] : next.command;
    return typeof body === "string" && scriptNamesTestFiles(body, own, "script" in next ? next.args : [], follow);
  });
}

// Whether the test command gives a runner settings, or files outside the places the census reads, by any reading.
// `extra` is what the command that runs this script adds to the end of it.
function scriptNamesTestFiles(script: string, own: PackageCommands, extra: readonly string[] = [], follow = { left: SCRIPT_FOLLOW_LIMIT }): boolean {
  if (script.length > SCRIPT_READ_LIMIT) return false;
  if (plainlyNamesTestFiles(script)) return true;
  const commands: string[] = script.match(COMMAND) ?? [];
  const apart = (script.match(BACKGROUNDED) ?? []).filter((command) => !commands.includes(command));
  return [commands, apart].some((list) => list.some((command, i) => segmentNamesTestFiles(command, i === list.length - 1 ? extra : [], own, follow)));
}

// Controls, direction and other format marks, unpaired surrogates, and line and paragraph separators.
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu;

// GitLab #3641: an ordinary word held as a credential (a local default password) is also a name projects use.
// GitLab #2433: the audit runner, which reads what this command wrote, decides where such a word stays.
const withheldValues = (): string[] => heldCredentials().filter((value) => !isOrdinaryHeld(value));

// GitLab #3641: the one way M8 quotes text the audited project chose. On one line with none of the above, and `undefined`
// when the redactor would hide any of it or it is longer than `limit`: the caller then says so in its own words.
function printable(text: string, limit: number, held = withheldValues()): string | undefined {
  const plain = stripTerminalControls(text);
  const line = plain.replace(UNPRINTABLE, "");
  // Text that holds controls is also read each way redactTerminalText reads it (GitLab #3614).
  if (plain !== text && redactTerminalText(text, heldRedactor(held, redactSecrets)) !== plain) return undefined;
  // So is what the removal left before GitLab #4025: an 8-bit opener's link stood in it with its address.
  const former = withFormerRemoval(text);
  if (former !== plain && [former, former.replace(UNPRINTABLE, "")].some((left) => redactSecrets(left, held) !== left)) return undefined;
  // What is returned also went through the shared step for quoted text, which source-text discovery reads as its end.
  return line.length <= limit && redactSecrets(line, held) === line ? redactedPath(line) : undefined;
}

export const projectText = (text: string, limit = 1000): string => printable(text, limit) ?? "[text not printed]";

// An encoded path keeps what a terminal sequence carries, so a path is read twice: with the sequences removed, and with
// only the unprintable characters removed.
function passesAsPath(path: string, held: string[]): boolean {
  const carried = path.replace(UNPRINTABLE, "");
  return printable(path, 512, held) !== undefined && redactSecrets(carried, held) === carried;
}

// What a reader does not see as written: controls, direction and other format marks, unpaired surrogates, private and
// unassigned code points, line and paragraph separators, and characters that are drawn as nothing.
const NOT_SHOWN = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;

// How a path that passed those checks is printed (GitLab #3641): as written, and percent-encoded only when it holds a
// character that does not show. This is the one place that chooses between the two.
const printedPathForm = (path: string): string => (NOT_SHOWN.test(path) ? encodedTargetPath(path.replace(/\p{Cs}/gu, "\ufffd")) : path);

/** Paths the project chose, as a sentence prints them. */
export function projectPaths(paths: readonly string[]): string[] {
  const held = withheldValues();
  // The printed form goes through the shared step for quoted paths too, which source-text discovery reads as its end.
  return paths.map((path) => (passesAsPath(path, held) ? redactedPath(printedPathForm(path)) : "[path not printed]"));
}
export const projectPath = (path: string): string => projectPaths([path])[0]!;

/** GitLab#4211: the sentence that ends a list holding the first ROW_PATHS_NAMED of `total` entries, as the M4-99 row does. */
export function unnamedEntries(total: number, what: string): string[] {
  return total > ROW_PATHS_NAMED ? [`${total - ROW_PATHS_NAMED} more ${what} are not named here (${total} in all), so that this row stays short enough to read; what they lead to is not assessed either`] : [];
}

/** sourceGapEntries' bound for a caller that words and masks its own entries: every other gap and ROW_PATHS_NAMED source aliases, then the count of the rest. */
export function boundedSourceGaps(gaps: readonly SourceInventoryGap[]): { named: SourceInventoryGap[]; unnamed: string[] } {
  let aliases = 0;
  const named = gaps.filter((gap) => gap.kind !== "source-alias" || ++aliases <= ROW_PATHS_NAMED);
  return { named, unnamed: unnamedEntries(aliases, "source alias(es)") };
}

/** A folder as a command to copy names it: its real name, and `undefined` when that would need quoting or hiding. */
export function commandFolder(directory: string): string | undefined {
  return /^(?!-)[A-Za-z0-9/._@-]+$/.test(directory) ? printable(directory, 512) : undefined;
}

/** A workspace's id as a sentence prints it: the id holds its folder. */
export function projectWorkspaceId(id: string): string {
  const [, dir = id, configuration = ""] = /^workspace:(.*?)(:configuration-[0-9a-f]{12})?$/s.exec(id) ?? [];
  return `workspace:${projectPath(dir)}${configuration}`;
}

// A script name is quoted only as written: one that needs anything removed is not named at all.
const scriptName = (name: string): string | undefined => (/^[A-Za-z0-9:_.@/*+=, -]{1,64}$/.test(name) && printable(name, 64) === name ? name : undefined);
const namedScript = (name: string, owner: string): string => (scriptName(name) === undefined ? `${owner} test script` : `${owner} "${name}" script`);

/** A project-chosen script name as it may be printed. */
export function scriptLabel(name: string): string {
  return scriptName(name) === undefined ? "a test script" : `the "${name}" script`;
}

/** What, beside the file names the census reads, may tell a test runner which files are tests (GitLab #3612). */
interface TestSelection {
  namedBy: string[];
  choosesFiles: boolean;
}

/** The names of files that can hold a runner's settings or its command, for a caller that reads only those. */
export const mayHoldTestSettings = (path: string): boolean => (!path.includes("/") && /(?:config|conf|rc|workspace|jasmine)[.\w-]*$/.test(path)) || path === "spec/support/jasmine.json" || SHELL_FILE.test(path);

// Settings that take theirs from another local file, where Harvey does not follow them. One whitespace run at a time:
// two around an optional parenthesis took quadratic time on a long blank line in a scanned file.
const SETTINGS_ELSEWHERE = /(?:\brequire\s*\(|\bfrom|\bimport(?:\s*\()?|\b(?:extends|preset)["']?\s*:)\s*["'](?:\.{1,2}\/|<rootDir>)/;

/**
 * GitLab #3642: the same question for one package of a larger repository. Only settings that choose files, or take
 * them from another local file, leave it open: a preset from an installed package keeps the absent verdict.
 */
export function packageTestGapReason(pkg: PackageJsonForTestDetection | undefined, files: readonly { path: string; text?: string }[], testFiles: readonly { path: string; text: string }[], candidates: readonly { path: string; text: string }[], read?: (path: string) => string | undefined): string | undefined {
  const selection = testSelection(pkg, files);
  const manifestSettings = MANIFEST_RUNNER_KEYS.map((key) => JSON.stringify((pkg as Record<string, unknown> | undefined)?.[key]) ?? "");
  // Only what a runner reads as its settings: an ordinary tsconfig or lint file extending a local one chooses no test.
  const settingsTexts = files.filter((file) => isRunnerSettings(file.path, file.text)).map((file) => file.text ?? "");
  const open = selection.choosesFiles || [...manifestSettings, ...settingsTexts].some((text) => SETTINGS_ELSEWHERE.test(text));
  return (read && helperCheckGapReason(testFiles, read, "package")) ?? testSelectionGapReason(open ? selection : { namedBy: [], choosesFiles: false }, testFiles, candidates, "package");
}

// A file a test runner reads as its own settings; `path` is relative to the folder the runner is started in.
function isRunnerSettings(path: string, text: string | undefined): boolean {
  if (path === "spec/support/jasmine.json") return true;
  return !path.includes("/") && (RUNNER_CONFIG_NAME.test(path) || (VITE_CONFIG_NAME.test(path) && (text === undefined || VITE_TEST_BLOCK.test(text))));
}

// `rootFiles` are the files of the scanned folder; `text` is undefined for one that could not be read.
export function testSelection(pkg: PackageJsonForTestDetection | undefined, rootFiles: readonly { path: string; text?: string }[]): TestSelection {
  const namedBy: string[] = [];
  let choosesFiles = false;
  for (const { path, text } of rootFiles) {
    if (!isRunnerSettings(path, text)) continue;
    namedBy.push(projectPath(path));
    choosesFiles ||= text === undefined || FILE_SELECTION_KEY.test(text);
  }
  for (const key of MANIFEST_RUNNER_KEYS) {
    const value = (pkg as Record<string, unknown> | undefined)?.[key];
    if (value === undefined) continue;
    namedBy.push(`the "${key}" settings in package.json`);
    choosesFiles ||= FILE_SELECTION_KEY.test(JSON.stringify(value));
  }
  const script: unknown = pkg?.scripts?.test;
  const shellFile = (path: string): string | undefined => rootFiles.find((file) => file.path === path)?.text;
  if (typeof script === "string" && scriptNamesTestFiles(script, { scripts: pkg!.scripts!, shellFile })) {
    namedBy.push(`${scriptLabel("test")} in package.json`);
    choosesFiles = true;
  }
  return { namedBy, choosesFiles };
}

/**
 * GitLab #3612: the reason to report a gap in place of "no automated test suite". With nothing counted, any runner
 * configuration may collect files the census does not name as tests; with a lone placeholder, one that chooses files may.
 */
export function testSelectionGapReason(selection: TestSelection, testFiles: readonly { path: string; text: string }[], candidates: readonly { path: string; text: string }[] = [], subject: "project" | "package" = "project"): string | undefined {
  const lonePlaceholder = testFiles.length === 1 && isPlaceholderSpec(testFiles[0]!.text).placeholder;
  // A test folder whose files load a runner, none of them read as a test: Harvey may be missing how they call it.
  const unread = candidates.filter((file) => countedByFolderAlone(file.path) && RUNNER_IMPORT.test(file.text) && !isCensusTestFile(file.path, file.text));
  if (unread.length && (testFiles.length === 0 || (lonePlaceholder && countedByFolderAlone(testFiles[0]!.path)))) {
    return `${unread.length} file${unread.length === 1 ? "" : "s"} in a test folder (the first: ${projectPath(unread[0]!.path)}) load${unread.length === 1 ? "s" : ""} a test runner, and Harvey read no test in ${unread.length === 1 ? "it" : "them"}, so whether this ${subject} has an automated test suite is not assessed, not absent`;
  }
  if (!selection.namedBy.length || (testFiles.length > 0 && !(lonePlaceholder && selection.choosesFiles))) return undefined;
  const counted = testFiles.length === 0 ? "no file Harvey recognises as a test" : `only one placeholder test file (${projectPath(testFiles[0]!.path)})`;
  return `${selection.namedBy.join(", ")} may tell the test runner to run files that Harvey does not recognise as tests by their name or folder, and Harvey found ${counted}, so whether this ${subject} has an automated test suite is not assessed, not absent`;
}

export function testSelectionGapModuleRecord(reason: string): { status: "partial"; note: string; falsifier: string } {
  // The census itself, so files it leaves out (declaration files, excluded folders) do not read as the gap being gone.
  const falsifier = `out=$(pnpm --silent mutation-scan "$TARGET" --detect-only) || exit 127; case $out in *"Not assessed, not absent"*) exit 1;; esac`;
  return { status: "partial", note: `Not assessed, not absent: ${reason}. No "no automated test suite" finding is raised. [MEASURED by the mutation scan's count of test files; falsifier, run in Harvey's folder with TARGET set to the scanned folder: ${falsifier}]`, falsifier };
}

// `testFiles` is the census of the target's actual test files (isSuiteTestFile). Omit it to get the pre-#252 harness-only detection (used by unit
// tests that only exercise the package.json rules); the CLI always passes it.
function censusGapReason(unreadable: number): string {
  return `the test census found no test source file it could read that makes a suite (none, or only a placeholder), but it could not read ${unreadable} path${unreadable === 1 ? "" : "s"} that may hold tests, so whether this tree has an automated test suite is not assessed, not absent`;
}

export function detectNoTestSuite(
  pkg: PackageJsonForTestDetection | undefined,
  hasStrykerConfig: boolean,
  testFiles?: readonly { path: string; text: string }[],
  manifestUnreadable?: string,
  unreadableTestPaths: readonly string[] = [],
): { missing: boolean; reason?: string; censusIncomplete?: boolean } {
  const testScript = pkg?.scripts?.test;
  const hasRealTestScript = !!testScript && !PLACEHOLDER_TEST_SCRIPT.test(testScript);
  const deps = { ...pkg?.dependencies, ...pkg?.devDependencies };
  const hasRunnerDep = KNOWN_TEST_RUNNER_DEPS.some((d) => d in deps) || (testScript?.includes("--test") ?? false);
  // GitLab #2597 (479-R1-1): "ZERO test files" and "the ONLY test file is a placeholder" are claims about the whole tree.
  // When the census could not read paths that may hold tests (a test-named file, or a folder), it did not see the whole
  // tree, so the verdict is a measurement gap (the caller emits no M8-00), not suite-absent.
  const censusGap = unreadableTestPaths.length > 0;
  if (!pkg && manifestUnreadable && !hasStrykerConfig && testFiles?.length === 0) {
    if (censusGap) return { missing: false, censusIncomplete: true, reason: censusGapReason(unreadableTestPaths.length) };
    return { missing: true, reason: `package.json ${manifestUnreadable}, so its test script and dependencies were not read; the tree also contains ZERO test source files, which makes the suite absent whatever the manifest declares` };
  }
  if (!hasRealTestScript && !hasRunnerDep && !hasStrykerConfig) {
    const reason = [
      pkg ? (testScript ? `"scripts.test" is the npm-init placeholder ("${projectText(testScript, 200)}")` : `no "scripts.test" in package.json`) : manifestUnreadable ? `package.json ${manifestUnreadable}, so its test script and dependencies were not read` : "no package.json found",
      "no known test-runner dependency (vitest/jest/mocha/ava/...)",
      "no stryker.conf.* found",
    ].join("; ");
    return { missing: true, reason };
  }

  // #252: harness present — now check it has a meaningful suite behind it.
  if (testFiles) {
    if (testFiles.length === 0) {
      if (censusGap) return { missing: false, censusIncomplete: true, reason: censusGapReason(unreadableTestPaths.length) };
      return { missing: true, reason: "a test harness is configured (test script / runner dependency / stryker config) but the tree contains ZERO test files — a runner with nothing to run counts as suite absent (#252)" };
    }
    if (testFiles.length === 1) {
      const only = testFiles[0]!;
      const verdict = isPlaceholderSpec(only.text);
      if (verdict.placeholder && !isPlainAssertionScript(only)) {
        if (censusGap) return { missing: false, censusIncomplete: true, reason: censusGapReason(unreadableTestPaths.length) };
        return { missing: true, reason: `the harness's ONLY test file (${projectPath(only.path)}) is a placeholder/smoke spec: ${verdict.why} — a single placeholder counts as suite absent (#252)` };
      }
    }
  }
  return { missing: false };
}

// GitLab #1681: a package.json that is present but not a JSON object hides the test script and runner
// dependencies, so a tree that has test files and no Stryker config can neither be called suite-absent
// (M8-00 would be a false zero-coverage High) nor measured. It is disclosed as a gap naming the manifest.
export function invalidManifestFinding(manifestUnreadable: string, testFileCount: number): Finding {
  return {
    id: "M8-MANIFEST-00",
    status: "Open",
    category: "Test quality",
    title: "Mutation coverage not assessed — package.json is unreadable",
    severity: "Medium",
    confidence: "Confirmed",
    taxonomy: "M8 — Manifest unreadable, test suite not assessed",
    location: "package.json",
    evidence: `package.json ${manifestUnreadable}, so Harvey could not read its test script or test-runner dependencies, and no stryker.conf.* is present. The tree holds ${testFileCount} test source file(s), but without the manifest Harvey cannot tell how the suite is run, so mutation testing was not attempted — this is a measurement gap, NOT an absent suite.`,
    impact: "M8 could not measure this codebase, and the suite may in fact be well covered — reported as a coverage gap rather than a false 'no automated test suite' (which would read as zero coverage on a tested codebase).",
    fix: "Repair package.json so it parses as a JSON object, then re-run M8.",
    value: 3,
    ease: 5,
    safety: 5,
  };
}

export function invalidManifestModuleRecord(manifestUnreadable: string, testFileCount: number): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `package.json ${manifestUnreadable}; ${testFileCount} test source file(s) exist but their runner could not be determined, so M8 here is a measurement GAP, not suite-absent (#1681). Repair package.json and re-run M8.`,
  };
}

/**
 * GitLab #2597 (479-R1-1): the module record for a tree whose test census could not read paths that may hold tests and found
 * no suite in the rest. There is no M8-00 beside it: the paths are named by the `M8-UNREAD-00` row, and the note says the
 * suite is not assessed, not absent.
 */
export function testCensusGapModuleRecord(reason: string): { status: "partial"; note: string } {
  return { status: "partial", note: `Not assessed, not absent: ${reason}. No "no automated test suite" finding is raised on a census this incomplete.` };
}

export function noTestSuiteFinding(reason: string): Finding {
  return {
    id: "M8-00",
    status: "Open",
    category: "Test quality",
    title: "No automated test suite — mutation coverage undefined",
    severity: "High",
    confidence: "Confirmed",
    taxonomy: "M8 — No automated test suite",
    location: "package.json",
    evidence: `${reason}.`,
    impact: "Zero automated regression coverage on a codebase in scope for a security/quality audit — mutation testing (or any other coverage metric) has nothing to measure.",
    fix: "Add a test suite (start with the auth, tenant-isolation, and money-critical paths), then wire Stryker so mutation testing can measure it.",
    value: 5,
    ease: 2,
    safety: 5,
  };
}

// #754: `noSuite: true` distinguishes this verdict from the genuine measurement-gap records below
// (root-workspace-unreachable #623, dry-run failure #503, degraded ladder #513, scoped subset
// #504) — a suite that never existed has nothing left to measure, so the M8-00 finding above IS
// the complete verdict, not a partial one. The M8 probe reads this flag to record `status: "ran"`
// while every other moduleRecord shape here still reads `partial`.
export function noTestSuiteModuleRecord(reason: string): { status: "partial"; note: string; noSuite: true } {
  return { status: "partial", note: `No automated test suite found (${reason}) — mutation scan could not run.`, noSuite: true };
}

// #623: a per-app invocation on a workspace monorepo whose test config lives at the ROOT (a vitest
// `workspace`/`projects` config, root `test:*` scripts) finds no test script/runner in the APP's
// own package.json and would falsely report "no automated test suite" — the ATC engagement's app
// (apps/main) has no scripts.test but the monorepo root runs a substantial vitest workspace. A root
// suite that covers the app is NOT suite-absence; it is a suite this per-app path cannot invoke.
// Detect it from the target's ancestors so the CLI emits a distinct "measurement gap" verdict
// (M8-04) rather than the M8-00 zero-coverage finding.
export interface AncestorTestSignals {
  dir: string;
  pkg?: PackageJsonForTestDetection;
  hasPnpmWorkspaceYaml: boolean;
  // A vitest.workspace.* file, or a vitest config declaring `projects`/`workspace` — the shape of a
  // multi-project root whose suite is invoked from the root, not per-package.
  hasVitestWorkspaceConfig: boolean;
  // The repo root marker — the ancestor walk stops here so it never climbs past the repository.
  hasGit: boolean;
}

// Callers receive this as the inferred return of detectRootWorkspaceTestSuite / the param of the
// finding+record builders — no name needs exporting.
interface RootWorkspaceTestSuite {
  root: string;
  // How many folders above the target `root` is: sentences name it that way, never by its path on this machine.
  levels: number;
  reason: string;
}

export const folderAbove = (levels: number): string => Array<string>(levels).fill("..").join("/");

function ancestorTestSuite(a: AncestorTestSignals): string | undefined {
  if (a.hasVitestWorkspaceConfig) return "a vitest workspace/projects config";
  const scripts = a.pkg?.scripts ?? {};
  const testScript = Object.entries(scripts).find(([k, v]) => TEST_SCRIPT_KEY.test(k) && !PLACEHOLDER_TEST_SCRIPT.test(v));
  if (testScript) return namedScript(testScript[0], "a root");
  const deps = { ...a.pkg?.dependencies, ...a.pkg?.devDependencies };
  const dep = KNOWN_TEST_RUNNER_DEPS.find((d) => d in deps);
  if (dep) return `a root ${dep} dependency`;
  return undefined;
}

function isWorkspaceRoot(a: AncestorTestSignals): string | undefined {
  if (a.pkg?.workspaces) return "package.json workspaces";
  if (a.hasPnpmWorkspaceYaml) return "pnpm-workspace.yaml";
  if (a.hasVitestWorkspaceConfig) return "a vitest workspace config";
  return undefined;
}

// `ancestors` are the target's ancestors nearest-first (excluding the target itself); the caller
// bounds the walk at the repo root (a `.git`-bearing dir).
export function detectRootWorkspaceTestSuite(ancestors: readonly AncestorTestSignals[]): RootWorkspaceTestSuite | undefined {
  for (const [index, a] of ancestors.entries()) {
    const rootMarker = isWorkspaceRoot(a);
    const suite = ancestorTestSuite(a);
    if (rootMarker && suite) return { root: a.dir, levels: index + 1, reason: `${suite}; ${rootMarker} marks it a monorepo root` };
    if (a.hasGit) break;
  }
  return undefined;
}

export function rootWorkspaceTestFinding(info: RootWorkspaceTestSuite): Finding {
  return {
    id: "M8-04",
    status: "Open",
    category: "Test quality",
    title: "Test suite lives at the monorepo root — per-app mutation scan could not reach it",
    severity: "Medium",
    confidence: "Confirmed",
    taxonomy: "M8 — Root-workspace test suite not reachable per-app",
    location: "package.json",
    evidence: `This package declares no test script/runner of its own, but a workspace-root test suite was detected at ${folderAbove(info.levels)} from the scanned folder (${info.reason}). A per-app mutation scan runs only this package, so it cannot execute the root suite — this is a measurement gap, NOT an absent suite.`,
    impact: "M8 could not measure this app from a per-app invocation, and the app may in fact be covered by the root workspace suite — reported as a coverage gap rather than a false 'no automated test suite' (which would read as zero coverage on a tested app).",
    fix: "Run M8 from the monorepo root with the root test command, scoping the mutate globs to this app (e.g. select this app's project in the root vitest workspace), so the root suite's coverage of the app is measured.",
    value: 3,
    ease: 3,
    safety: 5,
  };
}

export function rootWorkspaceTestModuleRecord(info: RootWorkspaceTestSuite): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `A workspace-root test suite was detected at ${folderAbove(info.levels)} from the scanned folder (${info.reason}) but this per-app invocation cannot run it — M8 here is a measurement GAP, not suite-absent (#623). Re-run M8 from the monorepo root (scoping mutate globs to this app) to measure it.`,
  };
}

// #932: the inverse of #623 — a monorepo ROOT invoked directly whose own package.json carries no
// test script/runner dep (all detectNoTestSuite looks at), while its WORKSPACES carry the actual
// suites (documenso: root has neither, packages/lib declares `"test": "vitest run"`, 128 tracked
// spec/test files). Reuses the same script/dep check ancestorTestSuite already applies climbing
// UP from an app to its root, applied instead to each of the root's own workspace children.
// Callers receive this as the inferred return of detectWorkspaceTestSuites / the param of the
// finding+record builders — no name needs exporting (mirrors RootWorkspaceTestSuite above).
interface WorkspaceTestSuite {
  path: string;
  reason: string;
}

function workspaceOwnTestSuite(pkg: PackageJsonForTestDetection | undefined): string | undefined {
  const scripts = pkg?.scripts ?? {};
  const testScript = Object.entries(scripts).find(([k, v]) => TEST_SCRIPT_KEY.test(k) && !PLACEHOLDER_TEST_SCRIPT.test(v));
  if (testScript) return namedScript(testScript[0], "a");
  const deps = { ...pkg?.dependencies, ...pkg?.devDependencies };
  const dep = KNOWN_TEST_RUNNER_DEPS.find((d) => d in deps);
  if (dep) return `a ${dep} dependency`;
  return undefined;
}

// `workspaces` are the target's OWN workspace children (e.g. from discoverTargets), each paired
// with its own package.json (or undefined if unreadable) — a pure filesystem-facts-in transform,
// same split as detectRootWorkspaceTestSuite above.
export function detectWorkspaceTestSuites(workspaces: readonly { path: string; pkg?: PackageJsonForTestDetection }[]): WorkspaceTestSuite[] {
  const found: WorkspaceTestSuite[] = [];
  for (const w of workspaces) {
    const reason = workspaceOwnTestSuite(w.pkg);
    if (reason) found.push({ path: w.path, reason });
  }
  return found;
}

export function workspaceTestSuiteFinding(suites: readonly WorkspaceTestSuite[]): Finding {
  const examples = suites.slice(0, 5).map((s) => `${projectPath(s.path)} (${s.reason})`).join(", ");
  const more = suites.length > 5 ? `, +${suites.length - 5} more` : "";
  return {
    id: "M8-04",
    status: "Open",
    category: "Test quality",
    title: "Test suites live in workspaces — root-level mutation scan could not reach them",
    severity: "Medium",
    confidence: "Confirmed",
    taxonomy: "M8 — Root-workspace test suite not reachable per-app",
    location: "package.json",
    evidence: `This monorepo root declares no test script/runner of its own, but ${suites.length} workspace(s) carry their own test suite: ${examples}${more}. A root-level mutation scan runs only the root, so it cannot execute any workspace's suite — this is a measurement gap, NOT an absent suite.`,
    impact: "M8 could not measure this monorepo from a root-level invocation, and the workspaces above may in fact be well covered — reported as a coverage gap rather than a false 'no automated test suite' (which would read as zero coverage on a tested monorepo).",
    fix: "Re-run M8 per workspace (pnpm mutation-scan <workspace-path>) so each workspace's own suite is measured.",
    value: 3,
    ease: 3,
    safety: 5,
  };
}

export function workspaceTestSuiteModuleRecord(suites: readonly WorkspaceTestSuite[]): { status: "partial"; note: string } {
  const names = projectPaths(suites.map((s) => s.path)).join(", ");
  return {
    status: "partial",
    note: `${suites.length} workspace(s) carry their own test suite (${names}) but this root-level invocation cannot run them — M8 here is a measurement GAP, not suite-absent (#932). Re-run M8 per workspace to measure it.`,
  };
}

// #655: closes the #623 measurement gap — rather than only DISCLOSING that the app's suite lives
// at the workspace root, the CLI now invokes Stryker there. scaffoldStrykerConfig's mutate globs
// are relative to wherever Stryker's cwd is; a per-app scaffold (cwd = the app) produces app-
// relative globs like "src/**/*.{...}", but a root-scoped run's cwd is the WORKSPACE ROOT, so those
// same globs must be re-rooted under the app's path from the root or Stryker would mutate the
// entire monorepo instead of just this app. The negated exclusion globs (test/spec/d.ts/
// node_modules) stay as-is — they are not app-specific, and re-rooting them would only narrow what
// they exclude, not what they scope to.
export function rootScopedMutateGlobs(appRelFromRoot: string, appGlobs: readonly string[]): string[] {
  return appGlobs.map((g) => (g.startsWith("!") ? g : `${appRelFromRoot}/${g}`));
}

// #655: the flip side of rootScopedMutateGlobs — a root-scoped run's report keys files relative to
// the root cwd it executed from (e.g. "apps/foo/src/x.ts"). Stripping the app's root-relative
// prefix lets the rest of the pipeline (summarizeMutationReport, verifyMutationScope, the CLI's
// output shaping) treat the result exactly like an ordinary per-app run's target-relative report,
// with no separate code path. A key that does NOT carry the prefix is outside the app's scoped
// mutate globs — Stryker should never produce one since it only mutates matched files, so it is
// dropped rather than silently mis-attributed to this app, and the caller is told how many/which.
export function reRootReportToApp(report: StrykerReport, appRelFromRoot: string): { report: StrykerReport; dropped: string[] } {
  const prefix = `${appRelFromRoot}/`;
  const files: Record<string, StrykerFileReport> = {};
  const dropped: string[] = [];
  for (const [key, val] of Object.entries(report.files)) {
    if (key.startsWith(prefix)) files[key.slice(prefix.length)] = val;
    else dropped.push(key);
  }
  // #1530: `report.config.mutate` is Stryker's own echoed-back EFFECTIVE config (#1076) — it still
  // carries rootScopedMutateGlobs' ROOT-relative globs (e.g. "apps/foo/src/**") after this function
  // re-roots `files` to app-relative keys ("src/**"). Left alone, mutation-scan.ts's #504 scope
  // check reads config.mutate FIRST (configMutateGlobs, before the reference-config fallback) and
  // compares it against the now app-relative file keys — every file fails to match its own scope's
  // glob, so a real, fully-covered root-scoped run reports "covered 0 file(s) matched" as if it ran
  // outside its own scope. MEASURED live (#1530): a purpose-built root-scoped fixture run showed
  // exactly this — 2/2 files actually mutated and reported, #504 read 0. Strip the same prefix
  // rootScopedMutateGlobs added, mirroring the `files` rewrite above.
  const config = report.config ? { ...report.config } : report.config;
  if (config && Array.isArray(config.mutate) && config.mutate.every((g) => typeof g === "string")) {
    config.mutate = (config.mutate as string[]).map((g) => (g.startsWith("!") || !g.startsWith(prefix) ? g : g.slice(prefix.length)));
  }
  return { report: { ...report, files, ...(config ? { config } : {}) }, dropped };
}

// #503: a target's suite can pass ONLY under a specific process env (ATC: a timezone-sensitive
// test that needs the process to START with TZ=Pacific/Honolulu — a runtime process.env.TZ
// reassignment does not re-init Node's timezone). Stryker's initial dry run then fails under the
// audit machine's ambient env and M8 voids with no actionable reason. These functions detect the
// env the target itself declares (CI workflow, test-runner config/setup, package.json test
// script) so the CLI can replicate it when invoking Stryker/stub-check.
//
// Only locale/timezone keys: they are the env-fragility class that breaks a dry run without being
// a secret or machine-specific path. Anything wider (DATABASE_URL, tokens) must come from the
// operator, not be scraped out of the target's CI.
const TEST_ENV_KEYS = "TZ|LANG|LC_ALL";
const ENV_PATTERNS: RegExp[] = [
  new RegExp(`\\b(${TEST_ENV_KEYS})=([A-Za-z0-9_./:+-]+)`, "g"), // inline prefix: TZ=UTC vitest run
  new RegExp(`\\b(${TEST_ENV_KEYS})["']?\\s*:\\s*["']?([A-Za-z0-9_./:+-]+)`, "g"), // YAML env: / JS env object
  new RegExp(`process\\.env\\.(${TEST_ENV_KEYS})\\s*=\\s*["']([^"']+)["']`, "g"), // setup-file assignment
];

export interface DetectedEnvVar {
  key: string;
  value: string;
  source: string;
}

// First declaration per key wins, in the file order the caller supplies — the CLI passes
// test-runner configs/setup files first (closest to the runner), then package.json scripts, then
// CI workflows, so a runner-level TZ beats a workflow-level one.
export function detectTestEnv(files: readonly { path: string; text: string }[]): DetectedEnvVar[] {
  const found = new Map<string, DetectedEnvVar>();
  for (const { path, text } of files) {
    for (const pattern of ENV_PATTERNS) {
      for (const m of text.matchAll(pattern)) {
        const key = m[1]!;
        if (!found.has(key)) found.set(key, { key, value: m[2]!, source: path });
      }
    }
  }
  return [...found.values()];
}

// #503: Stryker aborts with a ConfigError when any test fails in its initial (unmutated) dry run —
// the report is never written, so before this the CLI fell through to "mutation report not found"
// and the probe recorded a generic requires-live-run. The failure is distinct and actionable:
// the SUITE does not pass under the invoked env, which is the target's defect (or an env we
// failed to replicate), not an environment gap.
// #1284: MEASURED against the installed Stryker 9.6.1 source (process/3-dry-run-executor.js) —
// a dry run that errors or times out (as opposed to running tests that then fail) throws the plain
// "Something went wrong in the initial test run", which this regex did not match. Unmatched, the
// CLI fell through to "mutation report not found" and (before this fix) exited 1 with NO artifact
// at all — the exact "absent status, not a wrong one" hazard this file's doctrine forbids.
const DRY_RUN_FAILURE = /failed tests in the initial test run|initial test run (?:failed|timed out)|something went wrong in the initial test run/i;
// Best-effort first failing test out of the runner output Stryker echoes (vitest ×/✗, jest ●/FAIL).
const FAILING_TEST_LINE = /^.*(?:✗|✖|×|✘|●|\bFAIL\b).*$/dm;

// stripTerminalControls leaves the zero-width and bidirectional format characters, which can reorder a client-facing line.
const BIDI_FORMAT = /[\u061C\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;
// Those taken out before GitLab #4025.
const FORMER_BIDI_FORMAT = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g;

type DryRunFailureKind = "tests-failed" | "timed-out" | "errored";

// The audit runner redacts the M8 note, which quotes both texts below, again.
const secondRead = (text: string): string => redactSecrets(text, heldCredentials());

/** An error's text for the client: the folders are rewritten and the text cut as without the dotted keys, whose values are hidden in what is left. */
export function clientFailureExcerpt(message: string, limit: number, folders: readonly string[]): string {
  // The paths are written twice: the first pass can leave one path beside another, which only a second pass reads.
  return redactTerminalText(message, heldRedactor(heldCredentials(), redactSecrets), { removes: NOTHING_REMOVED, rewrite: (whole) => childOutputText(clientPathText(whole, folders)), cut: (whole) => joinedExcerpt(whole, limit), again: secondRead });
}

// What Node's stripVTControlCharacters removes from a line, on the two Node lines Harvey runs on, so that the M8 detail does
// not depend on the Node that writes it (GitLab #4014). The first is 22.22's and 24.19's, with its run of openers taken once.
// The second is 24.24's, which also takes a terminal title whole, here with at most 8 further openers inside one.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const NODE_22_SEQUENCES = /[\x1b\x9b](?=([[\]()#;?]*))\1(?:(?:[a-zA-Z\d]+(?:;[-a-zA-Z\d/#&.:=?%@~_]*)*)?(?:\x07|\x1b\x5c|\x9c)|(?:(?:\d{1,4}(?:;\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~])|(?<=;[#?]*)[-a-zA-Z\d/#&.:=?%@~_]+(?:;[-a-zA-Z\d/#&.:=?%@~_]+)*(?:\x07|\x1b\x5c|\x9c))/g;
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const NODE_24_SEQUENCES = /\x1b\][^\x07\x1b\x9c\n]*(?:\x1b(?![\]\x5c])[^\x07\x1b\x9c\n]*)*(?:\x1b\][^\x07\x1b\x9c\n]*(?:\x1b(?![\]\x5c])[^\x07\x1b\x9c\n]*)*){0,8}(?:\x07|\x1b\x5c|\x9c)|[\x1b\x9b][[\]()#;?]*(?:\d{1,4}(?:[;:]\d{0,4})*)?[\dA-PR-TZcf-nq-uy=><~]/g;
// Past that bound the second pattern is no longer Node's, so no line of the output is quoted.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const TITLE_OPENERS_PAST_THE_BOUND = /(?:\x1b\](?:[^\x07\x1b\x9c\n]|\x1b(?![\]\x5c]))*){10}/;
const NODE_LINES: readonly [RegExp, RegExp] = [NODE_22_SEQUENCES, NODE_24_SEQUENCES];
const DRY_RUN_UNQUOTED = "initial test run failed";
// The mark of a failure, which names no test by itself (GitLab #4172).
const FAILURE_MARK = /[✗✖×✘●]|\bFAIL\b|\bnot ok \d+\b/g;
const EIGHT_BIT_CONTROL = /[\x80-\x9f]/;

// A mark of something hidden. The split keeps it, at each odd place.
const HIDDEN_MARK = /(\[REDACTED[^\]\n]*\])/;

/** How much of the start of `piece` `other` holds: unbroken, or else with its characters in order. */
function heldLength(piece: string, other: string, unbroken: boolean): number {
  if (!unbroken) {
    let found = 0;
    for (let at = 0; at < other.length && found < piece.length; at++) if (other[at] === piece[found]) found++;
    return found;
  }
  let [low, high] = [0, piece.length];
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (other.includes(piece.slice(0, middle))) low = middle;
    else high = middle - 1;
  }
  return low;
}

const isMarked = (text: string): boolean => text.split(HIDDEN_MARK).length > 1;

/** The longest start of `part` that `whole` holds, each stretch between marks in the stretch of the same place: its
 *  characters in order, or `unbroken`. A value printed holds no mark, so an unbroken stretch leaves it readable in both
 *  readings; characters in order alone can spell out a value the other reading marked as hidden. */
function startHeldBy(part: string, whole: string, unbroken: boolean): string {
  const mine = part.split(HIDDEN_MARK);
  const others = whole.split(HIDDEN_MARK);
  let held = "";
  for (let i = 0; i < mine.length; i += 2) {
    const piece = mine[i]!;
    const found = heldLength(piece, others[i]!, unbroken);
    held += piece.slice(0, found);
    if (found < piece.length || mine[i + 1] === undefined || mine[i + 1] !== others[i + 1]) break;
    held += mine[i + 1];
  }
  return held;
}

/** The longest start of `part` whose own text, the marks aside, `whole` holds in order. */
function startInOrder(part: string, whole: string): string {
  const pieces = part.split(HIDDEN_MARK);
  let at = 0;
  let held = "";
  for (let i = 0; i < pieces.length; i += 2) {
    for (const character of pieces[i]!.split("")) {
      at = whole.indexOf(character, at) + 1;
      if (at === 0) return held;
      held += character;
    }
    held += pieces[i + 1] ?? "";
  }
  return held;
}

/** The shorter of two readings where the longer holds all of it: with no mark in either, its characters in order; with
 *  one, the same number of marks and each stretch unbroken. */
function heldByBoth(one: string, other: string): string | undefined {
  const [shorter, longer] = one.length <= other.length ? [one, other] : [other, one];
  const marks = shorter.split(HIDDEN_MARK).length;
  return marks === longer.split(HIDDEN_MARK).length && startHeldBy(shorter, longer, marks > 1) === shorter ? shorter : undefined;
}

/** What two readings of a line cut by the limit, which so end at different places, both hold from the start of the newer:
 *  unbroken, or in order where neither whole reading marks anything as hidden. A mark can lie past the cut, so only the
 *  whole readings say so, and they are read only where the two starts differ. */
function startOfCut(older: string, newer: string, whole: () => readonly DryRunReading[]): string {
  const unbroken = startHeldBy(newer, older, true);
  const inOrder = startHeldBy(newer, older, false);
  return inOrder === unbroken || isMarked(older) || isMarked(newer) || whole().some((reading) => isMarked(reading.detail)) ? unbroken : inOrder;
}

// What a reading keeps of a line. It ends the two readings of one long line at different places of its text.
const DRY_RUN_DETAIL_LIMIT = 4_096;

// `paths` writes this machine's folders in the detail; it runs before the dotted keys' values are hidden, which can end inside a folder name.
export function detectDryRunFailure(output: string, paths: (detail: string) => string = (detail) => detail): { failed: boolean; detail?: string; kind?: DryRunFailureKind } {
  if (!DRY_RUN_FAILURE.test(output)) return { failed: false };
  // The two removals can leave different text to find a line and a credential in. A detail is printed only where the two
  // readings agree on it (heldByBoth), so what is printed is in both and, beside any mark of something hidden, unbroken in both.
  const agreed = (former?: FormerReading): { kind: DryRunFailureKind; quoted?: string } => {
    const read = (limit: number): [DryRunReading, DryRunReading] => NODE_LINES.map((sequences) => readDryRunFailure(output, sequences, paths, limit, former)) as [DryRunReading, DryRunReading];
    const [older, newer] = read(DRY_RUN_DETAIL_LIMIT);
    return { kind: older.kind, quoted: older.cut || newer.cut ? startOfCut(older.detail, newer.detail, () => read(Number.POSITIVE_INFINITY)) : heldByBoth(older.detail, newer.detail) };
  };
  const { kind, quoted } = agreed();
  let detail = TITLE_OPENERS_PAST_THE_BOUND.test(output) ? undefined : quoted;
  // The readings above hide more and take out more than the ones before GitLab #4025 did, and so can agree where those parted.
  // Only what those agree on too is printed. Where a link is left out they hide the linked word (GitLab #4034), and the marks of
  // the readings above, which hold all of theirs, are what hides. Beside an 8-bit control the detail is also held to how it
  // reads with the control in it.
  if (detail !== undefined && HOLDS_CONTROL.test(output)) {
    const before = agreed({ asBefore: true }).quoted;
    if (before === undefined) detail = undefined;
    else {
      if (EIGHT_BIT_CONTROL.test(output)) {
        const former = agreed({ asBefore: false }).quoted ?? "";
        detail = startHeldBy(detail, former, isMarked(detail) || isMarked(former));
      }
      if (!leavesOutLink(output)) detail = startInOrder(detail, before);
    }
  }
  // An empty detail reads as no failure, so nothing blank is quoted.
  return { failed: true, kind, detail: detail !== undefined && /[\p{L}\p{N}]/u.test(detail.replace(FAILURE_MARK, "")) ? detail : DRY_RUN_UNQUOTED };
}

/** A reading that leaves the 8-bit controls in the line, and with `asBefore` the links they open (src/terminal-controls.ts). */
interface FormerReading { asBefore: boolean }
/** `cut` says that the limit on a reading's length was reached. */
interface DryRunReading { kind: DryRunFailureKind; detail: string; cut: boolean }

/** The failure as it reads when `sequences` is what takes the terminal sequences out of the output. */
export function readDryRunFailure(output: string, sequences: RegExp, paths: (detail: string) => string = (detail) => detail, limit: number = DRY_RUN_DETAIL_LIMIT, former?: FormerReading): DryRunReading {
  // The shared pattern takes less than Node does of some sequences. Where that loses the controls of a quoted line, the line is
  // found again by what Node takes, so that a control beside a value is still read (GitLab #4025).
  const partly = dryRunFailure(output, sequences, NODE_PARTLY_REMOVED, !former);
  const found = partly.asWritten || former !== undefined;
  const { kind, quoted, lines } = found ? partly : dryRunFailure(output, sequences, [sequences], true);
  // The detail quotes the client's test output, which can carry a credential its assertion message interpolated. Only the lines
  // it quotes are read again with the controls they were written with: what stands before them in the output hides nothing.
  const redactor = heldRedactor(heldCredentials(), redactSecretsWithoutQuotedValues);
  const format = former?.asBefore ? FORMER_BIDI_FORMAT : BIDI_FORMAT;
  let cut = false;
  const detail = redactTerminalText(quoted, redactor, {
    removes: [...(found ? [] : [sequences]), ...NODE_PARTLY_REMOVED, ...(former ? FORMER_REMOVED_BY_LINE : REMOVED_BY_LINE)],
    ...former,
    // A failing line ends at a carriage return, and the value it quotes may not: the whole line is read for what it hides.
    lines: former?.asBefore ? [] : lines,
    rewrite: (whole) => {
      cut = whole.length > limit;
      return paths(whole.slice(0, limit).replace(format, ""));
    },
    finish: (_shown, text) => hideDottedPasswdThrough(() => paths((limit === DRY_RUN_DETAIL_LIMIT ? safeNativeDiagnostic(text) : redactSecrets(text, heldCredentials())).replace(format, "")), (shown) => shown, secondRead),
  });
  // A mark can lengthen a text past the limit, which safeNativeDiagnostic then cuts to it.
  return { kind, detail, cut: cut || detail.length >= limit };
}

/** `quoted` is the lines that name the failure, as the output wrote them where `removes` finds them there (`asWritten`), and
 *  `lines` the whole lines of those that quote a part of one. */
function dryRunFailure(output: string, sequences: RegExp, removes: readonly RegExp[], beside: boolean): { kind: DryRunFailureKind; quoted: string; lines: PartOfLine[]; asWritten: boolean } {
  let kept = true;
  const lines: PartOfLine[] = [];
  const strip = (line: string): string => line.replace(sequences, "");
  // Stryker colours its log lines, and its INFO line "Starting initial test run" also names the phase: neither is a reason.
  // Only Stryker's own output is evidence: Harvey's mutation child ends its output with an echo of its own verdict, carrying a
  // failure mark, which is neither a test nor an error and must not be read back as one.
  // No sequence `strip` removes from a line holds a line end, so a line of `text` is a line of the output.
  const written = output.split("\n").filter((line) => !/^[✗✖×✘]\s*(?:Stryker's initial dry run failed|M8 mutation tier did not run)/.test(strip(line)));
  const text = written.map((line) => strip(line)).join("\n");
  const asWritten = (match: RegExpMatchArray | null, groups: readonly number[] = [0]): string | undefined => {
    if (match === null) return undefined;
    let quoted = "";
    for (const group of groups) {
      const [from, to] = match.indices![group] ?? [0, 0];
      if (to === from) continue;
      const nth = text.slice(0, from).split("\n").length - 1;
      const starts = text.lastIndexOf("\n", from - 1) + 1;
      const blank = group === 0 ? match[0].length - match[0].trimStart().length : 0;
      const plain = text.slice(from + blank, group === 0 ? from + match[0].trimEnd().length : to);
      let line = written[nth]!;
      let [first, last] = withControls(line, removes, from - starts + blank, from - starts + blank + plain.length, beside);
      if (strip(line.slice(first, last)) !== plain) {
        kept = false;
        line = text.slice(starts).split("\n", 1)[0]!;
        [first, last] = [from - starts + blank, from - starts + blank + plain.length];
      }
      if (quoted !== "") quoted += ": ";
      if (`${line.slice(0, first)}${line.slice(last)}`.trim() !== "") lines.push({ line, from: first, at: quoted.length, length: last - first });
      quoted += line.slice(first, last);
    }
    return quoted;
  };
  // Stryker's own list of failed tests, or of tests that errored, first. GitLab #3312: its command runner names every suite
  // "All tests", so there the first test the suite's own output marks as failed (node:test's spec or TAP line) is named.
  const quoted = (/tests failed in the initial test run:[ \t]*\n[ \t]*All tests[ \t]*\n/.test(text) ? asWritten(text.match(/^.*(?:✖|\bnot ok \d+ - ).*$/dm)) : undefined)
    ?? asWritten(text.match(/tests failed in the initial test run:[ \t]*\n[ \t]*(\S[^\n]*)\n[ \t]*(\S[^\n]*)?/d), [1, 2])
    ?? asWritten(text.match(/tests resulted in an error:[ \t]*\n[ \t]*(\S[^\n]*)/d), [1])
    ?? asWritten(text.match(FAILING_TEST_LINE))
    ?? asWritten(text.match(/^(?!.*\bINFO\b).*initial test run.*$/dim))
    ?? "Stryker reported a failed initial test run";
  const kind: DryRunFailureKind = /failed tests in the initial test run/i.test(text) ? "tests-failed" : /initial test run timed out/i.test(text) ? "timed-out" : "errored";
  return { kind, quoted, lines, asWritten: kept };
}

// detectTestEnv's sources are files of the project, but for the one label the command gives package.json's scripts.
export const envSourceLabel = (source: string): string => (source === "package.json (scripts)" ? source : projectPath(source));

const describeEnv = (env: readonly DetectedEnvVar[]): string =>
  env.length ? env.map((e) => `${e.key}=${projectText(e.value)} (from ${envSourceLabel(e.source)})`).join(", ") : "no target-declared test env detected; ambient process env only";

export function dryRunFailureFinding(detail: string, env: readonly DetectedEnvVar[]): Finding {
  return {
    id: "M8-03",
    status: "Open",
    category: "Test quality",
    title: "Test suite fails its own unmutated dry run — mutation testing blocked",
    severity: "Medium",
    confidence: "Confirmed",
    taxonomy: "M8 — Suite fails unmutated dry run (env-fragile tests)",
    location: "package.json (test suite)",
    evidence: `Stryker's initial dry run — the target's own suite, unmutated — failed under the invoked environment (${describeEnv(env)}). First failure: ${detail}.`,
    impact: "The suite only passes under an environment it does not declare (or not at all) — CI green is unreproducible elsewhere, and mutation testing (M8's headline metric) cannot run until the suite passes a clean dry run.",
    fix: "Make the suite pass in a declared environment: pin required env (TZ, locale) in the test-runner config rather than relying on ambient machine state or runtime process.env reassignment (which does not re-init Node's timezone), then re-run the mutation scan.",
    value: 3,
    ease: 3,
    safety: 5,
  };
}

export function dryRunFailureModuleRecord(detail: string, env: readonly DetectedEnvVar[]): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `Stryker's initial dry run FAILED — the target suite does not pass under the invoked environment (${describeEnv(env)}): ${detail}. M8 mutation scoring could not run (#503); the suite must pass an unmutated run first.`,
  };
}

/**
 * GitLab #2448 (431-R1-2): the dry run failed inside Harvey's client-code sandbox. The sandbox gives the suite fewer
 * rights than the client's own machines do, and Harvey does not tell a failure it caused from one the suite has, so no
 * M8-03 is reported against the suite: M8 records that mutation testing was not assessed, why, where that came from and
 * what would settle it.
 */
export function sandboxedDryRunModuleRecord(detail: string, network: "logging-port" | "loopback"): { status: "partial"; note: string; sandboxed: true } {
  // 431-R2-2: the network the run had, as src/mutation-sandbox.ts strykerNetwork decided it.
  const reach = network === "loopback"
    ? "reach the auditing machine's loopback interface, which the operator opened with HARVEY_CLIENT_SANDBOX_LOOPBACK=1 (every service listening on this machine, no outside host)"
    : "reach no network except one local port, to Stryker's own logging server (no other service on this machine and no outside host)";
  return sandboxNotAssessedModuleRecord(`Mutation testing was not assessed: Stryker's initial dry run (the client's own suite, unmutated) failed inside Harvey's client-code sandbox (first failure: ${detail}). The sandbox lets the suite read only the checkout, its installed packages and named toolchain folders, write only a folder Harvey made for the run, and ${reach}, and Harvey does not tell a failure the sandbox caused from one the suite has on its own, so no finding is reported against the suite. Provenance: MEASURED, the sandboxed dry run's own output. Falsifier: rerun M8 with HARVEY_CLIENT_SANDBOX=unavailable; a dry run that passes there was stopped by the sandbox, and one that fails there is run again in the checkout itself, outside Harvey's copy, and reported as a finding against the suite only if it fails there too.`);
}

/**
 * GitLab #2448: M8 was not assessed for a reason the client-code sandbox caused (a dry run failed inside it, Stryker's
 * port rule, a report a sandboxed run did not leave, a run folder that moved). `sandboxed` is the one flag the readers of
 * the record key on (audit-runners mutationVerdict, the workspace runner), so `note`, the only place the reason and its
 * falsifier are said, reaches the M8 row.
 */
export function sandboxNotAssessedModuleRecord(note: string): { status: "partial"; note: string; sandboxed: true } {
  return { status: "partial", sandboxed: true, note };
}

/**
 * GitLab #2522: the client-code sandbox the M8 children that ran the client's suite (Stryker, the line-coverage run, the
 * native vitest comparison, the stub check) ran under: macOS Seatbelt, or none with the reason the host gave (which names
 * no path). Client-facing `note`. 455-R1-2: under Seatbelt the note says the network those children were granted, which
 * `network` records: `none`, `logging-port` (Stryker's run held to one local port for its own logging server,
 * src/mutation-sandbox.ts strykerNetwork) or `loopback` (HARVEY_CLIENT_SANDBOX_LOOPBACK=1, the whole loopback interface).
 */
export type SuiteNetwork = "none" | "logging-port" | "loopback";

export interface ClientSandboxState {
  /**
   * 455-R2-1, a multi-workspace run only (combineClientSandboxStates): `mixed` when its workspaces did not all run the same
   * way, `unknown` when no record of how they ran is left.
   */
  state: "seatbelt" | "none" | "mixed" | "unknown";
  reason?: string;
  network?: SuiteNetwork;
  note: string;
}

const NETWORK_WIDTH: Record<SuiteNetwork, number> = { none: 0, "logging-port": 1, loopback: 2 };

/**
 * 455-R2-1: the sandbox state of a multi-workspace run as a whole, from the state of each child that ran the client's suite
 * (the workspace runner's own vitest, and each workspace's nested mutation command, which records its own) and the count of
 * workspaces whose nested record is missing although their mutation command ran. Seatbelt with the widest network any
 * sandboxed child was granted; none with each distinct reason; `mixed` when some ran sandboxed and some did not, saying
 * both; and, for missing records, that what those runs were given is not known. Undefined when nothing ran and nothing is
 * missing.
 */
export function combineClientSandboxStates(states: readonly ClientSandboxState[], missing = 0): ClientSandboxState | undefined {
  const sandboxed = states.filter((state) => state.state === "seatbelt" || (state.state === "mixed" && state.network !== undefined));
  const open = states.filter((state) => state.state === "none" || (state.state === "mixed" && state.reason !== undefined));
  const widest = sandboxed.map((state) => state.network ?? "none").reduce<SuiteNetwork>((wide, network) => (NETWORK_WIDTH[network] > NETWORK_WIDTH[wide] ? network : wide), "none");
  const reasons = [...new Set(open.flatMap((state) => (state.reason ?? "").split("; ").filter(Boolean)))].join("; ");
  const unknown = missing === 0 ? "" : `. The record of ${missing} workspace run${missing === 1 ? "" : "s"} is missing, so whether ${missing === 1 ? "its" : "their"} tests ran sandboxed, and with what network, is not known`;
  let combined: ClientSandboxState | undefined;
  if (sandboxed.length > 0 && open.length > 0) {
    combined = { state: "mixed", network: widest, reason: reasons, note: `Client-code sandbox: mixed. Some of the client's tests ran inside Harvey's client-code sandbox (macOS Seatbelt), which limits what they read and write ${SANDBOX_NETWORK[widest]}; others ran with no sandbox (${reasons}), so those could read and write the auditing machine's files and use the network` };
  } else if (sandboxed.length > 0) combined = clientSandboxState({ kind: "seatbelt" }, widest);
  else if (open.length > 0) combined = clientSandboxState({ kind: "none", reason: reasons });
  else if (missing > 0) return { state: "unknown", note: `Client-code sandbox: not known${unknown.replace(/^\. The/, ": the")}` };
  return combined === undefined ? undefined : { ...combined, note: `${combined.note}${unknown}` };
}

const SANDBOX_NETWORK: Record<SuiteNetwork, string> = {
  none: "and allows them no network",
  "logging-port": "and allows them no network except one local port, which Harvey held for Stryker's own logging server, so they reached no other service on the auditing machine and no other host",
  loopback: "and, because the operator set HARVEY_CLIENT_SANDBOX_LOOPBACK=1, opens the auditing machine's whole loopback interface to them, so they could reach every service listening on it, though no other host",
};

export function clientSandboxState(sandbox: { kind: "seatbelt" } | { kind: "none" | "failed"; reason: string }, network: SuiteNetwork = "none"): ClientSandboxState | undefined {
  if (sandbox.kind === "seatbelt") return { state: "seatbelt", network, note: `Client-code sandbox: the client's tests ran inside Harvey's client-code sandbox (macOS Seatbelt), which limits what they read and write ${SANDBOX_NETWORK[network]}` };
  // A sandbox that did not start runs no child at all (src/client-sandbox.ts sandboxedClientRun refuses it).
  if (sandbox.kind === "failed") return undefined;
  return { state: "none", reason: sandbox.reason, note: `Client-code sandbox: none. The client's tests ran with no sandbox (${sandbox.reason}), so they could read and write the auditing machine's files and use the network` };
}

/**
 * GitLab #2522: `output` with the sandbox state recorded at its top level and, when it holds a moduleRecord with a note,
 * in that record too, its note ending with the state's sentence (the M8 row reads the note). Unchanged when no child that
 * runs the client's suite ran (`state` undefined).
 */
export function withClientSandboxState<T extends Record<string, unknown>>(output: T, state: ClientSandboxState | undefined): T {
  if (state === undefined) return output;
  const record = output.moduleRecord as { note?: unknown } | undefined;
  const moduleRecord = record !== undefined && typeof record.note === "string" ? { moduleRecord: { ...record, clientSandbox: state, note: `${record.note.replace(/\.?\s*$/, "")}. ${state.note}.` } } : {};
  return { ...output, ...moduleRecord, clientSandbox: state };
}

/**
 * 431-R3-1: M8 was not assessed because Stryker's dry run failed in the copy Harvey staged and the rerun in the checkout
 * itself did not confirm it. The confirming run writes no report (`--dryRunOnly`), so a failed receipt sits beside this
 * record; `leadsRow` has the readers (audit-runners mutationVerdict, the workspace runner) lead with `note` all the same.
 */
export function stagedDryRunModuleRecord(note: string): { status: "partial"; note: string; leadsRow: true } {
  return { status: "partial", leadsRow: true, note };
}

// #1067: the stub-check tier's equivalent of the rung above. A stub run counts as "the test caught
// the deletion" on ANY non-zero exit, so a suite that cannot run at all scored as a flawless one —
// and this branch, alone among the CLI's degraded rungs, wrote no moduleRecord to contradict it.
export function stubCheckBaselineModuleRecord(testCmd: string, detail: string): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `M8 stub-check did not run: the target suite FAILED its own UNMUTATED baseline under \`${testCmd}\` — ${detail}. No deletion-survival result is reported, because a suite that cannot pass unmutated fails every stubbed run for the same reason and would score as perfect deletion coverage.`,
  };
}

// #504: nothing prevented a mutation run over PART of the configured mutate scope (a --mutate
// subset, an alternate scoped config, or a replayed scoped report) from being treated as the
// module's measurement — a subset score looks exactly like a whole-suite number. The ATC run
// scoped Stryker to 263 files and reported the result as M8; that silently invalidated the
// module, the same class as the exit-0-as-evidence bugs (#350). verifyMutationScope compares the
// file set the report actually covers against the files matched by the CONFIGURED mutate globs
// (the target's own config), so a scoped run is recorded partial with its scope — never `ran`.
//
// The matcher supports the glob subset real Stryker configs use (`**`, `*`, `?`, `{a,b}` braces,
// leading-`!` negation). Anything wider (extglobs, character classes) makes the scope
// unverifiable — recorded as such, never guessed at.
const UNSUPPORTED_GLOB = /[[\]]|[!+@*?]\(/;

function expandBraces(glob: string): string[] {
  const m = glob.match(/\{([^{}]*)\}/);
  if (!m) return [glob];
  return m[1]!.split(",").flatMap((alt) => expandBraces(glob.replace(m[0], alt)));
}

function globToRegExp(glob: string): RegExp {
  let source = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === "*") {
      if (glob[i + 1] === "*") {
        // "**/" spans zero or more whole segments; a bare "**" spans anything.
        source += glob[i + 2] === "/" ? "(?:[^/]+/)*" : ".*";
        i += glob[i + 2] === "/" ? 2 : 1;
      } else {
        source += "[^/]*";
      }
    } else if (c === "?") {
      source += "[^/]";
    } else if (/[.+^$()|\\]/.test(c)) {
      source += `\\${c}`;
    } else {
      source += c;
    }
  }
  return new RegExp(`^${source}$`);
}

function matchesMutateGlobs(path: string, globs: readonly string[]): boolean {
  let included = false;
  for (const g of globs) {
    const negated = g.startsWith("!");
    const raw = negated ? g.slice(1) : g;
    if (expandBraces(raw).some((e) => globToRegExp(e).test(path))) included = !negated;
  }
  return included;
}

// Not exported (same rule as the summary shapes above): callers receive it as verifyMutationScope's
// inferred return type.
interface MutationScope {
  mutatedFileCount: number;
  configuredGlobs?: string[];
  configuredFileCount?: number;
  expectedFileCount?: number;
  missingCount?: number;
  // Sample (max 5) of files the configured globs match but the report never covered.
  missing?: string[];
  files?: Array<{
    path: string;
    configured: true;
    inventory: "included" | "excluded";
    inventoryReason?: string;
    staged: "present in invoked tree" | "absent from invoked tree" | "unknown for imported report";
    instrumented: "confirmed by report row" | "unknown — no per-file instrumentation receipt";
    reported: boolean;
    absenceReason?: string;
  }>;
  // False when the configured scope could not be statically read (non-JSON config, no mutate
  // array, unsupported glob syntax) — the run is not KNOWN scoped, but full coverage is unproven.
  verified: boolean;
  scoped: boolean;
  note: string;
}

export function verifyMutationScope(
  reportFiles: readonly string[],
  mutateGlobs: readonly string[] | undefined,
  sourceFiles: readonly string[],
  options: {
    excludedReasons?: Readonly<Record<string, string>>;
    stagedPaths?: ReadonlySet<string>;
    inventoryGaps?: readonly string[];
  } = {},
): MutationScope {
  const base = { mutatedFileCount: reportFiles.length };
  if (!mutateGlobs || mutateGlobs.length === 0) {
    return { ...base, verified: false, scoped: false, note: "configured mutate scope not statically readable (no JSON Stryker config with a mutate array) — full-scope coverage is unverified, treat the score as covering only the listed files" };
  }
  const unsupported = mutateGlobs.find((g) => UNSUPPORTED_GLOB.test(g));
  if (unsupported) {
    return { ...base, configuredGlobs: [...mutateGlobs], verified: false, scoped: false, note: `configured mutate glob "${projectText(unsupported, 200)}" uses syntax this scope check cannot evaluate — full-scope coverage is unverified` };
  }
  // .d.ts files carry no executable code, so Stryker configs rarely bother excluding them; leaving
  // them in `expected` would flag honest full runs as scoped.
  const configured = sourceFiles.filter((f) => !f.endsWith(".d.ts") && matchesMutateGlobs(f, mutateGlobs));
  const expected = configured.filter((f) => options.excludedReasons?.[f] === undefined);
  const covered = new Set(reportFiles);
  const missing = expected.filter((f) => !covered.has(f));
  const files = configured.map((path) => ({
    path,
    configured: true as const,
    inventory: options.excludedReasons?.[path] === undefined ? "included" as const : "excluded" as const,
    ...(options.excludedReasons?.[path] === undefined ? {} : { inventoryReason: options.excludedReasons[path] }),
    staged: options.stagedPaths === undefined
      ? "unknown for imported report" as const
      : options.stagedPaths.has(path) ? "present in invoked tree" as const : "absent from invoked tree" as const,
    instrumented: covered.has(path) ? "confirmed by report row" as const : "unknown — no per-file instrumentation receipt" as const,
    reported: covered.has(path),
    ...(covered.has(path) ? {} : {
      absenceReason: options.excludedReasons?.[path]
        ? `configured but excluded from the product inventory: ${options.excludedReasons[path]}`
        : options.stagedPaths === undefined
          ? "configured and inventory-included; staging is unknown for this imported report; absent from the Stryker JSON report"
          : options.stagedPaths.has(path)
            ? "configured, inventory-included and present in the invoked tree, but absent from the Stryker JSON report"
            : "configured and inventory-included, but absent from the invoked tree and the Stryker JSON report",
    }),
  }));
  if ((options.inventoryGaps?.length ?? 0) > 0) {
    return {
      ...base,
      configuredGlobs: [...mutateGlobs],
      configuredFileCount: configured.length,
      expectedFileCount: expected.length,
      missingCount: missing.length,
      missing: missing.slice(0, 5),
      files,
      verified: false,
      scoped: missing.length > 0,
      note: `product inventory configuration is unresolved (${options.inventoryGaps!.join("; ")}) — full-scope coverage is unverified`,
    };
  }
  if (expected.length === 0) {
    return {
      ...base,
      configuredGlobs: [...mutateGlobs],
      configuredFileCount: configured.length,
      expectedFileCount: 0,
      missingCount: 0,
      files,
      verified: false,
      scoped: false,
      note: configured.length > 0
        ? `configured mutate globs matched ${configured.length} file(s), but all were excluded from the product inventory — full-scope coverage is unverified`
        : "configured mutate globs matched zero source files — full-scope coverage is unverified",
    };
  }
  if (missing.length > 0) {
    return {
      ...base,
      configuredGlobs: [...mutateGlobs],
      configuredFileCount: configured.length,
      expectedFileCount: expected.length,
      missingCount: missing.length,
      missing: missing.slice(0, 5),
      files,
      verified: true,
      scoped: true,
      note: `run covered ${reportFiles.length} file(s) but the configured mutate globs match ${expected.length} — ${missing.length} file(s) were never mutated (e.g. ${projectPaths(missing.slice(0, 3)).join(", ")})`,
    };
  }
  return { ...base, configuredGlobs: [...mutateGlobs], configuredFileCount: configured.length, expectedFileCount: expected.length, files, verified: true, scoped: false, note: `run covered all ${expected.length} inventory-included file(s) matched by the configured mutate globs` };
}

export function scopedRunModuleRecord(scope: MutationScope): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `Scoped mutation run — ${scope.note}. A subset measurement is not M8's result: recorded partial, never ran (#504). Re-run over the full configured mutate scope for the module's measurement.`,
  };
}

// #1309: the branch #504's own tests skipped — verifyMutationScope returning `verified: false` (a
// non-JSON Stryker config, or an unsupported glob) is neither a proven full run NOR a proven subset,
// so scopedRunModuleRecord above (gated on `scope.scoped`) never fired for it and the caller emitted
// no moduleRecord at all. With no moduleRecord, src/audit-runners.ts's mutationVerdict fell through
// to `if (parsed.summary) return { kind: "ran" }` — a full `ran` over a scope nobody verified. This
// is the same failure shape as an unscoped subset, reached through the OTHER branch of `verified`.
export function unverifiableScopeModuleRecord(scope: MutationScope): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `Mutate scope could not be verified — ${scope.note}. The run is recorded partial rather than a full measurement (#1309): the ledger must not read a full 'ran' over a scope nobody confirmed covers the target's configured mutate set.`,
  };
}

// #513: most third-party clients have a test suite but no Stryker setup — before this, M8's
// headline metric (mutation score) was simply unavailable to them ("this wrapper does not
// generate a config" was the old stance; ATC masked it by shipping its own config). Now the CLI
// detects the target's test runner and scaffolds a minimal, off-tree Stryker config for it.
// Test-runner choice IS still client-specific — which is why this detects rather than assumes,
// and degrades loudly (mutationNotRunModuleRecord) when it cannot detect one.
// GitLab #3312: node:test has no Stryker plugin (`plugin` absent); it runs through Stryker's own command test runner.
type PluginRunner = "vitest" | "jest" | "mocha";
type ScaffoldRunner = PluginRunner | "node:test";
const PLUGIN_RUNNERS: readonly PluginRunner[] = ["vitest", "jest", "mocha"];

export function detectTestRunner(pkg: PackageJsonForTestDetection | undefined): { runner: ScaffoldRunner; plugin?: string } | undefined {
  const deps = { ...pkg?.dependencies, ...pkg?.devDependencies };
  const runner = PLUGIN_RUNNERS.find((r) => r in deps);
  if (runner) return { runner, plugin: `@stryker-mutator/${runner}-runner` };
  return nodeTestScript(pkg) === "driven" ? { runner: "node:test" } : undefined;
}

/** Why no runner was detected `purpose`, client-facing; it names a node:test suite Harvey found but does not drive. */
export function noTestRunnerReason(pkg: PackageJsonForTestDetection | undefined, purpose: string): string {
  const nodeTest = nodeTestScript(pkg);
  const found = typeof nodeTest === "object" ? `; the test script runs node:test, which was not driven because ${nodeTest.notDriven}` : "";
  return `no recognized test runner (vitest/jest/mocha, or node:test through a plain \`node --test\` test script) ${purpose}${found}`;
}

// The Node options that take their value as the next word, so `node --import tsx --test` is not read as running a file `tsx`.
const NODE_OPTIONS_WITH_VALUE: ReadonlySet<string> = new Set(["--import", "--require", "-r", "--loader", "--experimental-loader", "--conditions", "-C", "--env-file", "--test-reporter", "--test-reporter-destination", "--test-name-pattern", "--test-skip-pattern", "--test-concurrency", "--test-timeout", "--test-shard"]);

// Whether the words after `node` make it a test runner: `--test` before the first bare word.
function nodeRunsTests(words: readonly string[]): boolean {
  const mode = words.findIndex((word, i) => word === "--test" || (!word.startsWith("-") && !NODE_OPTIONS_WITH_VALUE.has(words[i - 1] ?? "")));
  return words[mode] === "--test";
}

/**
 * GitLab #3312: whether scripts.test is a node:test suite Stryker's command runner can judge by exit code alone. Stryker
 * runs that one command per mutant on instrumented source, so only a script that is `node --test` and nothing else is
 * driven: a pipe hides the suite's exit code, and a lint or build step beside it would fail on the instrumented source or
 * run once per mutant. Undefined when the script is not node:test at all.
 */
function nodeTestScript(pkg: PackageJsonForTestDetection | undefined): "driven" | { notDriven: string } | undefined {
  const script: unknown = pkg?.scripts?.test;
  if (typeof script !== "string") return undefined;
  const all = script.trim().split(/\s+/);
  const program = all.findIndex((word) => /(?:^|\/)(?:node|tsx)$/.test(word));
  if (program < 0 || !all.includes("--test", program)) return undefined;
  if (/[&|;`\n]/.test(script)) return { notDriven: "the script holds more than one command, and Stryker would run all of them for every mutant and read only the last exit code" };
  if (all[program] !== "node" || !all.slice(0, program).every((word, i) => (i === 0 && word === "cross-env") || /^\w+=/.test(word))) return { notDriven: "the script starts it through a program other than `node`" };
  const words = all.slice(program + 1);
  if (!nodeRunsTests(words)) return undefined;
  if (words.some((word) => word.startsWith("--watch"))) return { notDriven: "the script runs it in watch mode, which does not end" };
  const hook = ["pretest", "posttest"].find((name) => pkg?.scripts?.[name]);
  if (hook) return { notDriven: `package.json declares a \`${hook}\` script, which npm would run again for every mutant` };
  return "driven";
}

/**
 * The Stryker options that select `runner`. For node:test, Stryker's command runner starts `npm test` for each mutant and
 * reads its exit code. `coverageAnalysis: "off"` states what that runner does whatever is configured (it returns no
 * coverage), and it needs no plugin. One mutant at a time, because `node --test` already runs its test files in parallel:
 * several suites side by side run slower than the dry run Stryker derives its timeout from, and a mutant that times out
 * counts as detected. --concurrency overrides it.
 */
export function strykerRunnerOptions(runner: string): Record<string, unknown> {
  if (runner === "node:test") return { testRunner: "command", commandRunner: { command: "npm test" }, plugins: [], coverageAnalysis: "off", concurrency: 1 };
  return { testRunner: runner, plugins: [`@stryker-mutator/${runner}-runner`], coverageAnalysis: "perTest" };
}

/** Whether `config` selects Stryker's command test runner, which is also Stryker's default when it names none. */
export function usesCommandRunner(config: Record<string, unknown>): boolean {
  return config.testRunner === undefined || (typeof config.testRunner === "string" && config.testRunner.toLowerCase() === "command");
}

/**
 * GitLab #3312 (operator ruling 2026-12-22): what a run under Stryker's command test runner did not measure, client-facing,
 * for a report whose own recorded configuration names that runner. The module record carries it, so M8's row does.
 */
export function perTestCoverageGap(report: StrykerReport): { status: "not-assessed"; note: string } | undefined {
  // Stryker records its resolved options, so a report that names no runner is not one Stryker wrote for this one.
  if (report.config?.testRunner === undefined || !usesCommandRunner(report.config)) return undefined;
  // Harvey's own runs are never incremental under this runner (strykerCommandInGroup); a report handed to --report can be.
  const ran = report.config.incremental === true && report.config.force !== true
    ? "The report was made in Stryker's incremental mode, which under this runner repeats the earlier result of every mutant whose source did not change, whatever changed in the tests, so the score may be out of date"
    : "Every mutant ran the whole test suite, which is slower";
  return {
    status: "not-assessed",
    note: `The mutation score comes from Stryker's command test runner, the one that drives a node:test suite, and that runner has no per-test coverage analysis. ${ran}; no surviving mutant is tied to a test; and code that no test reaches counts as survived, not as uncovered. Harvey's checks for never-executed code and for tests that detect nothing, and the score over covered code only, were therefore not assessed. Provenance: MEASURED, the Stryker report's own configuration. Falsifier: a mutation run under a Stryker runner that records per-test coverage (Vitest, Jest or Mocha)`,
  };
}

/**
 * GitLab #3312: the command runner reports a mutant as survived whenever the command exits 0, also when the suite never
 * loads the mutated source (tests that run built files). A report in which nothing was detected is that case or a suite
 * that catches nothing, and holds no evidence of which, so M8 gives no score from it. Undefined when any was detected.
 * The artifact carries Stryker's own report (`original`, the workspace root's in a root-scoped run) beside the record:
 * with a break threshold Stryker exits 1 here, and only that report shows its readers that the run completed (247-R1-2).
 */
export function commandRunnerNothingDetected(report: StrykerReport, original: StrykerReport = report): { moduleRecord: { status: "partial"; note: string }; rawReport: StrykerReport } | undefined {
  if (perTestCoverageGap(report) === undefined) return undefined;
  const valid = validMutants(Object.values(report.files).flatMap((file) => file.mutants));
  if (valid.length === 0 || valid.some((mutant) => DETECTED.has(mutant.status))) return undefined;
  const moduleRecord = {
    status: "partial" as const,
    note: `Mutation testing gave no score: the test suite passed with every one of the ${valid.length} mutants in place. The suite ran through Stryker's command test runner, which has no per-test coverage analysis, so this result does not tell a suite that catches nothing from one that never loads the mutated source, for example tests that run built files. Provenance: MEASURED, the Stryker report. Falsifier: rerun M8 with tests that import the source files; one detected mutant gives a score`,
  };
  return { moduleRecord, rawReport: original };
}

// Where a target's product code usually lives. Only dirs that actually exist go into the
// scaffolded mutate globs; a target matching none gets no mutate key (Stryker's own defaults),
// which verifyMutationScope then honestly reports as an unverifiable scope.
export const SCAFFOLD_SOURCE_DIRS: readonly string[] = ["src", "app", "apps", "pages", "lib", "components", "server", "packages", "utils", "api"];

// Deliberately the glob subset verifyMutationScope can evaluate (braces + ** + !-negation, no
// extglobs) so a scaffolded run's scope is always verifiable.
export function scaffoldStrykerConfig(runner: ScaffoldRunner, presentDirs: readonly string[]): Record<string, unknown> {
  const mutate = presentDirs.length
    ? [
        ...presentDirs.map((d) => `${d}/**/*.{js,jsx,ts,tsx,cjs,mjs,cts,mts}`),
        "!**/*.test.*",
        "!**/*.spec.*",
        "!**/__tests__/**",
        "!**/*.d.ts",
        "!**/node_modules/**",
      ]
    : undefined;
  return {
    // #1284: Stryker's own default plugin discovery (`plugins: ["@stryker-mutator/*"]`) resolves
    // the glob relative to wherever @stryker-mutator/core's OWN module lives (MEASURED against the
    // installed 9.6.1 source, di/plugin-loader.js's globPluginModules) — under pnpm, core resolves
    // through its content-addressable store slot, which does not contain a sibling runner package
    // installed as a separate top-level dependency, so the glob finds nothing even though
    // node_modules/@stryker-mutator/<runner>-runner exists and resolves fine as a bare import.
    // Naming the plugin explicitly skips the glob (and the symlink layout it depends on) entirely.
    ...strykerRunnerOptions(runner),
    reporters: ["json", "progress"],
    // Stryker's own defaults for these two are both cwd-relative, i.e. inside the target tree.
    // withOffTreeScratch below overwrites BOTH before any real invocation (#1285) — a config that
    // reached Stryker with the values written here would write into a client's checkout.
    jsonReporter: { fileName: "reports/mutation/mutation.json" },
    tempDirName: "stryker-tmp",
    ...(mutate ? { mutate } : {}),
  };
}

// #1285: Stryker's two write locations into the project tree — the mutant sandbox parent
// (`tempDirName`) and the json reporter's output (`jsonReporter.fileName`) — plus the incremental
// file (`incrementalFile`, default `reports/stryker-incremental.json`, written only under
// `--incremental`). All three are ordinary config values, and all three accept an ABSOLUTE path
// pointing outside the project.
//
// MEASURED 2026-07-28 against @stryker-mutator/core 9.6.1, two runs of the same fixture differing
// only in these values (`stryker run stryker.control.json` vs `stryker run stryker.abs.json`,
// `cleanTempDir: false` on both so the scratch survives for inspection):
//   - control (`tempDirName: "stryker-tmp"`, relative reporter path) → the target tree gained
//     `stryker-tmp/sandbox-Ue5ABf` and `reports/mutation/mutation.json`;
//   - absolute (both pointed at a temp dir) → the sandbox landed at `<tmp>/tmpdir-abs/sandbox-WuOIvZ`,
//     the report at `<tmp>/reports/mutation-abs.json`, and `ls -a` on the target tree showed NO new
//     entry at all. Both runs scored the same 7 mutants (4 killed / 2 survived / 1 no-coverage).
// Stryker's own `utils/temporary-directory.js` does `path.resolve(options.tempDirName)`, which is
// the identity on an already-absolute path — so this is a documented-by-construction property of
// how the option is consumed, not a version accident.
//
// Never mutates `config`: callers write the result to a fresh path, the same contract
// withTs7TsconfigBypass below states — a target's own committed Stryker config is never rewritten.
export function withOffTreeScratch(config: Record<string, unknown>, paths: { tempDir: string; reportFile: string; incrementalFile: string }): Record<string, unknown> {
  return {
    ...config,
    reporters: [...new Set([...(Array.isArray(config.reporters) ? config.reporters : ["progress", "html"]), "json"])],
    // Spread the target's own jsonReporter first so any other key it set survives the redirect.
    jsonReporter: { ...((config.jsonReporter as Record<string, unknown> | undefined) ?? {}), fileName: paths.reportFile },
    htmlReporter: { ...((config.htmlReporter as Record<string, unknown> | undefined) ?? {}), fileName: resolve(dirname(paths.reportFile), "index.html") },
    tempDirName: paths.tempDir,
    incrementalFile: paths.incrementalFile,
  };
}

// #773: TypeScript 7 (the native/Go-rewritten compiler) restructured the "typescript" package's
// exports — its default entry (`import("typescript")`) now resolves to a version-only module
// (typescript@7's package.json maps "." to "./lib/version.cjs"), not the classic compiler API
// namespace. Stryker's OWN sandbox step (@stryker-mutator/core/dist/src/sandbox/ts-config-
// preprocessor.js) dynamically imports "typescript" and unconditionally calls
// `ts.parseConfigFileTextToJson(...)` on the target's tsconfig.json whenever Stryker isn't running
// `inPlace` (Harvey never sets `inPlace` — it would mutate the live checkout, defeating #600's
// disposable-copy crash-safety guarantee) — regardless of whether that tsconfig's `extends`/
// `references` even need rewriting for the sandbox copy. `parseConfigFileTextToJson` is undefined
// on TS7's restructured package, so the call throws before Stryker runs a single mutant.
//
// The preprocessor no-ops (skips the call entirely) when Stryker's `tsconfigFile` option resolves
// to a path it never tracked as a project file — pointing it at a name that provably doesn't exist
// avoids the crash. The only real cost is an out-of-sandbox tsconfig `extends`/`references` chain
// not getting rewritten (rare, and irrelevant here: Harvey never enables the optional
// `@stryker-mutator/typescript-checker` plugin, `tsconfigFile`'s only other consumer).
export const TS7_TSCONFIG_BYPASS_FILENAME = ".__harvey-ts7-tsconfig-preprocessor-bypass__.json";

export function isIncompatibleTypeScript7(installedVersion: string | undefined): boolean {
  if (!installedVersion) return false;
  const major = Number.parseInt(installedVersion, 10);
  return Number.isFinite(major) && major >= 7;
}

// Never mutates `config` — callers always write the result to a fresh path (the scaffolded config
// dir, or a derived copy of a target-owned config), matching the #655 derived-config pattern:
// a target's own committed Stryker config is never rewritten in place.
export function withTs7TsconfigBypass(config: Record<string, unknown>): Record<string, unknown> {
  return { ...config, tsconfigFile: TS7_TSCONFIG_BYPASS_FILENAME };
}

// Reactive safety net for when the proactive bypass above wasn't applied (a non-JSON target
// config Harvey can't safely rewrite) or missed the incompatibility (TypeScript resolved from
// somewhere this tool didn't check, e.g. a differently-hoisted monorepo layout) — Stryker's crash
// still carries this exact signature, so the CLI can degrade to a precise, named partial verdict
// instead of falling through to the opaque "mutation report not found" this used to produce.
const TS7_TSCONFIG_CRASH = /(?:ts\.)?parseConfigFileTextToJson is not a function/;

export function detectTs7TsconfigCrash(output: string): boolean {
  return TS7_TSCONFIG_CRASH.test(output);
}

// #773 (reopened): the bypass above stops the CRASH, but it also disables the preprocessor's real
// job — MEASURED 2026-07-27 against a real TS7 target (see the issue): a tsconfig whose `extends`
// reaches OUTSIDE the directory Stryker sandboxes (the standard monorepo `"extends":
// "../../tsconfig.base.json"` shape) gets copied into the sandbox UN-rewritten, so the reference no
// longer resolves there and the target's OWN test-runner transform pipeline (esbuild via
// vite/vitest, which reads tsconfig.json independently of anything Stryker's `tsconfigFile` option
// names) fails with "Tsconfig not found" before a single mutant runs.
//
// This replicates Stryker's OWN preprocessor (@stryker-mutator/core/dist/src/sandbox/
// ts-config-preprocessor.js, MEASURED against the installed 9.6.1 source) without depending on the
// classic compiler API TS7 no longer exports: same recursion (walk `extends`, recursing into a
// target that resolves INSIDE `boundaryDir`; stop and rewrite one that resolves OUTSIDE it), but an
// ABSOLUTE path instead of Stryker's own "prepend two `../`" trick — that trick is coupled to the
// exact depth Stryker's sandbox nests a copy at (an internal, version-specific implementation
// detail visible only in its source), where an absolute path is unambiguous regardless of sandbox
// depth and is standard, documented TypeScript `extends`/`references` syntax either way.
// Not exported (same rule as MutationScope above): callers receive it as planTsconfigRewrites'
// inferred return type.
interface TsconfigRewrite {
  // Absolute path of the tsconfig file to rewrite, always inside `boundaryDir`.
  path: string;
  text: string;
}

/**
 * Resolve the bounded set of configuration files TypeScript declares through `extends` and
 * project references. The compiler's config parser supplies JSONC, extensionless, package and
 * directory-reference semantics; intercepted reads retain the exact config and package metadata
 * bytes that made resolution possible. Source files discovered by include/exclude are not read by
 * this API and remain covered by the caller's source snapshot.
 */
export function declaredTsconfigInputs(entryPath: string): string[] {
  const inputs = new Set<string>();
  const visited = new Set<string>();
  const host: ts.ParseConfigFileHost = {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic() {},
    readFile(path) {
      const text = ts.sys.readFile(path);
      if (text !== undefined) inputs.add(resolve(path));
      return text;
    },
  };

  const visit = (path: string): void => {
    const absolute = resolve(path);
    if (visited.has(absolute)) return;
    visited.add(absolute);
    const parsed = ts.getParsedCommandLineOfConfigFile(absolute, {}, host);
    if (!parsed?.projectReferences) return;
    for (const reference of parsed.projectReferences) visit(ts.resolveProjectReferencePath(reference));
  };

  visit(entryPath);
  return [...inputs];
}

// undefined ⇒ `reference` resolves inside `boundaryDir` (no rewrite needed at this hop — the file
// travels with the rest of the sandboxed tree); a reference already absolute is left alone (Stryker's
// own preprocessor only ever rewrites relative ones).
function tryAbsolutizeOutsideBoundary(reference: string, fromDir: string, boundaryDir: string): string | undefined {
  if (isAbsolute(reference)) return undefined;
  const resolved = resolve(fromDir, reference);
  return relative(boundaryDir, resolved).startsWith("..") ? resolved : undefined;
}

// `boundaryDir` is the directory Stryker will sandbox (whatever `cwd` Harvey invokes it with —
// the target itself, or the workspace root for a #655 root-scoped run); `entryRelPath` is the
// tsconfig Stryker would have preprocessed by default ("tsconfig.json", its own documented
// default). `readFile` is injected so this stays a pure, fixture-testable transform — the CLI
// wrapper does the real disk reads.
export function planTsconfigRewrites(boundaryDir: string, entryRelPath: string, readFile: (absPath: string) => string | undefined): TsconfigRewrite[] {
  const rewrites: TsconfigRewrite[] = [];
  const visited = new Set<string>(); // cycle guard — also bounds the walk, no separate depth cap needed
  function readConfig(requestedPath: string): { path: string; text: string } | undefined {
    for (const candidate of [requestedPath, `${requestedPath}.json`, join(requestedPath, "tsconfig.json")]) {
      try {
        const text = readFile(candidate);
        if (text !== undefined) return { path: candidate, text };
      } catch {
        // A directory-form project reference may throw EISDIR at the literal candidate. Continue
        // to its supported tsconfig.json expansion rather than treating the directory as a file.
      }
    }
    return undefined;
  }
  function visit(requestedPath: string): void {
    const loaded = readConfig(requestedPath);
    if (!loaded) return;
    const absPath = loaded.path;
    if (visited.has(absPath)) return;
    visited.add(absPath);
    const parsed = ts.parseConfigFileTextToJson(absPath, loaded.text);
    if (parsed.error || !parsed.config || typeof parsed.config !== "object") return;
    const cfg = parsed.config as { extends?: unknown; references?: unknown };
    let changed = false;
    const fileDir = dirname(absPath);
    const rewriteExtends = (reference: unknown): unknown => {
      if (typeof reference !== "string") return reference;
      const abs = tryAbsolutizeOutsideBoundary(reference, fileDir, boundaryDir);
      if (abs) {
        changed = true;
        return abs;
      }
      if (reference.startsWith(".") || isAbsolute(reference)) visit(resolve(fileDir, reference));
      return reference;
    };
    if (typeof cfg.extends === "string") cfg.extends = rewriteExtends(cfg.extends);
    else if (Array.isArray(cfg.extends)) cfg.extends = cfg.extends.map(rewriteExtends);
    if (Array.isArray(cfg.references)) {
      cfg.references = cfg.references.map((r: unknown) => {
        if (!r || typeof r !== "object" || typeof (r as { path?: unknown }).path !== "string") return r;
        const refPath = (r as { path: string }).path;
        const abs = tryAbsolutizeOutsideBoundary(refPath, fileDir, boundaryDir);
        if (abs) {
          changed = true;
          return { ...r, path: abs };
        }
        visit(resolve(fileDir, refPath));
        return r;
      });
    }
    if (changed) rewrites.push({ path: absPath, text: JSON.stringify(cfg, null, 2) + "\n" });
  }
  visit(resolve(boundaryDir, entryRelPath));
  return rewrites;
}

// The explicit degradation ladder (#513): when the full-mutation rung cannot run, the ledger says
// which rung this was, why it stopped, and what the next rung is — never a silent drop.
export function mutationNotRunModuleRecord(reason: string): { status: "partial"; note: string } {
  return {
    status: "partial",
    note: `Mutation scoring did not run: ${reason}. M8 degradation ladder (#513): full mutation (target or scaffolded Stryker config) → deletion-survival (pnpm mutation-scan <target> --stub-check) → source-only test-intent detectors (pnpm detect-static <target>) → M8-00 zero-coverage finding. The full-mutation rung stopped here; the drop to a lower rung is recorded, never silent.`,
  };
}

// #435: a real Stryker run's { summary, reportRows } carries no report-schema Finding[], so it
// contributed nothing to the engagement deliverable — only the no-test-suite branch's M8-00 did
// (#224/#420). Surviving mutants are noisy at the individual-mutant level (a repo can have hundreds),
// so this maps the signal §3b's console warning already calls out: files where survivors CONCENTRATE
// in the denial/boundary mutator families (mutatorBreakdown.denialBoundaryConcentrated) — "the denial
// branch was never tested", one finding per file, not one per mutant. Distinct id family from M8-00
// (no suite) and M8-01-* (stub-check, src/stub-check.ts): M8-02-*.
// #1100: MEASURED — a static mutant (see StrykerMutant.static) is one Stryker could only run once
// for the whole suite, not per covering test; it never got the chance an ordinary mutant gets to be
// caught by a SPECIFIC test's assertions. A boundary-concentrated file whose survivors are mostly
// static ones is weaker evidence of an untested denial branch than one whose survivors ran per-test
// and still got through, so confidence downgrades to "Review" rather than "Confirmed". "Mostly" =
// majority, matching NO_COVERAGE_RATIO_THRESHOLD's threshold below.
const STATIC_SURVIVOR_RATIO_THRESHOLD = 0.5;

export function survivingMutantFindings(summary: MutationSummary): Finding[] {
  let n = 0;
  return summary.mutatorBreakdown
    .filter((b) => b.denialBoundaryConcentrated)
    .map((b) => {
      const hotspot = summary.survivingMutants.some((s) => s.file === b.file && s.hotspot);
      const total = b.boundarySurvivors + b.otherSurvivors;
      const mutators = Object.entries(b.survivorsByMutator).map(([k, v]) => `${k}: ${v}`).join(", ");
      const boundarySurvivorMutants = summary.survivingMutants.filter((s) => s.file === b.file && BOUNDARY_MUTATORS.has(s.mutatorName));
      const staticCount = boundarySurvivorMutants.filter((s) => s.static).length;
      const mostlyStatic = boundarySurvivorMutants.length > 0 && staticCount / boundarySurvivorMutants.length >= STATIC_SURVIVOR_RATIO_THRESHOLD;
      return {
        id: `M8-02-${String(++n).padStart(2, "0")}`,
        status: "Open",
        category: "Test quality",
        title: `Denial/boundary path untested: ${projectPath(b.file)}`,
        severity: hotspot ? "High" : "Medium",
        confidence: mostlyStatic ? "Review" : "Confirmed",
        taxonomy: "M8 — Denial/boundary path untested",
        location: b.file,
        evidence: `${b.boundarySurvivors}/${total} surviving mutant(s) are boundary/negation mutants (${mutators})${hotspot ? " — this file is a flagged M1/M3 hotspot" : ""}${mostlyStatic ? ` — ${staticCount}/${boundarySurvivorMutants.length} of the boundary survivors are STATIC (Stryker ran them once for the whole suite, not per test — weaker evidence, confidence downgraded)` : ""}.`,
        impact: "The suite never proved itself against the negation/boundary condition here (e.g. an inverted comparison or off-by-one) — a real defect on that path would pass every existing test.",
        fix: "Add test cases that exercise the boundary/negation condition directly (e.g. equal-to, just-over, just-under, and the inverted branch) for the mutators listed above.",
        value: 4,
        ease: 3,
        safety: 5,
      } satisfies Finding;
    });
}

// #1100: the vacuous-test signal — a test that RAN against mutated code (it appears in some
// mutant's coveredBy) but never appears in ANY mutant's killedBy across the whole run. Distinct
// from survivingMutantFindings above (which is about UNTESTED code paths): this is about a test
// that DID execute code and still proved nothing, the "calls the subject, asserts nothing" smell
// stub-check's M8-01 already catches via deletion-survival — this is the same smell surfaced from
// the Stryker side, for suites stub-check's transpile-and-run path can't reach. One finding per
// test FILE (matching M8-02/M8-05's file/module granularity): a file where every one of its tests
// that touched mutated code contributed zero kills. Not exported (same convention as
// SurvivingMutant/FileMutatorBreakdown above): callers get it as vacuousTestFiles' inferred return.
interface VacuousTestFile {
  path: string;
  vacuousTests: StrykerTestDefinition[];
  executedMutantCount: number;
}

export function vacuousTestFiles(report: StrykerReport): VacuousTestFile[] {
  const testFiles = report.testFiles;
  if (!testFiles) return [];
  const killing = new Set<string>();
  const coverageCount = new Map<string, number>();
  for (const fileReport of Object.values(report.files)) {
    for (const m of fileReport.mutants) {
      for (const id of m.killedBy ?? []) killing.add(id);
      for (const id of m.coveredBy ?? []) coverageCount.set(id, (coverageCount.get(id) ?? 0) + 1);
    }
  }
  const result: VacuousTestFile[] = [];
  for (const [path, file] of Object.entries(testFiles)) {
    if (file.tests.some((t) => killing.has(t.id))) continue; // at least one real kill — not vacuous
    const executedMutantCount = file.tests.reduce((sum, t) => sum + (coverageCount.get(t.id) ?? 0), 0);
    if (executedMutantCount === 0) continue; // never ran against mutated code at all — a different gap (NoCoverage), not this one
    result.push({ path, vacuousTests: file.tests, executedMutantCount });
  }
  return result.sort((a, b) => (a.path < b.path ? -1 : 1));
}

export function vacuousTestFindings(report: StrykerReport): Finding[] {
  let n = 0;
  return vacuousTestFiles(report).map((v) => {
    const names = v.vacuousTests.slice(0, 5).map((t) => projectText(t.name, 200)).join("; ");
    const more = v.vacuousTests.length > 5 ? `, +${v.vacuousTests.length - 5} more` : "";
    return {
      id: `M8-06-${String(++n).padStart(2, "0")}`,
      status: "Open",
      category: "Test quality",
      title: `Vacuous test file: executes code, kills zero mutants: ${projectPath(v.path)}`,
      severity: "Medium",
      confidence: "Confirmed",
      taxonomy: "M8 — Vacuous test (executes code, kills zero mutants)",
      location: v.path,
      evidence: `${v.vacuousTests.length} test(s) in this file ran against ${v.executedMutantCount} mutant(s) total but killed NONE of them across the whole run (${names}${more}).`,
      impact: "This test file executes real code paths but its assertions (if any) never catch an injected fault — it contributes nothing to the suite's actual defect-catching power despite showing up as coverage.",
      fix: "Strengthen or replace these tests' assertions so they fail when the code they exercise is broken (a call with no expect()/assert on the result is the classic shape), then re-run mutation testing and confirm these tests start killing mutants.",
      value: 4,
      ease: 3,
      safety: 5,
    } satisfies Finding;
  });
}

// #1076: NoCoverage was parsed and counted per module (ModuleMutationSummary.noCoverage, computed
// above by summarize()) but nothing downstream turned it into a Finding — MEASURED against the
// committed real ATC capture (reports/atc/captures/m8-mutation-broad.json): 26,488/52,152 mutants
// (50.8%) have NO coverage at all, and the deliverable's 32 findings were all "Denial/boundary path
// untested" (survivingMutantFindings above), never stating that half the mutated code never ran. A
// module the suite never even EXECUTED is a stronger, more urgent gap than a surviving mutant: that
// code ran and wasn't killed; this code never ran at all. One finding per module whose mutants are
// MAJORITY no-coverage (a module below NO_COVERAGE_MIN_MUTANTS is too small a sample to be a
// signal, not filtered out of noise-aversion alone). No manual cap here: #935's presentation-layer
// rollup (report-template/rollup.mjs) already groups repeats of the same (taxonomy, severity) shape
// past ROLLUP_THRESHOLD, the same as every other finding family — a second cap here would just be
// two caps disagreeing. Distinct id family from M8-00 (no suite at all) and M8-02-* (survived-but-
// covered): M8-05-*.
const NO_COVERAGE_MIN_MUTANTS = 5;
const NO_COVERAGE_RATIO_THRESHOLD = 0.5;

export function noCoverageFindings(summary: MutationSummary): Finding[] {
  let n = 0;
  return summary.byModule
    .filter((m) => m.totalMutants >= NO_COVERAGE_MIN_MUTANTS && m.noCoverage / m.totalMutants >= NO_COVERAGE_RATIO_THRESHOLD)
    .map((m) => {
      const ratio = Math.round((m.noCoverage / m.totalMutants) * 1000) / 10;
      return {
        id: `M8-05-${String(++n).padStart(2, "0")}`,
        status: "Open",
        category: "Test quality",
        title: `No test coverage at all: ${projectPath(m.module)}`,
        severity: ratio >= 90 ? "High" : "Medium",
        confidence: "Confirmed",
        taxonomy: "M8 — Module has no mutation test coverage",
        location: m.module,
        evidence: `${m.noCoverage}/${m.totalMutants} mutant(s) in this module (${ratio}%) were NEVER EXECUTED by the test suite — not surviving a kill attempt, simply never run.`,
        impact: "A defect anywhere in this module's mutated lines would pass every existing test, because no test exercises the code at all — a stronger, more urgent gap than a surviving mutant (which at least means the code ran and the suite failed to kill it).",
        fix: "Add tests that execute this module's code at all (even a smoke test moves these mutants from NoCoverage toward Killed/Survived) before investing in kill-quality improvements here.",
        value: 5,
        ease: 3,
        safety: 5,
      } satisfies Finding;
    });
}

const insideOf = (base: string, path: string): string | undefined => {
  const rel = relative(base, path).split(sep).join("/");
  return rel === ".." || rel.startsWith("../") || isAbsolute(rel) ? undefined : rel;
};

/** A path the scan could not list or read: relative to the target, or (`outside`) relative to the walk root beside it. */
interface UnreadableName { path: string; outside: boolean }

/**
 * GitLab #2571 (467-R1-3): the one place a path this scan could not list or read gets its name for the disclosure, so
 * a folder reached by two walks, or by a walk rooted above the target (the root-scoped rung, #655), is named once and
 * never as a path that reads as target-relative when it is not. `target` is the audited folder, `root` the folder
 * the walk or copy started from, `absolute` the path itself. Inside the target: `path` relative to it. Elsewhere under
 * `root`: `outside` is true and `path` is relative to `root`. The label is not part of the path (467-R2-1): the
 * renderer encodes paths, so words inside one would be encoded with it. `undefined` for the target or the root itself,
 * or a path outside both: the caller then lets the error end the run.
 */
export function unreadableFolderName(target: string, root: string, absolute: string, directory: boolean): UnreadableName | undefined {
  const trail = directory ? "/" : "";
  const inTarget = insideOf(target, absolute);
  if (inTarget === "") return undefined;
  if (inTarget !== undefined) return { path: `${inTarget}${trail}`, outside: false };
  const inRoot = insideOf(root, absolute);
  return inRoot === undefined || inRoot === "" ? undefined : { path: `${inRoot}${trail}`, outside: true };
}

/**
 * The M8 disclosure for folders wider than the per-directory enumeration bound, which the disposable copy left out
 * (GitLab #1440, operator ruling 2026-12-10): the `M8-WIDE-00` row and the sentence for the module record. The run goes
 * on over the rest of the copy. Paths are target-relative with a trailing `/`; one beside the target starts with `../`.
 */
export function wideDirectoryDisclosure(directories: readonly { path: string; reason: string }[]): { row: Finding; note: string } | undefined {
  const row = checkWideDirectories(directories, "M8-WIDE-00", {
    impact: "No source file or test beneath these folders was copied for mutation testing, so none was counted, mutated or checked, and an absence of M8 findings in them is not assessed, not clean. Every other folder was copied and tested.",
  })[0];
  if (!row) return undefined;
  const listed = [...directories].sort((a, b) => a.path.localeCompare(b.path));
  const names = `${projectPaths(listed.slice(0, 5).map((directory) => directory.path)).join(", ")}${listed.length > 5 ? `, and ${listed.length - 5} more` : ""}`;
  const note = `Not assessed: ${listed.length} folder${listed.length === 1 ? "" : "s"} wider than the per-directory enumeration bound (${names}) ${listed.length === 1 ? "was" : "were"} left out of the copy, so the source files and tests beneath ${listed.length === 1 ? "it" : "them"} were not examined by mutation testing (M8-WIDE-00).`;
  return { row, note };
}

const M8_UNREAD_IMPACT = "No source file or test beneath these folders, and none of these files, was counted, mutated or checked, so an absence of M8 findings in them is not assessed, not clean. mutation-scan read every other folder it could list and file it could read.";

/**
 * The M8 disclosure for the folders this scan could not list and the files it could not read (GitLab #2597): the `M8-UNREAD-00` row and the sentence for the module
 * record. In-target paths render as every module's rows do. Folders beside the target in the same checkout are named
 * in plain words and only their paths are encoded (467-R2-1).
 */
export function unreadableDisclosure(inTarget: readonly string[], outside: readonly string[]): { row: Finding; note: string } | undefined {
  if (inTarget.length + outside.length === 0) return undefined;
  const inRow = checkUnreadablePaths(inTarget, "M8-UNREAD-00", {
    evidenceLead: "mutation-scan reads the target in place. These folders could not be listed or these files read (access was refused, or a path is longer than the system allows), so it did not read the source files or tests beneath them or the files named:",
    impact: M8_UNREAD_IMPACT,
  })[0];
  const outRow = checkUnreadablePaths(outside, "M8-UNREAD-00", {
    evidenceLead: `${inRow ? "The same checkout holds more folders or files beside the target that it could not read either" : "mutation-scan reads the target in place, and the checkout holds folders or files beside the target that it could not list or read (access was refused, or a path is longer than the system allows)"} (the paths below are relative to the workspace root, not to the target), so it did not read the source files or tests beneath them or the files named:`,
    impact: M8_UNREAD_IMPACT,
  })[0];
  const everything = checkUnreadablePaths([...inTarget, ...outside], "M8-UNREAD-00", { evidenceLead: "", impact: M8_UNREAD_IMPACT })[0]!;
  const row: Finding = { ...everything, evidence: [inRow?.evidence, outRow?.evidence].filter(Boolean).join(" "), impact: M8_UNREAD_IMPACT };
  const count = inTarget.length + outside.length;
  const listed = (paths: readonly string[]): string => `${projectPaths(paths.slice(0, 5)).join(", ")}${paths.length > 5 ? `, and ${paths.length - 5} more` : ""}`;
  const parts = [
    inTarget.length ? `${listed(inTarget)}` : undefined,
    outside.length ? `beside the target in the same checkout, with paths relative to the workspace root: ${listed(outside)}` : undefined,
  ].filter(Boolean).join("; ");
  const all = [...inTarget, ...outside];
  const folders = all.filter((path) => path.endsWith("/")).length;
  const files = count - folders;
  const what = [folders ? `${folders} folder${folders === 1 ? "" : "s"}` : undefined, files ? `${files} file${files === 1 ? "" : "s"}` : undefined].filter(Boolean).join(" and ");
  const note = `Not assessed: ${what} the audit could not ${files ? (folders ? "list or read" : "read") : "list"} (${parts}), so ${files ? (folders ? "the source files and tests beneath them, and the files named, were" : count === 1 ? "that file was" : "those files were") : `the source files and tests beneath ${count === 1 ? "it were" : "them were"}`} not examined by mutation testing (M8-UNREAD-00).`;
  return { row, note };
}

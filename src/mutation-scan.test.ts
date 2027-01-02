import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createCommandExecutionReceipt, type CommandExecutionReceipt } from "./producer-execution-receipt.js";
import { redactSecrets, safeNativeDiagnostic } from "./secret-redact.js";
import {
  applyReportedMutation,
  clientSandboxState,
  combineClientSandboxStates,
  commandRunnerNothingDetected,
  coveredScopeLine,
  compareMutationRuns,
  detectDryRunFailure,
  detectNoTestSuite,
  testCensusGapModuleRecord,
  detectRootWorkspaceTestSuite,
  detectTestEnv,
  detectTestRunner,
  detectTs7TsconfigCrash,
  detectWorkspaceTestSuites,
  dryRunFailureFinding,
  dryRunFailureModuleRecord,
  isIncompatibleTypeScript7,
  invalidManifestFinding,
  invalidManifestModuleRecord,
  isPlaceholderSpec,
  isCensusTestFile,
  isSuiteTestFile,
  scriptLabel,
  testSelection,
  testSelectionGapModuleRecord,
  testSelectionGapReason,
  helperCheckGapReason,
  helperReader,
  mutationNotRunModuleRecord,
  mutationCommandFailureReason,
  mutationExecutionFailureReason,
  mutationScore,
  mutationScoreBasedOnCoveredCode,
  noCoverageFindings,
  noTestSuiteFinding,
  noTestSuiteModuleRecord,
  noTestRunnerReason,
  packageTestGapReason,
  perTestCoverageGap,
  planTsconfigRewrites,
  reRootReportToApp,
  resolveJsonReporterPath,
  rootScopedMutateGlobs,
  rootWorkspaceTestFinding,
  rootWorkspaceTestModuleRecord,
  scaffoldStrykerConfig,
  scopedRunModuleRecord,
  summarizeLineCoverage,
  summarizeMutationReport,
  strykerPhaseDurations,
  survivingMutantFindings,
  testQualityFromArtifact,
  mutationRunFromArtifact,
  toReportRows,
  TS7_TSCONFIG_BYPASS_FILENAME,
  unverifiableScopeModuleRecord,
  vacuousTestFiles,
  vacuousTestFindings,
  verifyMutationScope,
  validateMutationRunnerReport,
  withClientSandboxState,
  unreadableDisclosure,
  wideDirectoryDisclosure,
  unreadableFolderName,
  withCheckoutAsCwd,
  withOffTreeScratch,
  withTs7TsconfigBypass,
  workspaceTestSuiteFinding,
  workspaceTestSuiteModuleRecord,
  type AncestorTestSignals,
  type IstanbulCoverageSummary,
  type StrykerMutant,
  type StrykerReport,
  projectPath,
} from "./mutation-scan.js";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";

// GitLab #2522, #2525: the record says whether the client's tests ran sandboxed and where --install put their runner, and
// the report's scope statement says both.
describe("the M8 record's sandbox state and install copy (GitLab #2522, #2525)", () => {
  const report: StrykerReport = { files: { "a.ts": { mutants: [{ id: "1", mutatorName: "BooleanLiteral", status: "Killed", testsCompleted: 1, location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } };
  const run = { summary: summarizeMutationReport(report), reportRows: toReportRows(summarizeMutationReport(report)), scope: { verified: true, scoped: false, note: "Complete fixture population" } };

  it("states seatbelt, or none with the host's reason, and nothing for a sandbox that never started a child", () => {
    expect(clientSandboxState({ kind: "seatbelt" })).toMatchObject({ state: "seatbelt", network: "none", note: expect.stringContaining("(macOS Seatbelt)") });
    expect(clientSandboxState({ kind: "none", reason: "this host (linux) has no sandbox Harvey can apply" })).toEqual({ state: "none", reason: "this host (linux) has no sandbox Harvey can apply", note: "Client-code sandbox: none. The client's tests ran with no sandbox (this host (linux) has no sandbox Harvey can apply), so they could read and write the auditing machine's files and use the network" });
    expect(clientSandboxState({ kind: "failed", reason: "sandbox-exec did not start" })).toBeUndefined();
  });

  // 455-R1-2: the sentence says the network the suite children were granted, never that it was closed when it was not.
  it.each([
    ["none", "which limits what they read and write and allows them no network"],
    ["logging-port", "and allows them no network except one local port, which Harvey held for Stryker's own logging server, so they reached no other service on the auditing machine and no other host"],
    ["loopback", "and, because the operator set HARVEY_CLIENT_SANDBOX_LOOPBACK=1, opens the auditing machine's whole loopback interface to them, so they could reach every service listening on it, though no other host"],
  ] as const)("says the %s network under Seatbelt", (network, says) => {
    const state = clientSandboxState({ kind: "seatbelt" }, network)!;
    expect(state).toMatchObject({ state: "seatbelt", network });
    expect(state.note).toContain(says);
    expect(state.note).not.toContain("closes the network");
    expect(testQualityFromArtifact({ ...run, clientSandbox: state })?.scopeNote).toContain(says);
  });

  it("says no sandbox and the host's reason off macOS and when the operator turned it off, with no network claim to qualify", () => {
    for (const reason of ["this host (linux) has no sandbox Harvey can apply", "the operator turned the sandbox off for this run"]) {
      expect(clientSandboxState({ kind: "none", reason }, "loopback")?.note).toBe(`Client-code sandbox: none. The client's tests ran with no sandbox (${reason}), so they could read and write the auditing machine's files and use the network`);
    }
  });

  // 455-R2-1: a multi-workspace run's state is the run as a whole: the widest network any sandboxed child got, each
  // reason a child ran without one, both when they differ, and what is not known when a workspace's record is missing.
  it("combines the states of a multi-workspace run's children into one true sentence", () => {
    const seatbelt = (network: "none" | "logging-port" | "loopback") => clientSandboxState({ kind: "seatbelt" }, network)!;
    const off = clientSandboxState({ kind: "none", reason: "the operator turned the sandbox off for this run" })!;
    const runner = seatbelt("none");
    expect(combineClientSandboxStates([runner, seatbelt("logging-port")])).toEqual(seatbelt("logging-port"));
    expect(combineClientSandboxStates([runner, seatbelt("logging-port"), seatbelt("loopback")])).toEqual(seatbelt("loopback"));
    expect(combineClientSandboxStates([off, off])).toEqual(off);
    const mixed = combineClientSandboxStates([runner, seatbelt("logging-port"), off])!;
    expect(mixed).toMatchObject({ state: "mixed", network: "logging-port", reason: "the operator turned the sandbox off for this run" });
    expect(mixed.note).toBe("Client-code sandbox: mixed. Some of the client's tests ran inside Harvey's client-code sandbox (macOS Seatbelt), which limits what they read and write and allows them no network except one local port, which Harvey held for Stryker's own logging server, so they reached no other service on the auditing machine and no other host; others ran with no sandbox (the operator turned the sandbox off for this run), so those could read and write the auditing machine's files and use the network");
    expect(combineClientSandboxStates([runner], 1)?.note).toBe(`${runner.note}. The record of 1 workspace run is missing, so whether its tests ran sandboxed, and with what network, is not known`);
    expect(combineClientSandboxStates([], 2)).toEqual({ state: "unknown", note: "Client-code sandbox: not known: the record of 2 workspace runs is missing, so whether their tests ran sandboxed, and with what network, is not known" });
    expect(combineClientSandboxStates([])).toBeUndefined();
    // The combined sentence is what the scope statement renders.
    expect(testQualityFromArtifact({ ...run, clientSandbox: mixed })?.scopeNote).toContain("Client-code sandbox: mixed.");
  });

  it("puts the state in the artifact and in a moduleRecord, whose note ends with it, and leaves an artifact alone with none", () => {
    const state = clientSandboxState({ kind: "none", reason: "the operator turned the sandbox off for this run" })!;
    expect(withClientSandboxState({ moduleRecord: { status: "partial", note: "Mutation scoring did not run: x." } }, state)).toEqual({ clientSandbox: state, moduleRecord: { status: "partial", note: `Mutation scoring did not run: x. ${state.note}.`, clientSandbox: state } });
    expect(withClientSandboxState({ summary: 1 }, state)).toEqual({ summary: 1, clientSandbox: state });
    expect(withClientSandboxState({ summary: 1 }, undefined)).toEqual({ summary: 1 });
  });

  it("says both in the scope statement the report renders", () => {
    const scopeNote = testQualityFromArtifact({ ...run, clientSandbox: clientSandboxState({ kind: "seatbelt" }), installCopy: { packages: "--install put the Stryker packages into a copy (zq-2525)" } })?.scopeNote;
    expect(scopeNote).toContain("--install put the Stryker packages into a copy (zq-2525)");
    expect(scopeNote).toContain("(macOS Seatbelt)");
    expect(testQualityFromArtifact(run)?.scopeNote).toBe("Complete fixture population");
  });
});

describe("mutation result receipt policy (#2215)", () => {
  const report: StrykerReport = {
    config: { thresholds: { break: 80 } },
    files: { "a.ts": { mutants: [{ id: "1", mutatorName: "BooleanLiteral", status: "Survived", testsCompleted: 1, location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } },
  };
  const receipt = (outcome: CommandExecutionReceipt["outcome"], invocationId = "current") => createCommandExecutionReceipt({
    invocationId, command: { executable: "stryker", argv: ["run"], cwd: "/target" }, target: { identity: "target", value: "snapshot" }, toolchain: [{ name: "StrykerJS", version: "9.6.1" }], configuration: { identity: "selection", value: "a.ts" }, startedAt: "2026-09-25T00:00:00Z", finishedAt: "2026-09-25T00:00:01Z", outcome, comparisonIdentity: { sourceSha256: "a".repeat(64), selectionSha256: "b".repeat(64), toolchainSha256: "c".repeat(64) },
    ...(outcome.state === "output-limit-exceeded" ? { stdout: "partial", outputCompleteness: { stdout: "truncated" as const, stderr: "unknown" as const } } : {}),
  });
  const artifact = (executionReceipt: CommandExecutionReceipt) => ({ executionReceipt, rawReport: report, summary: summarizeMutationReport(report), reportRows: toReportRows(summarizeMutationReport(report)), scope: { verified: true, scoped: false, note: "Complete fixture population" } });

  it("accepts success and explicit threshold exit 1 while preserving the original receipt", () => {
    for (const code of [0, 1]) {
      const original = receipt({ state: "exited", exitCode: code, signal: null });
      expect(mutationCommandFailureReason(original, report)).toBeUndefined();
      expect(testQualityFromArtifact(artifact(original))).toMatchObject({ mutationScore: 0, wholeRepo: true });
      expect(mutationRunFromArtifact("fixture", artifact(original))).toMatchObject({ mutationScore: 0 });
      expect(compareMutationRuns({ rawReport: report, executionReceipt: original }, { rawReport: report, executionReceipt: receipt({ state: "exited", exitCode: code, signal: null }, "previous") }).status).toBe("stable");
      expect(original.outcome).toEqual({ state: "exited", exitCode: code, signal: null });
    }
  });

  it.each([
    { state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" },
    { state: "output-limit-exceeded", exitCode: null, observedExitCode: 1, signal: null, errorCode: "ENOBUFS" },
    { state: "timed-out", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ETIMEDOUT" },
    { state: "signaled", exitCode: null, signal: "SIGTERM" },
    { state: "spawn-failed", exitCode: null, signal: null, errorCode: "ENOENT" },
    { state: "cancelled", exitCode: null, signal: null, errorCode: "ABORT_ERR" },
    { state: "unknown-exit", exitCode: null, signal: null },
    { state: "exited", exitCode: 2, signal: null },
  ] satisfies CommandExecutionReceipt["outcome"][])("rejects $state (observed $observedExitCode, exit $exitCode) at score and comparison consumers", outcome => {
    const original = receipt(outcome);
    expect(mutationCommandFailureReason(original, report)).toContain(outcome.state);
    expect(testQualityFromArtifact(artifact(original))).toBeUndefined();
    expect(() => mutationRunFromArtifact("fixture", artifact(original))).toThrow(/no mutation score is certified/);
    expect(() => compareMutationRuns({ rawReport: report, executionReceipt: original }, { rawReport: report, executionReceipt: receipt({ state: "exited", exitCode: 0, signal: null }, "previous") })).toThrow(/no mutation score is certified/);
    expect(original.outcome).toEqual(outcome);
  });

  it("does not infer threshold completion from exit 1 or an unfinished population", () => {
    const nonzero = receipt({ state: "exited", exitCode: 1, signal: null });
    expect(mutationCommandFailureReason(nonzero)).toContain("exit 1");
    expect(mutationCommandFailureReason(nonzero, { ...report, config: undefined })).toContain("exit 1");
    expect(mutationCommandFailureReason(nonzero, { ...report, config: { thresholds: { break: 0 } } })).toContain("exit 1");
    const pending = structuredClone(report);
    pending.files["a.ts"]!.mutants.push({ ...pending.files["a.ts"]!.mutants[0]!, id: "pending", status: "Pending" });
    expect(mutationCommandFailureReason(nonzero, pending)).toContain("exit 1");
    const corrupt = { ...nonzero, outcome: { state: "exited", exitCode: 0, signal: null, errorCode: "ENOBUFS" } };
    expect(mutationCommandFailureReason(corrupt, report)).toContain("invalid");
  });

  it("rejects a falsely complete retained workspace without suppressing a healthy sibling's score", () => {
    const interrupted = receipt({ state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" });
    const run = { ...artifact(receipt({ state: "exited", exitCode: 0, signal: null })), workspaces: [{ id: "app", state: "complete", receipts: [interrupted] }] };
    expect(mutationExecutionFailureReason(run)).toContain("app: Mutation command");
    expect(testQualityFromArtifact(run)).toBeUndefined();
    run.workspaces[0]!.state = "discovery-failed";
    expect(testQualityFromArtifact(run)).toMatchObject({ mutationScore: 0 });
    const nested = { ...artifact(receipt({ state: "exited", exitCode: 0, signal: null })), workspaces: [{ id: "app", state: "complete", receipts: [receipt({ state: "exited", exitCode: 0, signal: null })], artifact: artifact(interrupted) }] };
    expect(mutationExecutionFailureReason(nested)).toContain("app: Mutation command");
    expect(testQualityFromArtifact(nested)).toBeUndefined();
  });
});

describe("bound mutation status comparison", () => {
  const report = { files: { "a.ts": { mutants: [{ id: "1", mutatorName: "BooleanLiteral", status: "Killed" as const, replacement: "false", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } };
  const receipt = (invocationId: string, key?: "sourceSha256" | "selectionSha256" | "toolchainSha256") => createCommandExecutionReceipt({
    invocationId, command: { executable: "stryker", argv: ["run"], cwd: "/target" }, target: { identity: "target", value: "snapshot" }, toolchain: [{ name: "StrykerJS", version: "9.6.1" }], configuration: { identity: "selection", value: "a.ts" }, startedAt: "2026-09-24T00:00:00Z", finishedAt: "2026-09-24T00:00:01Z", outcome: { state: "exited", exitCode: 0, signal: null }, comparisonIdentity: { sourceSha256: "a".repeat(64), selectionSha256: "b".repeat(64), toolchainSha256: "c".repeat(64), ...(key ? { [key]: "d".repeat(64) } : {}) },
  });
  it.each(["sourceSha256", "selectionSha256", "toolchainSha256"] as const)("rejects a %s mismatch", (key) => {
    expect(() => compareMutationRuns({ rawReport: report, executionReceipt: receipt("current") }, { rawReport: report, executionReceipt: receipt("previous", key) })).toThrow(new RegExp(key));
  });
  it("requires distinct receipts, keeps timeout variation and states absent comparison honestly", () => {
    expect(compareMutationRuns({ rawReport: report }).status).toBe("not-assessed");
    expect(() => compareMutationRuns({ rawReport: report, executionReceipt: receipt("same") }, { rawReport: report, executionReceipt: receipt("same") })).toThrow(/distinct/);
    const changed = structuredClone(report) as StrykerReport;
    changed.files["a.ts"]!.mutants[0]!.status = "Timeout";
    const comparison = compareMutationRuns({ rawReport: changed, executionReceipt: receipt("current") }, { rawReport: report, executionReceipt: receipt("previous") });
    expect(comparison).toMatchObject({ status: "unstable", comparedMutants: 1, changes: [{ previous: "Killed", current: "Timeout" }] });
    expect(comparison.reason).toContain("Repeat these mutants under the same timeout policy");
  });
});

describe("completed-test mutation validity (#2089)", () => {
  const reportWith = (mutants: StrykerMutant[]): StrykerReport => ({
    schemaVersion: "1.0",
    framework: { name: "StrykerJS", version: "9.6.1" },
    files: { "src/subject.ts": { mutants } },
  });
  const arithmetic = (id: string, status: StrykerMutant["status"], testsCompleted?: number): StrykerMutant => ({
    id,
    mutatorName: "ArithmeticOperator",
    status,
    replacement: "1 - 1",
    ...(testsCompleted === undefined ? {} : { testsCompleted }),
    location: { start: { line: 1, column: 25 }, end: { line: 1, column: 30 } },
  });

  it("keeps completed survivors measured while making zero/missing-completion survivors explicitly uncheckable", () => {
    const input = reportWith([
      arithmetic("killed", "Killed", 1),
      arithmetic("real-survivor", "Survived", 1),
      arithmetic("zero", "Survived", 0),
      arithmetic("missing", "Survived"),
      arithmetic("uncovered", "NoCoverage"),
    ]);
    const comparison = {
      command: ["vitest", "run", "src/subject.test.ts"], selectedTests: ["src/subject.test.ts"],
      exitCode: 1, signal: null, completedTests: 0, suiteErrors: ["dimension metadata failed to load"],
      stdoutSha256: "a".repeat(64), stderrSha256: "b".repeat(64),
    };
    const result = validateMutationRunnerReport(input, new Map([["src/subject.ts\0zero", comparison]]));
    expect(input.files["src/subject.ts"]!.mutants.map((m) => m.status)).toEqual(["Killed", "Survived", "Survived", "Survived", "NoCoverage"]);
    expect(result.report.files["src/subject.ts"]!.mutants.map((m) => m.status)).toEqual(["Killed", "Survived", "RuntimeError", "RuntimeError", "NoCoverage"]);
    expect(result.validity.completedTestEvidence).toEqual({ killed: 1, survived: 1, zeroCompletedSurvivors: 1, missingCompletedCountSurvivors: 1 });
    expect(result.validity.issues[0]).toMatchObject({ mutantId: "zero", testsCompleted: 0, suiteErrors: ["dimension metadata failed to load"] });
  });

  it("gives each survivor its own reason: why it was not compared, or that the report is a replayed one", () => {
    const input = reportWith([arithmetic("declined", "Survived", 0), arithmetic("replayed", "Survived", 0)]);
    const { issues } = validateMutationRunnerReport(input, new Map([["src/subject.ts\0declined", { declined: "it is not a source." }]])).validity;
    expect(issues.map((issue) => [issue.mutantId, issue.reason.split("at least one completed test. ")[1], "nativeComparison" in issue])).toEqual([
      ["declined", "It was not compared under native Vitest: it is not a source.", false],
      ["replayed", "No native comparison was bound to this replayed report.", false],
    ]);
  });

  it("NEGATIVE CONTROL: restoring positive completed-test evidence makes the same survivor measured again", () => {
    const result = validateMutationRunnerReport(reportWith([arithmetic("same", "Survived", 1)]));
    expect(result.validity).toMatchObject({ status: "valid", issues: [], completedTestEvidence: { survived: 1, zeroCompletedSurvivors: 0 } });
    expect(result.report.files["src/subject.ts"]!.mutants[0]!.status).toBe("Survived");
  });

  it("applies a valid runtime replacement at Stryker's one-based source coordinates", () => {
    const source = "const DIMENSION_COUNT = 1 + 1;\nexport const ready = true;\n";
    expect(applyReportedMutation(source, arithmetic("static", "Survived", 0))).toBe("const DIMENSION_COUNT = 1 - 1;\nexport const ready = true;\n");
  });
});

describe("strykerPhaseDurations (#1874)", () => {
  it("separates the unmutated baseline from real mutation time using Stryker's own markers", () => {
    const output = [
      "\u001b[32m00:13:14 INFO DryRunExecutor\u001b[39m Starting initial test run (vitest).",
      "\u001b[32m00:13:41 INFO DryRunExecutor\u001b[39m Initial test run succeeded.",
      "\u001b[32m00:17:01 INFO MutationTestExecutor\u001b[39m Done in 3 minutes and 51 seconds.",
    ].join("\n");
    expect(strykerPhaseDurations(output)).toEqual({ testBaselineMs: 27_000, mutationMs: 200_000 });
  });

  it("returns undefined rather than inventing a zero when a required marker disappears", () => {
    expect(strykerPhaseDurations("00:13:14 INFO DryRunExecutor Starting initial test run")).toBeUndefined();
  });

  it("uses Stryker's measured net + overhead when a sub-second baseline shares one wall-clock second", () => {
    const output = [
      "20:26:46 INFO DryRunExecutor Starting initial test run",
      "20:26:46 INFO DryRunExecutor Initial test run succeeded. Ran 11 tests in 0 seconds (net 2.77 ms, overhead 124.23 ms).",
      "20:26:47 INFO MutationTestExecutor Done in 2 seconds.",
    ].join("\n");
    expect(strykerPhaseDurations(output)).toEqual({ testBaselineMs: 127, mutationMs: 1_000 });
  });
});

// Shaped from the documented mutation-testing-elements JSON schema Stryker's json reporter
// emits (schemaVersion "1") — not captured from a live Stryker run (deferred, see
// docs/m8-test-quality.md "Deferred: live dry-run validation").
function mutant(overrides: Partial<StrykerMutant> & { status: StrykerMutant["status"] }): StrykerMutant {
  return {
    id: "1",
    mutatorName: "ConditionalExpression",
    location: { start: { line: 1, column: 1 }, end: { line: 1, column: 10 } },
    ...overrides,
  };
}

// Real committed Stryker 9.6.1 report captures (see __fixtures__/stryker/PROVENANCE.md).
function loadStrykerCapture(name: string): StrykerReport {
  return JSON.parse(
    readFileSync(fileURLToPath(new URL(`./scan/__fixtures__/stryker/${name}`, import.meta.url)), "utf8"),
  ) as StrykerReport;
}

describe("mutationScore", () => {
  it("scores detected (killed + timeout) over valid mutants, excluding ignored/compileError/pending", () => {
    const mutants: StrykerMutant[] = [
      mutant({ status: "Killed" }),
      mutant({ status: "Timeout" }),
      mutant({ status: "Survived" }),
      mutant({ status: "NoCoverage" }),
      mutant({ status: "Ignored" }),
      mutant({ status: "CompileError" }),
    ];
    // valid = 4 (Killed, Timeout, Survived, NoCoverage); detected = 2 → 50%
    expect(mutationScore(mutants)).toBe(50);
  });

  it("returns 0 when every mutant is excluded from the denominator", () => {
    expect(mutationScore([mutant({ status: "Ignored" }), mutant({ status: "CompileError" })])).toBe(0);
  });

  it("rounds to one decimal place rather than truncating", () => {
    const mutants: StrykerMutant[] = [mutant({ status: "Killed" }), mutant({ status: "Killed" }), mutant({ status: "Survived" })];
    expect(mutationScore(mutants)).toBeCloseTo(66.7, 1);
  });

  // #1076: MEASURED against upstream's calculateMetrics.ts — RuntimeError sits in totalInvalid
  // alongside CompileError, excluded from the denominator entirely. Harvey previously counted it as
  // valid-but-undetected, silently pulling the score down; a comment claimed the mirror while the
  // code diverged.
  it("excludes RuntimeError from the denominator, same as CompileError (upstream calculateMetrics.ts)", () => {
    const mutants: StrykerMutant[] = [mutant({ status: "Killed" }), mutant({ status: "RuntimeError" })];
    expect(mutationScore(mutants)).toBe(100);
  });
});

// #1076: recomputed from the committed ATC capture, this diverges sharply from mutationScore
// (58.1% vs 27.8%) because half that repo's mutants were never executed at all — the two numbers
// tell different stories and Stryker's own report shows both.
describe("mutationScoreBasedOnCoveredCode (#1076)", () => {
  it("scores detected over covered (detected + survived), excluding NoCoverage from the denominator", () => {
    const mutants: StrykerMutant[] = [
      mutant({ status: "Killed" }),
      mutant({ status: "Survived" }),
      mutant({ status: "NoCoverage" }),
      mutant({ status: "NoCoverage" }),
    ];
    // covered = Killed + Survived = 2; detected = 1 → 50%, vs. mutationScore's 25% over all 4 valid.
    expect(mutationScoreBasedOnCoveredCode(mutants)).toBe(50);
    expect(mutationScore(mutants)).toBe(25);
  });

  it("returns 0 when every valid mutant has no coverage (nothing was ever executed)", () => {
    expect(mutationScoreBasedOnCoveredCode([mutant({ status: "NoCoverage" }), mutant({ status: "NoCoverage" })])).toBe(0);
  });

  it("returns 0 when there are no valid mutants at all", () => {
    expect(mutationScoreBasedOnCoveredCode([mutant({ status: "Ignored" })])).toBe(0);
  });
});

const report: StrykerReport = {
  schemaVersion: "1",
  files: {
    "src/scan/secrets.ts": {
      mutants: [
        mutant({ id: "1", status: "Killed", mutatorName: "EqualityOperator" }),
        mutant({ id: "2", status: "Survived", mutatorName: "BooleanLiteral", location: { start: { line: 42, column: 3 }, end: { line: 42, column: 20 } }, replacement: "true" }),
      ],
    },
    "src/scan/supabase.ts": {
      mutants: [
        mutant({ id: "3", status: "NoCoverage", mutatorName: "ConditionalExpression", location: { start: { line: 7, column: 1 }, end: { line: 7, column: 30 } } }),
        mutant({ id: "4", status: "Killed" }),
      ],
    },
    "src/findings.ts": {
      mutants: [mutant({ id: "5", status: "Killed" }), mutant({ id: "6", status: "Killed" })],
    },
  },
};

describe("summarizeMutationReport", () => {
  it("computes an overall score across every file", () => {
    const summary = summarizeMutationReport(report);
    // 4 killed / 6 valid (all 6 are valid — no Ignored/CompileError in the fixture) → 66.7%
    expect(summary.overall.totalMutants).toBe(6);
    expect(summary.overall.killed).toBe(4);
    expect(summary.overall.mutationScore).toBeCloseTo(66.7, 1);
  });

  it("groups mutants by directory into per-module summaries, worst score first", () => {
    const summary = summarizeMutationReport(report);
    const modules = summary.byModule.map((m) => m.module);
    expect(modules).toEqual(["src/scan", "src"]); // "src/findings.ts" buckets under its dirname, "src"
    expect(summary.byModule[0]?.mutationScore).toBe(50); // src/scan: 2 killed / 4 valid
    expect(summary.byModule[1]?.mutationScore).toBe(100); // src: 2/2 (src/findings.ts)
  });

  it("collects only Survived/NoCoverage mutants as surviving, with file+line+mutator", () => {
    const summary = summarizeMutationReport(report);
    expect(summary.survivingMutants).toHaveLength(2);
    const bySrc = summary.survivingMutants.find((m) => m.file === "src/scan/secrets.ts");
    expect(bySrc).toMatchObject({ line: 42, mutatorName: "BooleanLiteral", status: "Survived", replacement: "true" });
  });

  it("flags surviving mutants on a supplied hotspot file and ranks them first", () => {
    const summary = summarizeMutationReport(report, ["src/scan/supabase.ts"]);
    expect(summary.survivingMutants[0]).toMatchObject({ file: "src/scan/supabase.ts", hotspot: true });
    expect(summary.survivingMutants[1]).toMatchObject({ file: "src/scan/secrets.ts", hotspot: false });
  });
});

// #386 layer 2: the mutator-type breakdown that separates "the denial/boundary branch is
// untested" (survivors concentrated in ConditionalExpression/EqualityOperator/BooleanLiteral)
// from "scattered coverage gaps".
describe("mutatorBreakdown", () => {
  it("counts each file's Survived+NoCoverage mutants per mutator type", () => {
    const summary = summarizeMutationReport(report);
    const secrets = summary.mutatorBreakdown.find((b) => b.file === "src/scan/secrets.ts");
    expect(secrets).toMatchObject({ survivorsByMutator: { BooleanLiteral: 1 }, boundarySurvivors: 1, otherSurvivors: 0 });
    const supabase = summary.mutatorBreakdown.find((b) => b.file === "src/scan/supabase.ts");
    expect(supabase).toMatchObject({ survivorsByMutator: { ConditionalExpression: 1 }, boundarySurvivors: 1, otherSurvivors: 0 });
  });

  it("does NOT call a single boundary survivor concentrated — the >=2 floor is load-bearing", () => {
    const summary = summarizeMutationReport(report);
    expect(summary.mutatorBreakdown.every((b) => !b.denialBoundaryConcentrated)).toBe(true);
  });

  it("omits files with zero survivors entirely", () => {
    const summary = summarizeMutationReport(report);
    expect(summary.mutatorBreakdown.some((b) => b.file === "src/findings.ts")).toBe(false);
  });
});

// #319: the overall score is a percentage of the mutated file set, never a repo-level claim. The
// covered scope must travel with it so "100% over one file" can't read as "the repo is tested".
describe("coveredScope (#319)", () => {
  it("reports the mutated file set straight from the Stryker report", () => {
    const summary = summarizeMutationReport(report);
    expect(summary.coveredScope).toEqual(["src/findings.ts", "src/scan/secrets.ts", "src/scan/supabase.ts"]);
  });

  it("renders a scope line that names the files and disclaims a whole-repo claim", () => {
    const line = coveredScopeLine(summarizeMutationReport(report));
    expect(line).toContain("3 mutated file(s)");
    expect(line).toContain("NOT a whole-repo coverage claim");
  });

  it("keeps a single-file scope legible — the proposit '100% over one file' case", () => {
    const oneFile: StrykerReport = { schemaVersion: "1", files: { "lib/pdf/launch.ts": { mutants: [mutant({ status: "Killed" })] } } };
    const summary = summarizeMutationReport(oneFile);
    expect(summary.overall.mutationScore).toBe(100);
    expect(coveredScopeLine(summary)).toContain("lib/pdf/launch.ts");
    expect(coveredScopeLine(summary)).toContain("1 mutated file(s)");
  });
});

describe("toReportRows", () => {
  it("shapes one row per module with mutation score and surviving-mutant counts for the §3b table", () => {
    const summary = summarizeMutationReport(report, ["src/scan/supabase.ts"]);
    const rows = toReportRows(summary);
    const scanRow = rows.find((r) => r.module === "src/scan");
    expect(scanRow).toEqual({ module: "src/scan", mutationScore: 50, survivingCount: 2, hotspotSurvivingCount: 1 });
    const findingsRow = rows.find((r) => r.module === "src");
    expect(findingsRow).toEqual({ module: "src", mutationScore: 100, survivingCount: 0, hotspotSurvivingCount: 0 });
  });

  it("#819: merges per-module line coverage onto the same row when supplied", () => {
    const summary = summarizeMutationReport(report, ["src/scan/supabase.ts"]);
    const rows = toReportRows(summary, { "src/scan": 42.5, src: 100 });
    expect(rows.find((r) => r.module === "src/scan")).toMatchObject({ lineCoverage: 42.5 });
    expect(rows.find((r) => r.module === "src")).toMatchObject({ lineCoverage: 100 });
  });

  it("#819: a module absent from the coverage map gets no lineCoverage key — never a silent 0", () => {
    const summary = summarizeMutationReport(report, ["src/scan/supabase.ts"]);
    const rows = toReportRows(summary, { "src/scan": 42.5 });
    const srcRow = rows.find((r) => r.module === "src")!;
    expect("lineCoverage" in srcRow).toBe(false);
  });
});

describe("summarizeLineCoverage (#819)", () => {
  it("aggregates file-level Istanbul line coverage into the same per-directory module buckets as mutation scoring", () => {
    const coverage: IstanbulCoverageSummary = {
      total: { lines: { total: 999, covered: 999, skipped: 0, pct: 100 } },
      "src/scan/supabase.ts": { lines: { total: 10, covered: 5, skipped: 0, pct: 50 } },
      "src/scan/secrets.ts": { lines: { total: 10, covered: 10, skipped: 0, pct: 100 } },
      "src/findings.ts": { lines: { total: 4, covered: 4, skipped: 0, pct: 100 } },
    };
    const byModule = summarizeLineCoverage(coverage, "/repo");
    expect(byModule["src/scan"]).toBe(75); // (5+10)/(10+10)
    expect(byModule.src).toBe(100);
    expect(byModule.total).toBeUndefined(); // the Istanbul "total" key is not a module
  });

  it("un-absolutes file keys relative to targetDir before bucketing", () => {
    const coverage: IstanbulCoverageSummary = {
      "/repo/src/findings.ts": { lines: { total: 8, covered: 4, skipped: 0, pct: 50 } },
    };
    expect(summarizeLineCoverage(coverage, "/repo")).toEqual({ src: 50 });
  });

  it("keeps the row of a folder named __proto__, beside the other modules (GitLab#3927)", () => {
    const coverage: IstanbulCoverageSummary = {
      "/repo/__proto__/a.ts": { lines: { total: 8, covered: 2, skipped: 0, pct: 25 } },
      "/repo/src/b.ts": { lines: { total: 4, covered: 4, skipped: 0, pct: 100 } },
    };
    const byModule = summarizeLineCoverage(coverage, "/repo");
    expect(Object.entries(byModule)).toEqual([["__proto__", 25], ["src", 100]]);
    expect(JSON.stringify(byModule)).toBe('{"__proto__":25,"src":100}');
    const summary = summarizeMutationReport({ files: { "__proto__/a.ts": { mutants: [mutant({ status: "Killed" })] }, "constructor/c.ts": { mutants: [mutant({ status: "Killed" })] } } });
    const rows = toReportRows(summary, byModule);
    expect(rows.find((r) => r.module === "__proto__")?.lineCoverage).toBe(25);
    // No coverage was measured for this folder, so its row carries none (an ordinary object answers with a function here).
    expect("lineCoverage" in rows.find((r) => r.module === "constructor")!).toBe(false);
  });
});

describe("resolveJsonReporterPath (#820)", () => {
  it("reads a custom jsonReporter.fileName off the resolved config", () => {
    expect(resolveJsonReporterPath({ jsonReporter: { fileName: "out/custom-report.json" } })).toBe("out/custom-report.json");
  });

  it("falls back to Stryker's documented default when the config has no jsonReporter entry", () => {
    expect(resolveJsonReporterPath(undefined)).toBe("reports/mutation/mutation.json");
    expect(resolveJsonReporterPath({})).toBe("reports/mutation/mutation.json");
  });
});

// M8 calibration corpus (#72 §M8) — a REAL Stryker 9.6.1 JSON capture, committed byte-faithful
// (config/framework/projectRoot dropped — machine-specific, unread) with a sibling PROVENANCE.md,
// from `npx stryker run` against targets/calibration/test-quality/ (stryker.config.json,
// coverageAnalysis: "perTest", vitest test runner). Was TRANSCRIBED-FROM-RUN (rebuilt through the
// mutant() helper); #1150 points the test at the raw report so it can be re-captured and diffed.
// See src/scan/calibration/m8.entries.ts (M8-P-TAUTOLOGICAL / M8-N-STRONG) and
// targets/calibration/GROUND-TRUTH.md "M8 (#72)" for the full answer key + live result.
const m8Report = loadStrykerCapture("stryker-9.6.1-m8-calibration.json");

describe("M8 calibration corpus — live Stryker capture (#72 §M8)", () => {
  it("leaves surviving mutants on discount.ts (M8-P-TAUTOLOGICAL: the weak test's false confidence)", () => {
    const summary = summarizeMutationReport(m8Report);
    const discountModule = summary.byModule.find((m) => m.module === "discount.ts");
    // Real Stryker run: 9 killed / 15 valid mutants = 60.0% — matches Stryker's own reported score.
    expect(discountModule).toMatchObject({ totalMutants: 15, killed: 9, survived: 4, noCoverage: 2, mutationScore: 60 });
    const discountSurvivors = summary.survivingMutants.filter((m) => m.file === "discount.ts");
    expect(discountSurvivors).toHaveLength(6); // 4 Survived + 2 NoCoverage
  });

  it("leaves zero surviving mutants on authz.ts (M8-N-STRONG: must not land on the false-confidence list)", () => {
    const summary = summarizeMutationReport(m8Report);
    const authzModule = summary.byModule.find((m) => m.module === "authz.ts");
    // Real Stryker run: 10/10 killed = 100.0% — the strong test's exhaustive truth table.
    expect(authzModule).toMatchObject({ totalMutants: 10, killed: 10, survived: 0, noCoverage: 0, mutationScore: 100 });
    expect(summary.survivingMutants.some((m) => m.file === "authz.ts")).toBe(false);
  });

  it("computes the overall mutation score across both fixtures", () => {
    const summary = summarizeMutationReport(m8Report);
    // 19 killed / 25 valid = 76.0% — matches Stryker's own "All files" score-table row.
    expect(summary.overall).toMatchObject({ totalMutants: 25, killed: 19, survived: 4, noCoverage: 2, mutationScore: 76 });
  });

  // #386's acceptance ground truth: M8-P-TAUTOLOGICAL's documented survivors land on the
  // non-member branch, the negative-total guard, and the <100 boundary — so the breakdown must
  // identify discount.ts as denial/boundary-concentrated without any new fixture being planted.
  it("flags discount.ts as denial/boundary-concentrated (4 boundary-family vs 2 other survivors) and leaves authz.ts out", () => {
    const summary = summarizeMutationReport(m8Report);
    const discount = summary.mutatorBreakdown.find((b) => b.file === "discount.ts");
    expect(discount).toMatchObject({
      survivorsByMutator: { ConditionalExpression: 3, EqualityOperator: 1, StringLiteral: 1, ArithmeticOperator: 1 },
      boundarySurvivors: 4,
      otherSurvivors: 2,
      denialBoundaryConcentrated: true,
    });
    expect(summary.mutatorBreakdown.some((b) => b.file === "authz.ts")).toBe(false);
  });
});

// #435: a real Stryker run's { summary, reportRows } carried no report-schema Finding[] — only
// the no-test-suite branch's M8-00 contributed to the deliverable. This maps the ONE signal §3b's
// console warning already calls out (denial/boundary concentration), one finding per file, not one
// per surviving mutant (a repo can have hundreds of the latter).
describe("survivingMutantFindings (#435)", () => {
  it("emits one finding for discount.ts (denial/boundary-concentrated) and none for authz.ts (strong suite)", () => {
    const summary = summarizeMutationReport(m8Report);
    const findings = survivingMutantFindings(summary);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      id: "M8-02-01",
      category: "Test quality",
      taxonomy: "M8 — Denial/boundary path untested",
      location: "discount.ts",
      severity: "Medium",
    });
  });

  it("raises severity to High when the concentrated file is a flagged M1/M3 hotspot", () => {
    const summary = summarizeMutationReport(m8Report, ["discount.ts"]);
    const findings = survivingMutantFindings(summary);
    expect(findings[0]?.severity).toBe("High");
    expect(findings[0]?.evidence).toMatch(/flagged M1\/M3 hotspot/);
  });

  it("emits nothing when no file's survivors concentrate in the boundary/negation families", () => {
    expect(survivingMutantFindings(summarizeMutationReport(report))).toEqual([]);
  });
});

// #1100: MEASURED against a live `npx stryker run` capture (a scratch fixture with a module-level
// `const LIMIT = 10 * 2`) — a static mutant reads coveredBy: [] even when it IS killed, because
// perTest coverage analysis cannot attribute a once-per-suite mutant to any one test. It is weaker
// evidence than an ordinary per-test survivor, so a boundary-concentrated file whose survivors are
// MOSTLY static downgrades confidence to "Review" instead of "Confirmed".
describe("survivingMutantFindings — STATIC confidence downgrade (#1100)", () => {
  // Same shape as discount.ts's concentration (3 ConditionalExpression + 1 EqualityOperator
  // boundary survivors, 2 other) but every boundary survivor is static.
  const mostlyStaticReport: StrykerReport = {
    schemaVersion: "1",
    files: {
      "static-heavy.ts": {
        mutants: [
          mutant({ id: "s1", mutatorName: "ConditionalExpression", status: "Survived", static: true }),
          mutant({ id: "s2", mutatorName: "ConditionalExpression", status: "Survived", static: true }),
          mutant({ id: "s3", mutatorName: "ConditionalExpression", status: "Survived", static: true }),
          mutant({ id: "s4", mutatorName: "EqualityOperator", status: "Survived", static: false }),
          mutant({ id: "s5", mutatorName: "StringLiteral", status: "Survived", static: false }),
          mutant({ id: "s6", mutatorName: "ArithmeticOperator", status: "Survived", static: false }),
        ],
      },
    },
  };

  it("downgrades confidence to Review when a majority of boundary survivors are static", () => {
    const findings = survivingMutantFindings(summarizeMutationReport(mostlyStaticReport));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ confidence: "Review", location: "static-heavy.ts" });
    expect(findings[0]?.evidence).toContain("3/4 of the boundary survivors are STATIC");
  });

  it("keeps confidence Confirmed when static survivors are a minority (discount.ts's real shape has none)", () => {
    // discount.ts's captured survivors are all per-test (static: false) — the real corpus shape.
    const findings = survivingMutantFindings(summarizeMutationReport(m8Report));
    expect(findings[0]).toMatchObject({ confidence: "Confirmed", location: "discount.ts" });
  });
});

// #1076: ModuleMutationSummary already counted noCoverage per module; nothing turned it into a
// Finding. A module the suite never even EXECUTED is a stronger signal than a surviving mutant
// (survivingMutantFindings above) — this is the gap MEASURED at 50.8% on the committed ATC capture.
describe("noCoverageFindings (#1076)", () => {
  // Each fixture file lives in its OWN top-level directory: moduleOf() groups by dirname, so
  // files sharing a directory would sum into one module's counts — these three are deliberately
  // separate modules so each threshold case (majority/minority/too-small) is isolated.
  const untested: StrykerReport = {
    schemaVersion: "1",
    files: {
      "never-tested/file.ts": {
        mutants: Array.from({ length: 8 }, (_, i) => mutant({ id: `nt${i}`, status: i === 0 ? "Killed" : "NoCoverage" })),
      },
      "well-tested/file.ts": {
        mutants: [mutant({ id: "wt1", status: "Killed" }), mutant({ id: "wt2", status: "Killed" }), mutant({ id: "wt3", status: "NoCoverage" })],
      },
      "tiny/file.ts": {
        mutants: [mutant({ id: "t1", status: "NoCoverage" }), mutant({ id: "t2", status: "NoCoverage" })],
      },
    },
  };

  it("emits an M8-05 finding for a module whose mutants are majority NoCoverage", () => {
    const findings = noCoverageFindings(summarizeMutationReport(untested));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      id: "M8-05-01",
      category: "Test quality",
      taxonomy: "M8 — Module has no mutation test coverage",
      location: "never-tested",
      severity: "Medium", // 7/8 = 87.5%, below the 90% High threshold
    });
  });

  it("stays silent on a module below the no-coverage ratio threshold (2/3 killed)", () => {
    const findings = noCoverageFindings(summarizeMutationReport(untested));
    expect(findings.some((f) => f.location === "well-tested")).toBe(false);
  });

  it("stays silent on a module too small to be a signal, even at 100% no-coverage", () => {
    const findings = noCoverageFindings(summarizeMutationReport(untested));
    expect(findings.some((f) => f.location === "tiny")).toBe(false);
  });

  it("states the exact never-executed count and ratio in the evidence", () => {
    const [finding] = noCoverageFindings(summarizeMutationReport(untested));
    expect(finding?.evidence).toContain("7/8 mutant(s)");
    expect(finding?.evidence).toContain("NEVER EXECUTED");
  });

  it("raises severity to High at or above a 90% no-coverage ratio", () => {
    const whollyUntested: StrykerReport = {
      schemaVersion: "1",
      files: { "dead-code/file.ts": { mutants: Array.from({ length: 6 }, (_, i) => mutant({ id: `d${i}`, status: "NoCoverage" })) } },
    };
    const [finding] = noCoverageFindings(summarizeMutationReport(whollyUntested));
    expect(finding?.severity).toBe("High");
  });
});

// #1100: a REAL Stryker 9.6.1 JSON capture (`npx stryker run stryker.vacuous.config.json` from
// targets/calibration/test-quality/, coverageAnalysis: "perTest"), committed byte-faithful with a
// sibling PROVENANCE.md, of the planted M8-P-VACUOUS-STRYKER fixture — vacuous.ts's gradeScore(),
// covered ONLY by vacuous.smoke.test.ts's single test, which calls gradeScore(85) and then asserts
// expect(true).toBe(true): the call executes real branches (coveredBy is non-empty) but the
// assertion never depends on the return value, so the live run scored 0% (10 Survived + 2
// NoCoverage of 12, 0 Killed) — the answer key for the testFiles/coveredBy/killedBy join. See
// targets/calibration/GROUND-TRUTH.md "M8 (#1100)" and src/scan/calibration/m8.entries.ts.
const vacuousReport = loadStrykerCapture("stryker-9.6.1-m8-vacuous.json");

describe("vacuousTestFiles / vacuousTestFindings (#1100) — live Stryker capture", () => {
  it("flags vacuous.smoke.test.ts: it covers 10 mutants but kills none of them", () => {
    const files = vacuousTestFiles(vacuousReport);
    expect(files).toHaveLength(1);
    expect(files[0]).toMatchObject({
      path: "vacuous.smoke.test.ts",
      vacuousTests: [{ id: "0", name: "gradeScore (vacuous smoke test) runs without throwing" }],
      executedMutantCount: 10,
    });
  });

  it("emits an M8-06 finding naming the test(s) and the executed-but-unkilled count", () => {
    const findings = vacuousTestFindings(vacuousReport);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      id: "M8-06-01",
      category: "Test quality",
      taxonomy: "M8 — Vacuous test (executes code, kills zero mutants)",
      location: "vacuous.smoke.test.ts",
      severity: "Medium",
      confidence: "Confirmed",
    });
    expect(findings[0]?.evidence).toContain("10 mutant(s)");
    expect(findings[0]?.evidence).toContain("gradeScore (vacuous smoke test) runs without throwing");
  });

  it("returns nothing when the report carries no testFiles (an older Stryker run, or a hand-assembled report)", () => {
    expect(vacuousTestFiles(m8Report)).toEqual([]);
  });

  it("clears a test file where at least one covering test kills something (discount.tautological.test.ts's real shape)", () => {
    // m8Report predates #1100 and has no testFiles — build a minimal one reusing its real
    // coveredBy/killedBy shape (test "4" DOES kill several discount.ts mutants).
    const withKills: StrykerReport = {
      ...m8Report,
      testFiles: { "discount.tautological.test.ts": { tests: [{ id: "4", name: "gives members a discount on a big order" }] } },
      files: { "discount.ts": { mutants: [mutant({ id: "d1", status: "Survived", coveredBy: ["4"] }), mutant({ id: "d2", status: "Killed", coveredBy: ["4"], killedBy: ["4"] })] } },
    };
    expect(vacuousTestFiles(withKills)).toEqual([]);
  });

  it("clears a test file that never ran against mutated code at all — that gap is NoCoverage's, not this one", () => {
    const neverRan: StrykerReport = {
      schemaVersion: "1",
      testFiles: { "unrelated.test.ts": { tests: [{ id: "9", name: "some other test" }] } },
      files: { "file.ts": { mutants: [mutant({ id: "f1", status: "NoCoverage" })] } },
    };
    expect(vacuousTestFiles(neverRan)).toEqual([]);
  });
});

// #224: supabase-multi-tenant-starter had no test script, no test-runner dep, and no Stryker
// config, so StrykerJS simply couldn't run — the CLI needs to detect that and report it as a
// finding instead of erroring out un-runnable.
describe("detectNoTestSuite", () => {
  it("reports missing when there's no package.json, no runner dep, and no Stryker config", () => {
    const result = detectNoTestSuite(undefined, false);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("no package.json found");
  });

  it("reports missing when scripts.test is only the npm-init placeholder and no runner dep/Stryker config exists", () => {
    const result = detectNoTestSuite({ scripts: { test: 'echo "Error: no test specified" && exit 1' } }, false);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("npm-init placeholder");
  });

  it("is not missing once a real test script is present", () => {
    const result = detectNoTestSuite({ scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }, false);
    expect(result.missing).toBe(false);
  });

  it("is not missing when a known test-runner dependency is present even without a wired test script", () => {
    const result = detectNoTestSuite({ devDependencies: { jest: "^29.0.0" } }, false);
    expect(result.missing).toBe(false);
  });

  it("is not missing when a Stryker config already exists, even with no test script/dep detected", () => {
    const result = detectNoTestSuite(undefined, true);
    expect(result.missing).toBe(false);
  });
});

// GitLab #2597 (479-R1-1): the census's zero-or-one-placeholder verdicts are claims about the whole tree, so a census that
// could not read paths that may hold tests gives a gap, never suite-absent. Rows with and without a gap, in both orders.
describe("detectNoTestSuite — a census with unreadable paths (#2597)", () => {
  const pkg = { scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } };
  const placeholder = { path: "src/smoke.test.ts", text: "import { it } from 'vitest';\nit('a', () => {});\n" };
  const real = { path: "src/real.test.ts", text: "import { expect, it } from 'vitest';\nimport { a } from './a';\nit('a', () => { expect(a).toBe(1); });\n" };

  const rows: [string, readonly { path: string; text: string }[], boolean, boolean][] = [
    // label, census, unreadable paths present, expected gap
    ["zero tests, nothing unreadable", [], false, false],
    ["zero tests, a path unreadable", [], true, true],
    ["one placeholder, nothing unreadable", [placeholder], false, false],
    ["one placeholder, a path unreadable", [placeholder], true, true],
    ["one real test, a path unreadable", [real], true, false],
  ];
  for (const [direction, order] of [["forward", rows], ["reversed", [...rows].reverse()]] as const) {
    for (const [label, census, gap, expectGap] of order) {
      it(`${label} (${direction})`, () => {
        const result = detectNoTestSuite(pkg, false, census, undefined, gap ? ["tests/"] : []);
        if (expectGap) {
          expect(result).toMatchObject({ missing: false, censusIncomplete: true });
          expect(result.reason).toContain("not assessed, not absent");
        } else if (census.length === 1 && census[0] === real) {
          expect(result).toEqual({ missing: false });
        } else {
          expect(result.missing).toBe(true);
          expect(result.censusIncomplete).toBeUndefined();
        }
      });
    }
  }

  it("gives a gap for an unreadable manifest, no tests read and an unreadable path", () => {
    const result = detectNoTestSuite(undefined, false, [], "could not be read", ["src/a.test.ts"]);
    expect(result).toMatchObject({ missing: false, censusIncomplete: true });
  });

  it("keeps a verdict that does not depend on the census: no runner at all is still suite-absent", () => {
    const result = detectNoTestSuite({ scripts: {} }, false, [], undefined, ["tests/"]);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("no known test-runner dependency");
  });

  it("words the module record as not assessed, not absent, with no M8-00", () => {
    const record = testCensusGapModuleRecord("the census found none");
    expect(record).toEqual({ status: "partial", note: expect.stringContaining("Not assessed, not absent: the census found none") });
    expect(Object.keys(record)).not.toContain("noSuite");
  });
});

// GitLab #1681: an unreadable package.json hides the test script and runner dependencies. M8-00 stays
// source-derivable only when the tree holds no test files; with test files the runner is unknown and the
// verdict is a disclosed gap naming the manifest, never a false "no automated test suite".
describe("detectNoTestSuite — unreadable package.json (#1681)", () => {
  const unreadable = "is not a JSON object (invalid JSON or the wrong shape)";

  it("says the manifest was unreadable, not that no package.json was found", () => {
    const result = detectNoTestSuite(undefined, false, undefined, unreadable);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain(`package.json ${unreadable}`);
    expect(result.reason).not.toContain("no package.json found");
  });

  it("keeps the zero-test-files verdict because it does not depend on the manifest", () => {
    const result = detectNoTestSuite(undefined, false, [], unreadable);
    expect(result).toMatchObject({ missing: true, reason: expect.stringContaining("ZERO test source files") });
  });

  it("builds a partial, not-suite-absent record and a coverage-disclosure finding that name the manifest", () => {
    const finding = invalidManifestFinding(unreadable, 3);
    expect(finding).toMatchObject({ id: "M8-MANIFEST-00", taxonomy: "M8 — Manifest unreadable, test suite not assessed", location: "package.json" });
    expect(finding.id).not.toBe("M8-00");
    expect(finding.evidence).toContain(`package.json ${unreadable}`);
    expect(finding.evidence).toContain("3 test source file(s)");
    expect(finding.evidence).toContain("NOT an absent suite");
    const record = invalidManifestModuleRecord(unreadable, 3);
    expect(record.status).toBe("partial");
    expect(record).not.toHaveProperty("noSuite");
    expect(record.note).toContain("package.json");
  });
});

// #252: harness present but suite absent — the agreed threshold is "zero test files, or a single
// placeholder/smoke spec". A single MEANINGFUL spec still counts as a suite (proposit's one real
// vitest spec must keep its mutation baseline; multi-tenant-starter's one real RLS test must keep
// its Docker not-run reason rather than being reclassified as no-suite).
describe("detectNoTestSuite — #252 harness-but-no-suite threshold", () => {
  const harness = { scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } };
  const realSpec = {
    path: "src/thing.test.ts",
    text: `import { it, expect } from "vitest";\nimport { add } from "./thing";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\nit("rejects negatives", () => { expect(() => add(-1, 2)).toThrow(); });\n`,
  };

  it("reports missing when a harness is configured but the tree has zero test files", () => {
    const result = detectNoTestSuite(harness, false, []);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("ZERO test files");
  });

  it("reports missing when the only test file is a placeholder (no test cases)", () => {
    const result = detectNoTestSuite(harness, false, [{ path: "smoke.test.ts", text: "// TODO write tests\n" }]);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("smoke.test.ts");
    expect(result.reason).toContain("placeholder");
  });

  it("reports missing when the only test file asserts nothing", () => {
    const result = detectNoTestSuite(harness, false, [
      { path: "app.spec.ts", text: `it("boots", async () => { await import("./app"); });\n` },
    ]);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("zero assertions");
  });

  it("reports missing when the only test file's assertions are constant tautologies", () => {
    const result = detectNoTestSuite(harness, false, [
      { path: "sanity.test.ts", text: `it("works", () => { expect(true).toBe(true); });\ntest("still works", () => { expect(1).toBe(1); });\n` },
    ]);
    expect(result.missing).toBe(true);
    expect(result.reason).toContain("tautological");
  });

  it("does NOT report missing for a single meaningful spec — the threshold is ≤1 placeholder, not ≤1 file", () => {
    expect(detectNoTestSuite(harness, false, [realSpec]).missing).toBe(false);
  });

  it("does NOT report missing for two files even if one is a placeholder", () => {
    const placeholder = { path: "smoke.test.ts", text: `it("is alive", () => {});\n` };
    expect(detectNoTestSuite(harness, false, [realSpec, placeholder]).missing).toBe(false);
  });

  it("keeps the pre-#252 behavior when no census is supplied", () => {
    expect(detectNoTestSuite(harness, false).missing).toBe(false);
  });
});

describe("isPlaceholderSpec (#252)", () => {
  it("calls a real assertion over computed values meaningful", () => {
    expect(isPlaceholderSpec(`it("x", () => { expect(compute(4)).toEqual({ total: 8 }); });`).placeholder).toBe(false);
  });
  it("handles node:test style assert calls as real assertions", () => {
    expect(isPlaceholderSpec(`test("rls", async () => { assert.ok(rows.length > 0); });`).placeholder).toBe(false);
  });
  it("treats a nested constant-only expectation as tautological", () => {
    expect(isPlaceholderSpec(`it("x", () => { expect(true).toBe(true); });`)).toMatchObject({ placeholder: true });
  });
});

describe("noTestSuiteFinding / noTestSuiteModuleRecord", () => {
  it("emits a High-severity M8 finding carrying the detection reason", () => {
    const finding = noTestSuiteFinding("no package.json found; no known test-runner dependency; no stryker.conf.* found");
    expect(finding).toMatchObject({ severity: "High", confidence: "Confirmed", taxonomy: "M8 — No automated test suite" });
    expect(finding.evidence).toContain("no package.json found");
  });

  it("flags the record noSuite:true so the M8 probe can read it as a complete verdict, not a gap (#754)", () => {
    const record = noTestSuiteModuleRecord("no package.json found");
    expect(record).toMatchObject({ status: "partial", noSuite: true });
    expect(record.note).toContain("no package.json found");
  });
});

describe("detectTestRunner / scaffoldStrykerConfig (#513)", () => {
  it("detects vitest/jest/mocha from either dependency block, mapping to the Stryker runner plugin", () => {
    expect(detectTestRunner({ devDependencies: { vitest: "^3.0.0" } })).toEqual({ runner: "vitest", plugin: "@stryker-mutator/vitest-runner" });
    expect(detectTestRunner({ dependencies: { mocha: "^10.0.0" } })).toEqual({ runner: "mocha", plugin: "@stryker-mutator/mocha-runner" });
  });

  it("prefers vitest over jest when both are present, and detects nothing for unsupported runners", () => {
    expect(detectTestRunner({ devDependencies: { jest: "^29.0.0", vitest: "^3.0.0" } })?.runner).toBe("vitest");
    expect(detectTestRunner({ devDependencies: { ava: "^6.0.0" } })).toBeUndefined();
    expect(detectTestRunner(undefined)).toBeUndefined();
  });

  it("scaffolds the minimal config the M8 wrapper needs: perTest coverage, json reporter, detected runner", () => {
    const cfg = scaffoldStrykerConfig("jest", ["src"]);
    expect(cfg).toMatchObject({ testRunner: "jest", coverageAnalysis: "perTest" });
    expect(cfg.reporters).toContain("json");
    expect(cfg.jsonReporter).toEqual({ fileName: "reports/mutation/mutation.json" });
  });

  // #1284: Stryker's default plugin discovery (`plugins: ["@stryker-mutator/*"]`) globs relative to
  // wherever @stryker-mutator/core itself resolved from — MEASURED against the installed 9.6.1
  // source, that does not reliably reach a sibling runner package under pnpm's content-addressable
  // node_modules layout, even though the plugin is genuinely installed and resolves fine as a bare
  // import. Naming it explicitly skips the glob (and the layout it depends on) entirely.
  it("names the runner plugin explicitly rather than relying on Stryker's default glob discovery", () => {
    expect(scaffoldStrykerConfig("jest", ["src"]).plugins).toEqual(["@stryker-mutator/jest-runner"]);
    expect(scaffoldStrykerConfig("vitest", []).plugins).toEqual(["@stryker-mutator/vitest-runner"]);
    expect(scaffoldStrykerConfig("mocha", ["src"]).plugins).toEqual(["@stryker-mutator/mocha-runner"]);
  });

  it("builds mutate globs only from source dirs that exist, excluding tests/types/node_modules", () => {
    const cfg = scaffoldStrykerConfig("vitest", ["src", "app"]);
    expect(cfg.mutate).toEqual([
      "src/**/*.{js,jsx,ts,tsx,cjs,mjs,cts,mts}",
      "app/**/*.{js,jsx,ts,tsx,cjs,mjs,cts,mts}",
      "!**/*.test.*",
      "!**/*.spec.*",
      "!**/__tests__/**",
      "!**/*.d.ts",
      "!**/node_modules/**",
    ]);
  });

  it("omits mutate entirely when no known source dir exists — Stryker defaults, honestly unverifiable scope", () => {
    const cfg = scaffoldStrykerConfig("vitest", []);
    expect("mutate" in cfg).toBe(false);
    expect(verifyMutationScope(["a.ts"], undefined, ["a.ts"]).verified).toBe(false);
  });

  it("scaffolded globs are evaluable by the #504 scope check — a scaffolded run's scope is always verifiable", () => {
    const cfg = scaffoldStrykerConfig("vitest", ["src"]);
    const scope = verifyMutationScope(["src/a.ts"], cfg.mutate as string[], ["src/a.ts", "src/b.ts", "src/a.test.ts", "src/types.d.ts"]);
    expect(scope.verified).toBe(true);
    expect(scope.scoped).toBe(true);
    expect(scope.missing).toEqual(["src/b.ts"]);
  });

  it("mutationNotRunModuleRecord states the full degradation ladder and the reason — never a silent drop", () => {
    const record = mutationNotRunModuleRecord("no recognized test runner");
    expect(record.status).toBe("partial");
    expect(record.note).toContain("no recognized test runner");
    expect(record.note).toMatch(/full mutation.*--stub-check.*test-intent.*M8-00/s);
  });
});

// GitLab #3312 (operator ruling 2026-12-22): a node:test suite runs through Stryker's command test runner.
describe("node:test through Stryker's command test runner (GitLab #3312)", () => {
  const suite = (test: string, scripts: Record<string, string> = {}) => ({ scripts: { ...scripts, test } });

  it.each([
    "node --test",
    "node --test 'test/**/*.test.js'",
    "node --import tsx --test test/",
    "node --test-reporter=spec --test --test-concurrency 2",
    "NODE_ENV=test TZ=UTC node --test",
    "cross-env NODE_ENV=test node --enable-source-maps --test",
    "node --test $(find test -name '*.test.js')",
  ])("drives `%s`", (script) => {
    expect(detectTestRunner(suite(script))).toEqual({ runner: "node:test" });
  });

  it.each([
    ["node --test | tap-spec", "more than one command"],
    ["npm run lint && node --test", "more than one command"],
    ["c8 node --test", "a program other than `node`"],
    ["tsx --test", "a program other than `node`"],
    ["node --test --watch", "watch mode"],
  ])("does not drive `%s`, and says why", (script, why) => {
    expect(detectTestRunner(suite(script))).toBeUndefined();
    expect(noTestRunnerReason(suite(script), "to scaffold one for")).toMatch(/^no recognized test runner .* to scaffold one for; the test script runs node:test, which was not driven because /);
    expect(noTestRunnerReason(suite(script), "")).toContain(why);
  });

  it("does not drive a suite with an npm hook, which would run again for every mutant", () => {
    for (const hook of ["pretest", "posttest"]) {
      expect(detectTestRunner(suite("node --test", { [hook]: "eslint ." }))).toBeUndefined();
      expect(noTestRunnerReason(suite("node --test", { [hook]: "eslint ." }), "")).toContain(`\`${hook}\` script`);
    }
  });

  it("does not take a script file that is handed `--test`, or another runner's `--test`, for node:test", () => {
    for (const script of ["node run-tests.js --test", "playwright test --test", "ava"]) {
      expect(detectTestRunner(suite(script)), script).toBeUndefined();
      expect(noTestRunnerReason(suite(script), ""), script).not.toContain("the test script runs node:test");
    }
  });

  it("keeps the plugin runner of a project that installs one, whatever its test script says", () => {
    for (const runner of ["vitest", "jest", "mocha"]) {
      expect(detectTestRunner({ ...suite("node --test"), devDependencies: { [runner]: "1.0.0" } })).toEqual({ runner, plugin: `@stryker-mutator/${runner}-runner` });
    }
  });

  it("scaffolds the command runner with no plugin, no coverage analysis and one mutant at a time", () => {
    const cfg = scaffoldStrykerConfig("node:test", ["src"]);
    expect(cfg).toMatchObject({ testRunner: "command", commandRunner: { command: "npm test" }, coverageAnalysis: "off", plugins: [], concurrency: 1 });
    expect(cfg.mutate).toEqual(scaffoldStrykerConfig("vitest", ["src"]).mutate);
  });

  const mutant = (id: string, status: StrykerMutant["status"]): StrykerMutant => ({ id, mutatorName: "BooleanLiteral", status, testsCompleted: 1, location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } });
  const report = (testRunner: string | undefined, ...files: StrykerMutant["status"][][]): StrykerReport => ({
    config: { ...(testRunner === undefined ? {} : { testRunner }), coverageAnalysis: "perTest" },
    files: Object.fromEntries(files.map((statuses, f) => [`src/f${f}.js`, { mutants: statuses.map((status, i) => mutant(`${f}-${i}`, status)) }])),
  });

  it("discloses the missing per-test coverage for any run the report says used the command runner, and no other", () => {
    expect(perTestCoverageGap(report("command", ["Killed"]))).toMatchObject({ status: "not-assessed", note: expect.stringContaining("Every mutant ran the whole test suite") });
    expect(perTestCoverageGap(report("Command", ["Killed"]))).toBeDefined();
    for (const runner of ["vitest", "jest", "mocha", undefined]) expect(perTestCoverageGap(report(runner, ["Killed"])), runner).toBeUndefined();
  });

  it("says it in the report's scope statement and leaves out the covered-code score", () => {
    const measured = report("command", ["Killed", "Survived"]);
    const summary = summarizeMutationReport(measured);
    const run = { summary, reportRows: toReportRows(summary), scope: { verified: true, scoped: false, note: "Complete fixture population" } };
    const gap = perTestCoverageGap(measured);
    expect(testQualityFromArtifact(run)).toHaveProperty("mutationScoreBasedOnCoveredCode", 50);
    const quality = testQualityFromArtifact({ ...run, perTestCoverage: gap });
    expect(quality).toMatchObject({ mutationScore: 50, scopeNote: expect.stringContaining(gap!.note) });
    expect(quality).not.toHaveProperty("mutationScoreBasedOnCoveredCode");
  });

  // 247-R1-1: Harvey's own runs are never incremental here; a report handed to --report may be.
  it("says every mutant ran only for a report that did not reuse earlier results", () => {
    const measured = report("command", ["Killed"]);
    const noteWith = (config: Record<string, unknown>) => perTestCoverageGap({ ...measured, config: { ...measured.config, ...config } })!.note;
    for (const config of [{}, { incremental: false }, { incremental: true, force: true }]) expect(noteWith(config)).toContain("Every mutant ran the whole test suite");
    expect(noteWith({ incremental: true })).not.toContain("Every mutant ran");
    expect(noteWith({ incremental: true })).toContain("repeats the earlier result of every mutant whose source did not change");
  });

  it("gives no score when no mutant in any file was detected, and one as soon as any was, in either order", () => {
    expect(commandRunnerNothingDetected(report("command", ["Survived"], ["Survived", "Ignored"]))?.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("every one of the 2 mutants") });
    for (const detected of ["Killed", "Timeout"] as const) {
      expect(commandRunnerNothingDetected(report("command", ["Survived"], [detected]))).toBeUndefined();
      expect(commandRunnerNothingDetected(report("command", [detected], ["Survived"]))).toBeUndefined();
    }
    expect(commandRunnerNothingDetected(report("command", ["Ignored"]))).toBeUndefined();
    expect(commandRunnerNothingDetected(report("vitest", ["Survived"]))).toBeUndefined();
  });

  it.each([
    ["spec", "✔ adds (0.5ms)\n✖ subtracts (1.2ms)\nℹ fail 1", "✖ subtracts (1.2ms)"],
    ["TAP", "TAP version 13\nok 1 - adds\nnot ok 2 - subtracts\n  ---", "not ok 2 - subtracts"],
  ])("names the failing test of a dry run the command runner reports only as All tests (%s)", (_reporter, output, says) => {
    const text = `12:07:12 (1) ERROR DryRunExecutor One or more tests failed in the initial test run:\n\tAll tests\n\t\t\n> pkg@1.0.0 test\n> node --test\n\n${output}\n12:07:12 (1) ERROR Stryker There were failed tests in the initial test run.\n`;
    expect(detectDryRunFailure(text)).toMatchObject({ failed: true, kind: "tests-failed", detail: says });
  });
});

describe("TS7 tsconfig-preprocessor bypass (#773)", () => {
  it("flags TypeScript 7 and newer as incompatible, and pre-7 versions as fine", () => {
    expect(isIncompatibleTypeScript7("7.0.2")).toBe(true);
    expect(isIncompatibleTypeScript7("8.1.0")).toBe(true);
    expect(isIncompatibleTypeScript7("5.9.3")).toBe(false);
    expect(isIncompatibleTypeScript7("6.9.9")).toBe(false);
    expect(isIncompatibleTypeScript7(undefined)).toBe(false);
  });

  it("withTs7TsconfigBypass adds tsconfigFile without mutating or dropping the original config", () => {
    const original = { testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/**/*.ts"] };
    const patched = withTs7TsconfigBypass(original);
    expect(patched).toMatchObject({ testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/**/*.ts"] });
    expect(patched.tsconfigFile).toBe(TS7_TSCONFIG_BYPASS_FILENAME);
    expect(original).not.toHaveProperty("tsconfigFile"); // never mutates the input
  });

  it("withOffTreeScratch redirects all three Stryker write locations without mutating or dropping the original", () => {
    const original = { testRunner: "vitest", coverageAnalysis: "perTest", tempDirName: "stryker-tmp", jsonReporter: { fileName: "reports/mutation/mutation.json" } };
    const paths = { tempDir: "/scratch/stryker-tmp", reportFile: "/scratch/reports/mutation/mutation.json", incrementalFile: "/scratch/incremental.json" };
    const patched = withOffTreeScratch(original, paths);
    expect(patched.tempDirName).toBe("/scratch/stryker-tmp");
    expect(patched.jsonReporter).toEqual({ fileName: "/scratch/reports/mutation/mutation.json" });
    expect(patched.incrementalFile).toBe("/scratch/incremental.json");
    expect(patched.testRunner).toBe("vitest"); // everything else survives
    expect(original.tempDirName).toBe("stryker-tmp"); // never mutates the input
    expect(original.jsonReporter.fileName).toBe("reports/mutation/mutation.json");
  });

  // GitLab #4290: the event-recorder reporter empties its folder when Stryker starts.
  it("withOffTreeScratch redirects the event recorder's folder off the tree", () => {
    const patched = withOffTreeScratch({ eventReporter: { baseDir: "src" } }, { tempDir: "/s/t", reportFile: "/s/reports/mutation.json", incrementalFile: "/s/i.json" });
    expect(patched.eventReporter).toEqual({ baseDir: "/s/reports/events" });
  });

  it("withCheckoutAsCwd turns off what writes into the working directory and keeps the rest", () => {
    const config = { testRunner: "vitest", inPlace: true, fileLogLevel: "trace", reporters: ["event-recorder"], symlinkNodeModules: false };
    expect(withCheckoutAsCwd(config)).toEqual({ testRunner: "vitest", inPlace: false, fileLogLevel: "off", reporters: [], symlinkNodeModules: false });
    expect(config.inPlace).toBe(true);
  });

  it("withOffTreeScratch keeps the target's other jsonReporter keys while overriding fileName", () => {
    const patched = withOffTreeScratch({ jsonReporter: { fileName: "reports/x.json", someFutureOption: true } }, { tempDir: "/s/t", reportFile: "/s/r.json", incrementalFile: "/s/i.json" });
    expect(patched.jsonReporter).toEqual({ fileName: "/s/r.json", someFutureOption: true });
  });

  it("captures JSON alongside an HTML-only configuration without changing that configuration", () => {
    const original = { reporters: ["html"], htmlReporter: { fileName: "existing/index.html", title: "Client" } };
    const patched = withOffTreeScratch(original, { tempDir: "/s/t", reportFile: "/s/reports/mutation.json", incrementalFile: "/s/i.json" });
    expect(patched.reporters).toEqual(["html", "json"]);
    expect(patched.htmlReporter).toEqual({ fileName: "/s/reports/index.html", title: "Client" });
    expect(original).toEqual({ reporters: ["html"], htmlReporter: { fileName: "existing/index.html", title: "Client" } });
  });

  it("withOffTreeScratch redirects a config that declared none of the three (Stryker's cwd-relative defaults would apply)", () => {
    const patched = withOffTreeScratch({ testRunner: "jest" }, { tempDir: "/s/t", reportFile: "/s/r.json", incrementalFile: "/s/i.json" });
    expect(patched.tempDirName).toBe("/s/t");
    expect(patched.jsonReporter).toEqual({ fileName: "/s/r.json" });
  });

  it("detectTs7TsconfigCrash recognizes the exact upstream crash signature, with or without the `ts.` receiver", () => {
    expect(detectTs7TsconfigCrash("TypeError: ts.parseConfigFileTextToJson is not a function")).toBe(true);
    expect(detectTs7TsconfigCrash("    at TSConfigPreprocessor.rewriteTSConfigFile (parseConfigFileTextToJson is not a function)")).toBe(true);
  });

  it("detectTs7TsconfigCrash does not fire on unrelated Stryker output (no false positives)", () => {
    expect(detectTs7TsconfigCrash("Final mutation score of 42.00 is lower than break threshold")).toBe(false);
    expect(detectTs7TsconfigCrash("")).toBe(false);
  });
});

describe("planTsconfigRewrites — Harvey's own preprocessor replacement (#773 reopened)", () => {
  // The exact shape MEASURED 2026-07-27 against a real TS7 target (apps/web extending a
  // repo-root tsconfig.base.json two levels up) — the standard monorepo pattern the bypass alone
  // left broken.
  const files = new Map<string, string>([
    ["/repo/apps/web/tsconfig.json", JSON.stringify({ extends: "../../tsconfig.base.json", include: ["src"] })],
    ["/repo/tsconfig.base.json", JSON.stringify({ compilerOptions: { strict: true } })],
  ]);
  const readFile = (p: string) => files.get(p);

  it("rewrites an extends chain reaching outside the boundary dir to an absolute path", () => {
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", readFile);
    expect(rewrites).toHaveLength(1);
    expect(rewrites[0]!.path).toBe("/repo/apps/web/tsconfig.json");
    const rewritten = JSON.parse(rewrites[0]!.text);
    expect(rewritten.extends).toBe("/repo/tsconfig.base.json");
    expect(rewritten.include).toEqual(["src"]); // everything else survives
  });

  it("leaves an extends chain that stays inside the boundary dir untouched — no rewrite needed", () => {
    const inside = new Map([
      ["/repo/apps/web/tsconfig.json", JSON.stringify({ extends: "./tsconfig.local.json" })],
      ["/repo/apps/web/tsconfig.local.json", JSON.stringify({ compilerOptions: {} })],
    ]);
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) => inside.get(p));
    expect(rewrites).toEqual([]);
  });

  it("recurses through an inside hop to rewrite a further outside hop (a 2-level chain)", () => {
    const chain = new Map([
      ["/repo/apps/web/tsconfig.json", JSON.stringify({ extends: "./tsconfig.local.json" })],
      ["/repo/apps/web/tsconfig.local.json", JSON.stringify({ extends: "../../tsconfig.base.json" })],
      ["/repo/tsconfig.base.json", JSON.stringify({ compilerOptions: {} })],
    ]);
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) => chain.get(p));
    expect(rewrites).toHaveLength(1);
    expect(rewrites[0]!.path).toBe("/repo/apps/web/tsconfig.local.json");
    expect(JSON.parse(rewrites[0]!.text).extends).toBe("/repo/tsconfig.base.json");
  });

  it("rewrites references[].path the same way as extends", () => {
    const refs = new Map([
      ["/repo/apps/web/tsconfig.json", JSON.stringify({ references: [{ path: "../../packages/shared" }] })],
    ]);
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) => refs.get(p));
    expect(rewrites).toHaveLength(1);
    expect(JSON.parse(rewrites[0]!.text).references).toEqual([{ path: "/repo/packages/shared" }]);
  });

  it("leaves an already-absolute extends alone — Stryker's own preprocessor only rewrites relative refs", () => {
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) =>
      new Map([["/repo/apps/web/tsconfig.json", JSON.stringify({ extends: "/opt/shared/tsconfig.json" })]]).get(p),
    );
    expect(rewrites).toEqual([]);
  });

  it("returns no rewrites when the entry tsconfig doesn't exist", () => {
    expect(planTsconfigRewrites("/repo/apps/web", "tsconfig.json", () => undefined)).toEqual([]);
  });

  it("parses JSONC and rewrites an external extensionless config reference", () => {
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) =>
      p === "/repo/apps/web/tsconfig.json" ? "// a comment\n{ \"extends\": \"../../tsconfig.base\", }" : undefined,
    );
    expect(rewrites).toHaveLength(1);
    expect(JSON.parse(rewrites[0]!.text).extends).toBe("/repo/tsconfig.base");
  });

  it("rewrites every external entry in an extends array", () => {
    const rewrites = planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) =>
      p === "/repo/apps/web/tsconfig.json" ? JSON.stringify({ extends: ["../../base-a.json", "../../base-b"] }) : undefined,
    );
    expect(JSON.parse(rewrites[0]!.text).extends).toEqual(["/repo/base-a.json", "/repo/base-b"]);
  });

  it("expands a directory project reference to tsconfig.json without reading the directory as a file", () => {
    const reads: string[] = [];
    const files = new Map([
      ["/repo/apps/web/tsconfig.json", JSON.stringify({ references: [{ path: "./reference" }] })],
      ["/repo/apps/web/reference/tsconfig.json", JSON.stringify({ extends: "../../../base.json" })],
    ]);
    expect(() => planTsconfigRewrites("/repo/apps/web", "tsconfig.json", (p) => {
      reads.push(p);
      if (p === "/repo/apps/web/reference") throw Object.assign(new Error("directory"), { code: "EISDIR" });
      return files.get(p);
    })).not.toThrow();
    expect(reads).toContain("/repo/apps/web/reference/tsconfig.json");
  });

  it("does not infinite-loop on a cyclic extends chain", () => {
    const cyclic = new Map([
      ["/repo/a/tsconfig.json", JSON.stringify({ extends: "../b/tsconfig.json" })],
      ["/repo/b/tsconfig.json", JSON.stringify({ extends: "../a/tsconfig.json" })],
    ]);
    expect(() => planTsconfigRewrites("/repo/a", "tsconfig.json", (p) => cyclic.get(p))).not.toThrow();
  });
});

describe("verifyMutationScope (#504)", () => {
  const SOURCES = ["src/auth.ts", "src/billing.ts", "src/util/dates.ts", "src/types.d.ts", "scripts/build.ts", "src/auth.test.ts"];
  const GLOBS = ["src/**/*.ts", "!**/*.test.ts"];

  it("verifies a run that covered every file the configured mutate globs match", () => {
    const scope = verifyMutationScope(["src/auth.ts", "src/billing.ts", "src/util/dates.ts"], GLOBS, SOURCES);
    expect(scope).toMatchObject({ verified: true, scoped: false, expectedFileCount: 3 });
  });

  it("flags a subset run as scoped, naming the count and the missing files — the ATC 263-file case in miniature", () => {
    const scope = verifyMutationScope(["src/auth.ts"], GLOBS, SOURCES);
    expect(scope.scoped).toBe(true);
    expect(scope.missingCount).toBe(2);
    expect(scope.missing).toEqual(["src/billing.ts", "src/util/dates.ts"]);
    expect(scope.note).toContain("src/billing.ts");
  });

  it("excludes .d.ts files from the expected set — no executable code, no mutants, no false scoping", () => {
    const scope = verifyMutationScope(["src/auth.ts", "src/billing.ts", "src/util/dates.ts"], ["src/**/*.ts", "!**/*.test.ts"], SOURCES);
    expect(scope.scoped).toBe(false);
  });

  it("respects negation globs — test files the config excludes are not expected", () => {
    const scope = verifyMutationScope(["src/auth.ts", "src/billing.ts", "src/util/dates.ts"], GLOBS, SOURCES);
    expect(scope.scoped).toBe(false);
  });

  it("expands brace alternations like real Stryker configs use", () => {
    const scope = verifyMutationScope(["src/auth.ts"], ["{src,lib}/**/*.{ts,tsx}", "!**/*.test.ts", "!**/*.d.ts"], ["src/auth.ts", "lib/x.tsx"]);
    expect(scope.scoped).toBe(true);
    expect(scope.missing).toEqual(["lib/x.tsx"]);
  });

  it("reports unverifiable (never guessing) when there are no statically readable mutate globs", () => {
    const scope = verifyMutationScope(["src/auth.ts"], undefined, SOURCES);
    expect(scope).toMatchObject({ verified: false, scoped: false });
    expect(scope.note).toMatch(/not statically readable/);
  });

  it("reports unverifiable on glob syntax it cannot evaluate, naming the glob", () => {
    const scope = verifyMutationScope(["src/auth.ts"], ["src/**/!(*.spec).ts"], SOURCES);
    expect(scope).toMatchObject({ verified: false, scoped: false });
    expect(scope.note).toContain("!(*.spec)");
  });

  it("refuses a vacuous whole-repo verdict when configured globs match no source files", () => {
    const scope = verifyMutationScope([], ["src/**/*.ts"], []);
    expect(scope).toMatchObject({ verified: false, scoped: false, configuredFileCount: 0, expectedFileCount: 0 });
    expect(scope.note).toContain("matched zero source files");
  });

  it("conserves configured exclusions and imported staging uncertainty per file", () => {
    const scope = verifyMutationScope(
      ["src/auth.ts"],
      ["**/*.ts"],
      ["src/auth.ts", ".pnpm-store/pkg/cached.ts"],
      { excludedReasons: { ".pnpm-store/pkg/cached.ts": "pnpm package store" } },
    );
    expect(scope).toMatchObject({ verified: true, configuredFileCount: 2, expectedFileCount: 1 });
    expect(scope.files).toEqual([
      expect.objectContaining({ path: "src/auth.ts", inventory: "included", staged: "unknown for imported report", instrumented: "confirmed by report row", reported: true }),
      expect.objectContaining({ path: ".pnpm-store/pkg/cached.ts", inventory: "excluded", inventoryReason: "pnpm package store", staged: "unknown for imported report", reported: false, absenceReason: expect.stringContaining("excluded from the product inventory") }),
    ]);
  });

  it("keeps an unresolved inventory partial even when every visible file has a report row", () => {
    const scope = verifyMutationScope(["src/auth.ts", "src/billing.ts", "src/util/dates.ts"], GLOBS, SOURCES, { inventoryGaps: ["vite.config.ts: dynamic outDir"] });
    expect(scope).toMatchObject({ verified: false, scoped: false, expectedFileCount: 3 });
    expect(scope.note).toContain("dynamic outDir");
  });

  // #1309: the branch #504's own tests skipped — verified: false is neither a proven full run nor
  // a proven subset, so it needs its OWN moduleRecord (the caller in src/cli/mutation-scan.ts wires
  // this in whenever scope.verified is false), never silence that lets a full `ran` stand.
  it("unverifiableScopeModuleRecord is partial and carries the scope's own unverifiable note", () => {
    const noGlobs = verifyMutationScope(["src/a.ts"], undefined, ["src/a.ts", "src/b.ts"]);
    expect(noGlobs).toMatchObject({ verified: false, scoped: false });
    const record = unverifiableScopeModuleRecord(noGlobs);
    expect(record.status).toBe("partial");
    expect(record.note).toMatch(/#1309/);
    expect(record.note).toMatch(/not statically readable/);

    const badGlob = verifyMutationScope(["src/auth.ts"], ["src/**/!(*.spec).ts"], SOURCES);
    const record2 = unverifiableScopeModuleRecord(badGlob);
    expect(record2.note).toContain("!(*.spec)");
  });

  it("scopedRunModuleRecord is partial and says a subset is never the module's measurement", () => {
    const scope = verifyMutationScope(["src/auth.ts"], GLOBS, SOURCES);
    const record = scopedRunModuleRecord(scope);
    expect(record.status).toBe("partial");
    expect(record.note).toMatch(/never ran \(#504\)/);
    expect(record.note).toContain("src/billing.ts");
  });
});

describe("detectTestEnv (#503)", () => {
  it("reads a YAML env mapping from a CI workflow — the ATC TZ case", () => {
    const env = detectTestEnv([{ path: ".github/workflows/ci.yml", text: "jobs:\n  test:\n    env:\n      TZ: Pacific/Honolulu\n" }]);
    expect(env).toEqual([{ key: "TZ", value: "Pacific/Honolulu", source: ".github/workflows/ci.yml" }]);
  });

  it("reads an inline env prefix from a package.json test script", () => {
    const env = detectTestEnv([{ path: "package.json (scripts)", text: JSON.stringify({ test: "TZ=UTC vitest run" }) }]);
    expect(env).toEqual([{ key: "TZ", value: "UTC", source: "package.json (scripts)" }]);
  });

  it("reads a quoted env object entry from a vitest config", () => {
    const env = detectTestEnv([{ path: "vitest.config.ts", text: `export default { test: { env: { TZ: "America/New_York", LANG: "en_US.UTF-8" } } };` }]);
    expect(env).toContainEqual({ key: "TZ", value: "America/New_York", source: "vitest.config.ts" });
    expect(env).toContainEqual({ key: "LANG", value: "en_US.UTF-8", source: "vitest.config.ts" });
  });

  it("reads a process.env assignment from a setup file — the runtime-reassignment pattern that needs process-start replication", () => {
    const env = detectTestEnv([{ path: "vitest.setup.ts", text: `process.env.TZ = "Pacific/Honolulu";\n` }]);
    expect(env).toEqual([{ key: "TZ", value: "Pacific/Honolulu", source: "vitest.setup.ts" }]);
  });

  it("first declaration per key wins across the caller-ordered file list (runner config beats workflow)", () => {
    const env = detectTestEnv([
      { path: "vitest.config.ts", text: `env: { TZ: "UTC" }` },
      { path: ".github/workflows/ci.yml", text: "env:\n  TZ: Pacific/Honolulu\n" },
    ]);
    expect(env).toEqual([{ key: "TZ", value: "UTC", source: "vitest.config.ts" }]);
  });

  it("ignores env keys outside the locale/timezone allowlist — CI secrets must never be scraped", () => {
    const env = detectTestEnv([{ path: ".github/workflows/ci.yml", text: "env:\n  DATABASE_URL: postgres://x\n  API_TOKEN: abc\n" }]);
    expect(env).toEqual([]);
  });
});

describe("detectDryRunFailure / dry-run-failure verdict (#503)", () => {
  const STRYKER_FAIL = [
    "12:01:02 (1234) ERROR Stryker Something went wrong",
    "× src/format-date.test.ts > formats a negative-UTC-offset timezone",
    "ConfigError: There were failed tests in the initial test run.",
  ].join("\n");

  it("recognizes Stryker's failed-initial-test-run abort and extracts the first failing test line", () => {
    const verdict = detectDryRunFailure(STRYKER_FAIL);
    expect(verdict.failed).toBe(true);
    expect(verdict.detail).toContain("format-date.test.ts");
  });

  it("recognizes an initial-test-run timeout", () => {
    expect(detectDryRunFailure("Initial test run timed out!").failed).toBe(true);
  });

  it("does not fire on ordinary Stryker output (break-threshold exit, score table)", () => {
    expect(detectDryRunFailure("Final mutation score of 42.00 is lower than break threshold").failed).toBe(false);
  });

  // #1284: MEASURED against the installed Stryker 9.6.1 source
  // (@stryker-mutator/core/dist/src/process/3-dry-run-executor.js's validateResultCompleted) — a
  // dry run that ERRORS or TIMES OUT (DryRunStatus.Error/Timeout, as opposed to running tests that
  // then fail) throws the plain "Something went wrong in the initial test run", not either phrase
  // the regex previously recognized. Before this fix that phrase went unmatched, and the CLI's
  // "report not found" fallback wrote NO artifact at all — a real Stryker 9.6.1 run against a
  // TypeScript-7 target hit exactly this in #773's own verification.
  it("recognizes Stryker 9.6.1's actual 'something went wrong' phrasing for an errored/timed-out dry run", () => {
    const STRYKER_961_ERROR = ["12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:", "\tTypeError: Cannot read properties of undefined", "12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run"].join("\n");
    const verdict = detectDryRunFailure(STRYKER_961_ERROR);
    expect(verdict.failed).toBe(true);
    // GitLab #2362: the detail quotes the error Stryker listed, not its generic closing line.
    expect(verdict.detail).toContain("TypeError: Cannot read properties of undefined");
  });

  // GitLab #2362: Stryker's coloured INFO line "Starting initial test run" was reported as the first failure (ANSI codes included)
  // in the client-visible M8-03 evidence, ahead of the test it printed a few lines later.
  it("names the failing test Stryker lists, not its coloured INFO line", () => {
    const output = "\u001b[32m12:07:12 (1) INFO DryRunExecutor\u001b[39m Starting initial test run (vitest test runner)\n\u001b[91m12:07:12 (1) ERROR DryRunExecutor\u001b[39m One or more tests failed in the initial test run:\n\tinstrumentation compatibility\n\t\texpected 1 to be undefined\n\u001b[91m12:07:12 (1) ERROR Stryker\u001b[39m There were failed tests in the initial test run.\n";
    const verdict = detectDryRunFailure(output);
    expect(verdict.failed).toBe(true);
    expect(verdict.detail).toBe("instrumentation compatibility: expected 1 to be undefined");
  });

  it("redacts a credential and control characters from the detail it returns, for both lookups", () => {
    const secret = "sk_live_" + "ABCDEF0123456789abcdef01";
    const listed = detectDryRunFailure(`One or more tests failed in the initial test run:\n\tcharges\n\t\texpected '${secret}' to be undefined \u0007x\u202Ey\nThere were failed tests in the initial test run.\n`);
    const marked = detectDryRunFailure(`There were failed tests in the initial test run.\n\u00d7 src/pay.test.ts > pays with ${secret}\u0000\n`);
    for (const verdict of [listed, marked]) {
      expect(verdict.failed).toBe(true);
      expect(verdict.detail).not.toContain(secret);
      expect([...verdict.detail!].filter(char => "\u0000\u0007\u202E".includes(char))).toEqual([]);
    }
    expect(marked.detail).toContain("pay.test.ts");
  });

  // GitLab #2367: a credential Harvey holds that has no recognisable shape is found only by its value. The five shapes the
  // security review of !372 measured passing through unchanged; made-up values, each under a secret-named variable.
  describe("hides a held credential of no recognisable shape (GitLab #2367)", () => {
    const SHAPES: Record<string, string> = {
      "32-character hex": "9f3c1a7e5b2d4f60a8c3e1b7d5f2a490",
      "40-character base64": "Qm9ndXNGYWtlQmFzZTY0VG9rZW5Gb3JIYXJ2ZXk=",
      UUID: "3f6b2c1e-9a4d-4e8b-b7c2-5d1f0a9e8c37",
      "20-character mixed case": "KxPqRtWvYzAbCdEfGhJk",
      "26-letter lowercase": "qwertyuiopasdfghjklzxcvbnm",
    };
    const failing = (message: string): string => `12:07:12 (1) ERROR DryRunExecutor One or more tests failed in the initial test run:\n\tcharges the card\n\t\t${message}\n12:07:12 (1) ERROR Stryker There were failed tests in the initial test run.\n`;
    afterEach(() => { vi.unstubAllEnvs(); });

    it.each(Object.entries(SHAPES))("a %s value", (_shape, value) => {
      expect(detectDryRunFailure(failing(`expected '${value}' to be undefined`)).detail).toContain(value);
      vi.stubEnv("STRIPE_API_TOKEN", value);
      const detail = detectDryRunFailure(failing(`expected '${value}' to be undefined`)).detail!;
      expect(detail).toBe("charges the card: expected '[REDACTED]' to be undefined");
    });

    // The cut at 4,096 characters falls ten characters into the value: cut first, neither half is the value.
    it("a value the diagnostic's cut would split", () => {
      const value = SHAPES["26-letter lowercase"]!;
      vi.stubEnv("STRIPE_API_TOKEN", value);
      const message = `expected '${"x".repeat(4_096 - 10 - "charges the card: expected '".length)}${value}' to be undefined`;
      const detail = detectDryRunFailure(failing(message)).detail!;
      expect(detail).toHaveLength(4_096);
      expect(detail).not.toContain(value.slice(0, 10));
      expect(detail.endsWith("x[REDACTED]")).toBe(true);
    });

    // Nine values held at once take the redactor's automaton (more than eight); each order of the message is read.
    it.each([["in the order held"], ["in reverse"]])("every one of nine held values in one message, %s", (order) => {
      const values = [...Object.values(SHAPES), "Zq7Wm2Xk9Lp4Rt6Yv8Nb", "7c2e9b4a1f6d3e8c5a0b9d2f4e6a8c1b", "mnbvcxzlkjhgfdsapoiuytrewq", "0b7e2c9a-5f1d-4c3e-8a6b-2e9d7f1c4a58"];
      values.forEach((value, i) => vi.stubEnv(`HARVEY_FIXTURE_${i}_SECRET`, value));
      const quoted = order === "in reverse" ? [...values].reverse() : values;
      const detail = detectDryRunFailure(failing(`got ${quoted.join(" and ")}`)).detail!;
      for (const value of values) expect(detail).not.toContain(value);
      expect(detail).toBe(`charges the card: got ${quoted.map(() => "[REDACTED]").join(" and ")}`);
    });
  });

  // Review 393-S1-1: a held value that is a credential's anchor (the word, the scheme, a key prefix) must not take the
  // anchor away from the pattern rules, or the secret after it prints. Each held value comes from a realistic variable;
  // the secret after it is made up.
  describe("a held value only adds to what the pattern rules hide (review 393-S1-1)", () => {
    const TRIGGERS: Record<string, { held: Record<string, string>; text: string; secret: string }> = {
      "`password` from a database URL": { held: { DATABASE_URL: "postgres://user:password@localhost:5432/app_test" }, text: "login failed with password=Pr0dS3cretVal", secret: "Pr0dS3cretVal" },
      "`password` from DB_PASSWORD": { held: { DB_PASSWORD: "password" }, text: "login failed with { password: 'Pr0dS3cretVal' }", secret: "Pr0dS3cretVal" },
      "a value starting `token=`": { held: { HARVEY_FIXTURE_TOKEN: "token=Qx7vLm2p" }, text: "sent token=Qx7vLm2pRt9wZk4nBy6c upstream", secret: "Rt9wZk4nBy6c" },
      "a value starting `Bearer `": { held: { HARVEY_FIXTURE_AUTH: "Bearer Qx7vLm2p" }, text: "Authorization: Bearer Qx7vLm2pRt9wZk4nBy6c", secret: "Rt9wZk4nBy6c" },
      "an AKIA key prefix": { held: { HARVEY_FIXTURE_ACCESS_KEY: "AKIAABCD" }, text: "used key AKIAABCDEFGHIJKLMNOP", secret: "EFGHIJKLMNOP" },
      "a JWT's first characters": { held: { HARVEY_FIXTURE_SECRET: "eyJhbGci" }, text: "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlLTIzNjcifQ.Qx7vLm2pRt9wZk4nBy6cTb1sUe3dVf5g", secret: "Qx7vLm2pRt9wZk4nBy6c" },
    };
    const failing = (message: string): string => `One or more tests failed in the initial test run:\n\tlogs in\n\t\t${message}\nThere were failed tests in the initial test run.\n`;
    const visibleRuns = (text: string): string[] => text.split("[REDACTED]").filter(Boolean);
    afterEach(() => { vi.unstubAllEnvs(); });

    it.each(Object.entries(TRIGGERS))("held %s", (_name, { held, text, secret }) => {
      expect(redactSecrets(text)).not.toContain(secret);
      for (const [name, value] of Object.entries(held)) vi.stubEnv(name, value);
      expect(detectDryRunFailure(failing(text)).detail).not.toContain(secret);
      expect(safeNativeDiagnostic(text)).not.toContain(secret);
    });

    // For every text, alone and with every trigger's values held at once: whatever the output shows, the pattern-only
    // output shows too (each visible run is part of a pattern-only visible run), so no character a pattern hid is visible.
    it.each([["each text with its own held values"], ["every text with every held value at once"]])("%s", (mode) => {
      const all = Object.assign({}, ...Object.values(TRIGGERS).map(({ held }) => held)) as Record<string, string>;
      const extra = ["Note: user postgres:Pr0dS3cretVal@db failed", "password=letterswork and token: Qx7vLm2pRt9wZk4nBy6c", "nothing secret here at all"];
      for (const text of [...Object.values(TRIGGERS).map(({ text }) => text), ...extra]) {
        vi.unstubAllEnvs();
        const held = mode === "every text with every held value at once" ? all : Object.values(TRIGGERS).find((row) => row.text === text)?.held ?? all;
        for (const [name, value] of Object.entries(held)) vi.stubEnv(name, value);
        const patternOnly = visibleRuns(redactSecrets(text));
        for (const run of visibleRuns(safeNativeDiagnostic(text))) expect({ text, run, shownByPatternOnly: patternOnly.some((shown) => shown.includes(run)) }).toEqual({ text, run, shownByPatternOnly: true });
      }
    });

    // GitLab #2411 (#2367.1 a-d): a held value that holds a part the pattern rules hide is hidden whole, whether the
    // environment holds it under a secret name or run-audit declared it (HARVEY_REDACTION_NAMES names the variable to
    // its children). Hidden after the rules, the part they hid broke the held value's match and the rest printed.
    const SERVICE_ACCOUNT = JSON.stringify({
      type: "service_account", project_id: "zq9-fixture", private_key_id: "Zq9KeyId0123456789abcdef",
      private_key: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCZq9fixturebody\n-----END PRIVATE KEY-----\n",
      client_email: "zq9-runner@zq9-fixture.iam.gserviceaccount.com", client_id: "104729871234567890123",
    });
    const COMPOSITES: Record<string, { value: string; parts: string[] }> = {
      "a token holding an AWS key": { value: "Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP", parts: ["Zk4nBy6cQx7v", "AKIAABCDEFGHIJKLMNOP"] },
      "a service-account JSON with a PEM key": { value: SERVICE_ACCOUNT, parts: ["Zq9KeyId0123456789abcdef", "zq9-runner@zq9-fixture", "104729871234567890123", "zq9-fixture", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCZq9fixturebody"] },
      "an id=...;secret=... blob": { value: "id=zq9client;secret=Qx7vLm2pRt9w", parts: ["zq9client", "Qx7vLm2pRt9w"] },
    };
    it.each(Object.entries(COMPOSITES).flatMap(([name, row]) => [[`${name}, held by a secret-named variable`, row, { HARVEY_FIXTURE_SECRET: row.value }], [`${name}, declared to run-audit`, row, { ZQ9_FIXTURE_DECLARED: row.value, HARVEY_REDACTION_NAMES: "ZQ9_FIXTURE_DECLARED" }]] as const))("hides %s whole", (_name, { value, parts }, env) => {
      const text = `expected ${value} to be undefined`;
      for (const [name, held] of Object.entries(env)) vi.stubEnv(name, held);
      for (const shown of [detectDryRunFailure(failing(text)).detail!, safeNativeDiagnostic(text)]) {
        expect(shown).toContain("expected [REDACTED] to be undefined");
        for (const part of parts) expect(shown).not.toContain(part);
      }
    });

    // The declared variable's name is what makes its value held: without HARVEY_REDACTION_NAMES the child does not hold it.
    it("holds a declared variable's value only when run-audit named it", () => {
      vi.stubEnv("ZQ9_FIXTURE_DECLARED", "Zq9shapelessDeclared");
      expect(safeNativeDiagnostic("got Zq9shapelessDeclared")).toBe("got Zq9shapelessDeclared");
      vi.stubEnv("HARVEY_REDACTION_NAMES", "ZQ9_OTHER,ZQ9_FIXTURE_DECLARED");
      expect(safeNativeDiagnostic("got Zq9shapelessDeclared")).toBe("got [REDACTED]");
    });
  });

  it("emits an M8-03 finding naming the applied env and the failing test", () => {
    const finding = dryRunFailureFinding("× format-date.test.ts > negative-UTC-offset", [{ key: "TZ", value: "UTC", source: "ci.yml" }]);
    expect(finding.id).toBe("M8-03");
    expect(finding.evidence).toContain("TZ=UTC");
    expect(finding.evidence).toContain("format-date.test.ts");
  });

  it("marks the coverage record partial with a distinct, actionable note — never a generic void", () => {
    const record = dryRunFailureModuleRecord("× format-date.test.ts", []);
    expect(record.status).toBe("partial");
    expect(record.note).toMatch(/dry run FAILED/);
    expect(record.note).toContain("format-date.test.ts");
  });
});

// #623: a per-app invocation on a workspace monorepo whose test config lives at the ROOT must be
// told apart from a genuinely untested package — a false "no test suite" reads as zero coverage on
// an app the root suite in fact covers.
describe("detectRootWorkspaceTestSuite (#623)", () => {
  const noSignals = { hasPnpmWorkspaceYaml: false, hasVitestWorkspaceConfig: false, hasGit: false };

  it("detects a monorepo root that declares workspaces AND a test suite (root test:* script)", () => {
    const ancestors: AncestorTestSignals[] = [
      { dir: "/repo", pkg: { workspaces: ["apps/*"], scripts: { "test:cross-tenant": "vitest run" }, devDependencies: { vitest: "^3" } }, ...noSignals, hasGit: true },
    ];
    const found = detectRootWorkspaceTestSuite(ancestors);
    expect(found?.root).toBe("/repo");
    expect(found?.reason).toMatch(/test:cross-tenant/);
    expect(found?.reason).toMatch(/monorepo root/);
  });

  it("detects a vitest workspace/projects config as both the root marker and the suite", () => {
    const ancestors: AncestorTestSignals[] = [
      { dir: "/repo", pkg: { name: "root" } as never, ...noSignals, hasVitestWorkspaceConfig: true, hasGit: true },
    ];
    expect(detectRootWorkspaceTestSuite(ancestors)?.root).toBe("/repo");
  });

  it("does NOT fire on a workspace root that has NO test suite — that is a real gap, not this one", () => {
    const ancestors: AncestorTestSignals[] = [
      { dir: "/repo", pkg: { workspaces: ["apps/*"] }, ...noSignals, hasGit: true },
    ];
    expect(detectRootWorkspaceTestSuite(ancestors)).toBeUndefined();
  });

  it("does NOT fire on a plain ancestor with a test suite but no workspace marker", () => {
    const ancestors: AncestorTestSignals[] = [
      { dir: "/somedir", pkg: { scripts: { test: "vitest run" }, devDependencies: { vitest: "^3" } }, ...noSignals, hasGit: true },
    ];
    expect(detectRootWorkspaceTestSuite(ancestors)).toBeUndefined();
  });

  it("emits an M8-04 measurement-gap finding and partial record — NOT the M8-00 zero-coverage shape", () => {
    const info = { root: "/repo", levels: 2, reason: 'a root "test:cross-tenant" script; package.json workspaces marks it a monorepo root' };
    const finding = rootWorkspaceTestFinding(info);
    expect(finding.id).toBe("M8-04");
    expect(finding.evidence).toContain("at ../.. from the scanned folder");
    expect(finding.evidence).not.toContain("/repo");
    expect(finding.evidence).toMatch(/measurement gap/i);
    const record = rootWorkspaceTestModuleRecord(info);
    expect(record.status).toBe("partial");
    expect(record.note).toMatch(/#623/);
    expect(record.note).toMatch(/not suite-absent/);
  });
});

// #932: the inverse of #623 — a monorepo ROOT invoked directly whose own package.json carries no
// test script/runner dep, while its WORKSPACES carry the actual suites (documenso, measured
// 2026-07-24: root has neither, packages/lib declares `"test": "vitest run"`, 128 tracked spec
// files — the false M8-00 zero-coverage High this regression guards against).
describe("detectWorkspaceTestSuites (#932)", () => {
  it("finds a workspace child with its own test script", () => {
    const found = detectWorkspaceTestSuites([
      { path: "packages/lib", pkg: { scripts: { test: "vitest run" } } },
      { path: "apps/web", pkg: { scripts: {} } },
    ]);
    expect(found).toHaveLength(1);
    expect(found[0]).toEqual({ path: "packages/lib", reason: 'a "test" script' });
  });

  it("finds a workspace child via a known runner dependency, with no script named test", () => {
    const found = detectWorkspaceTestSuites([{ path: "packages/signing", pkg: { devDependencies: { vitest: "^3" } } }]);
    expect(found).toEqual([{ path: "packages/signing", reason: "a vitest dependency" }]);
  });

  it("does NOT fire when no workspace child has a test script or runner dependency", () => {
    const found = detectWorkspaceTestSuites([
      { path: "apps/web", pkg: { scripts: {} } },
      { path: "packages/ui", pkg: undefined },
    ]);
    expect(found).toEqual([]);
  });

  it("ignores an npm-init placeholder test script on a workspace child, same as detectNoTestSuite's root check", () => {
    const found = detectWorkspaceTestSuites([{ path: "packages/x", pkg: { scripts: { test: 'echo "Error: no test specified" && exit 1' } } }]);
    expect(found).toEqual([]);
  });

  it("emits an M8-04 measurement-gap finding and partial record naming the workspaces — NOT the M8-00 zero-coverage shape", () => {
    const suites = [
      { path: "packages/lib", reason: 'a "test" script' },
      { path: "packages/signing", reason: "a vitest dependency" },
    ];
    const finding = workspaceTestSuiteFinding(suites);
    expect(finding.id).toBe("M8-04");
    expect(finding.evidence).toContain("packages/lib");
    expect(finding.evidence).toContain("packages/signing");
    expect(finding.evidence).toMatch(/measurement gap/i);
    const record = workspaceTestSuiteModuleRecord(suites);
    expect(record.status).toBe("partial");
    expect(record.note).toMatch(/#932/);
    expect(record.note).toMatch(/not suite-absent/);
  });
});

// #655: closes the #623 measurement gap — a root-scoped run's mutate globs and report file keys
// live in a different coordinate space (relative to the workspace ROOT) than an ordinary per-app
// run's (relative to the app). These two pure transforms are the seam between them; the CLI wires
// them around an actual Stryker invocation, which these fixture-based tests deliberately do not
// attempt (see #655's task note — no live Stryker run needed to prove the scoping logic).
describe("rootScopedMutateGlobs (#655)", () => {
  it("re-roots positive globs under the app's path from the workspace root", () => {
    expect(rootScopedMutateGlobs("apps/foo", ["src/**/*.{js,ts}", "lib/**/*.ts"])).toEqual([
      "apps/foo/src/**/*.{js,ts}",
      "apps/foo/lib/**/*.ts",
    ]);
  });

  it("leaves negated exclusion globs untouched — they are not app-specific", () => {
    expect(rootScopedMutateGlobs("apps/foo", ["src/**/*.ts", "!**/*.test.*", "!**/node_modules/**"])).toEqual([
      "apps/foo/src/**/*.ts",
      "!**/*.test.*",
      "!**/node_modules/**",
    ]);
  });

  it("is the inverse re-rooting scaffoldStrykerConfig's per-app globs need for a root cwd", () => {
    const appGlobs = scaffoldStrykerConfig("vitest", ["src"]).mutate as string[];
    const rootGlobs = rootScopedMutateGlobs("apps/foo", appGlobs);
    expect(rootGlobs[0]).toBe("apps/foo/src/**/*.{js,jsx,ts,tsx,cjs,mjs,cts,mts}");
    // the four negated excludes are unchanged, just re-rooted-globs-adjacent
    expect(rootGlobs.slice(1)).toEqual(appGlobs.slice(1));
  });
});

describe("reRootReportToApp (#655)", () => {
  const rawReport: StrykerReport = {
    files: {
      "apps/foo/src/a.ts": { mutants: [mutant({ status: "Killed" })] },
      "apps/foo/src/b.ts": { mutants: [mutant({ status: "Survived" })] },
    },
  };

  it("strips the app's root-relative prefix so downstream code sees ordinary app-relative keys", () => {
    const { report, dropped } = reRootReportToApp(rawReport, "apps/foo");
    expect(Object.keys(report.files).sort()).toEqual(["src/a.ts", "src/b.ts"]);
    expect(dropped).toEqual([]);
  });

  it("drops (and reports) any file outside the app's prefix instead of mis-attributing it", () => {
    const mixed: StrykerReport = {
      files: { ...rawReport.files, "packages/shared/src/c.ts": { mutants: [mutant({ status: "Killed" })] } },
    };
    const { report, dropped } = reRootReportToApp(mixed, "apps/foo");
    expect(Object.keys(report.files).sort()).toEqual(["src/a.ts", "src/b.ts"]);
    expect(dropped).toEqual(["packages/shared/src/c.ts"]);
  });

  it("round-trips with rootScopedMutateGlobs: a report produced under root-rooted globs re-roots back to the app-rooted view", () => {
    const appGlobs = scaffoldStrykerConfig("vitest", ["src"]).mutate as string[];
    const rootGlobs = rootScopedMutateGlobs("apps/foo", appGlobs);
    // Every file the root-rooted globs would mutate carries the "apps/foo/" prefix Stryker's report
    // would use as its key when run with cwd = the workspace root.
    expect(rootGlobs.every((g) => g.startsWith("!") || g.startsWith("apps/foo/"))).toBe(true);
    const { report } = reRootReportToApp(rawReport, "apps/foo");
    expect(report.files["src/a.ts"]).toBeDefined();
  });

  // #1530: MEASURED live against a purpose-built root-scoped fixture — before this fix, the
  // #504 scope check ("M8 mutate scope") read `report.config.mutate` FIRST and reported "covered
  // 0 file(s) matched" for a run that had actually mutated and reported on every file in scope,
  // because config.mutate still carried the ROOT-relative globs `files` had already been re-rooted
  // away from. Without this rewrite, `report.config.mutate` here is still root-relative and would
  // match neither `src/a.ts` nor `src/b.ts`.
  it("re-roots config.mutate the same way it re-roots files, so the #504 scope check compares like with like", () => {
    const appGlobs = scaffoldStrykerConfig("vitest", ["src"]).mutate as string[];
    const rootGlobs = rootScopedMutateGlobs("apps/foo", appGlobs);
    const rootReport: StrykerReport = { ...rawReport, config: { mutate: rootGlobs, testRunner: "vitest" } };
    const { report } = reRootReportToApp(rootReport, "apps/foo");
    const mutate = report.config?.mutate as string[];
    expect(mutate[0]).toBe(appGlobs[0]); // "src/**/*.{...}", not "apps/foo/src/**/*.{...}"
    expect(mutate.every((g) => !g.startsWith("apps/foo/"))).toBe(true);
    // Non-mutate config keys and the negated excludes survive untouched.
    expect(report.config?.testRunner).toBe("vitest");
    expect(mutate.slice(1)).toEqual(appGlobs.slice(1));
  });

  it("leaves a report with no config (or a non-array mutate) alone rather than throwing", () => {
    expect(reRootReportToApp(rawReport, "apps/foo").report.config).toBeUndefined();
    const odd: StrykerReport = { ...rawReport, config: { mutate: "not-an-array" } };
    expect(reRootReportToApp(odd, "apps/foo").report.config).toEqual({ mutate: "not-an-array" });
  });
});

// #1045: the seam that was missing entirely — the CLI's --out artifact carried a real measurement
// and nothing turned it into the deliverable's §3b payload. The honesty rules travel with it: an
// unverifiable mutate scope is NOT a whole-repo claim, and a non-run must not fabricate a score.
// #1419: corpus-drift died on `summary.overall` with a TypeError when mutation-scan wrote one of
// its DEGRADED artifacts — the shape three real rungs produce (#503/#623/#932). mutation-scan's own
// diagnosis was printed above it, so nothing was lost; the top-level message read as a crash in the
// harness rather than a handled degradation of one target, and the target it happened to was not
// named at all.
describe("mutationRunFromArtifact (#1419)", () => {
  const real = { summary: { overall: { mutationScore: 76, killed: 80, totalMutants: 130, ignored: 3, compileErrors: 2 } } };

  it("reads the score, killed count and Stryker's own valid denominator", () => {
    expect(mutationRunFromArtifact("inbox-zero", real)).toEqual({ mutationScore: 76, killed: 80, valid: 125 });
  });

  it("NEGATIVE CONTROL: an artifact with no `summary` names the TARGET and the degradation, not a TypeError", () => {
    const degraded = { finding: { title: "M8 — No automated test suite" }, moduleRecord: noTestSuiteModuleRecord("no test script and no runner dependency") };
    expect(() => mutationRunFromArtifact("proposit", degraded)).toThrow(/proposit/);
    expect(() => mutationRunFromArtifact("proposit", degraded)).toThrow(/No automated test suite found \(no test script and no runner dependency\)/);
    // The old failure, spelt out so a regression to it is recognisable: reading `.overall` off
    // `undefined` is the exact message this replaced.
    expect(() => mutationRunFromArtifact("proposit", degraded)).not.toThrow(TypeError);
  });

  it("still THROWS on a degraded artifact — a target with no score must not score as a pass", () => {
    expect(() => mutationRunFromArtifact("boxyhq", { finding: { title: "M8 — Root-workspace test suite not reachable per-app" } })).toThrow(/boxyhq/);
  });

  it("says so when the artifact explains nothing either, rather than throwing an empty reason", () => {
    expect(() => mutationRunFromArtifact("rallly", {})).toThrow(/neither a `summary` nor a `moduleRecord`/);
    expect(() => mutationRunFromArtifact("rallly", null)).toThrow(/rallly/);
  });
});

// #1356: the corpus reader rebuilt "valid" as totalMutants - ignored - compileErrors while the
// score excludes Pending and RuntimeError too, so a report with one Killed, one RuntimeError and
// one Pending mutant read as 100% over a denominator of 3 and the corpus consumer rejected its
// correct 1/1 baseline as `got 1/3 (100%)`. The producer now writes `valid` from the score's own
// population and the reader takes it from there.
describe("corpus valid-mutant population matches the score's population (#1356)", () => {
  const reportOf = (...statuses: StrykerMutant["status"][]): StrykerReport => ({
    files: { "a.ts": { mutants: statuses.map((status, i) => mutant({ id: String(i), status })) } },
  });
  const read = (...statuses: StrykerMutant["status"][]) => mutationRunFromArtifact("fixture", { summary: summarizeMutationReport(reportOf(...statuses)) });

  it.each([
    ["RuntimeError", 1, 1],
    ["Pending", 1, 1],
    ["Ignored", 1, 1],
    ["CompileError", 1, 1],
    ["Killed", 2, 2],
    ["Timeout", 1, 2],
    ["Survived", 1, 2],
    ["NoCoverage", 1, 2],
  ] as const)("Killed + %s → killed %i over valid %i, the same population the score divides by", (status, killed, valid) => {
    const actual = read("Killed", status);
    expect(actual).toEqual({ mutationScore: mutationScore([mutant({ status: "Killed" }), mutant({ status })]), killed, valid });
    expect(summarizeMutationReport(reportOf("Killed", status)).overall.valid).toBe(valid);
  });

  it("keeps killed distinct from detected: a Timeout is in the denominator and the score but not in `killed`", () => {
    expect(read("Killed", "Timeout")).toEqual({ mutationScore: 100, killed: 1, valid: 2 });
  });

  it("producer → corpus consumer: the issue's fixture reads 1/1, matches its correct baseline and cannot render 1/3", async () => {
    const { scoreMutationBaseline } = await import("./scan/external-corpus.js");
    const actual = read("Killed", "RuntimeError", "Pending");
    expect(actual).toEqual({ mutationScore: 100, killed: 1, valid: 1 });
    const row = scoreMutationBaseline("fixture", { mutationScore: 100, killed: 1, valid: 1, coveredScope: ["a.ts"], note: "#1356 fixture" }, actual);
    expect(row.pass).toBe(true);
    expect(row.detail).not.toMatch(/1\/3/);
    expect(row.detail).toMatch(/1\/1/);
  });

  it("an ordinary completed report is unchanged: no RuntimeError/Pending means valid = total - ignored - compileErrors", () => {
    expect(read("Killed", "Killed", "Survived", "NoCoverage", "Ignored", "CompileError")).toEqual({ mutationScore: 50, killed: 2, valid: 4 });
  });

  it("a retained pre-#1356 artifact (status counts, no `valid` or `pending`) is rebuilt from the same NOT_VALID population", () => {
    const retained = { mutationScore: 76, killed: 80, totalMutants: 130, ignored: 3, compileErrors: 2 };
    expect(mutationRunFromArtifact("inbox-zero", { summary: { overall: retained } })).toEqual({ mutationScore: 76, killed: 80, valid: 125 });
    // The committed ATC capture shape, which does carry runtimeErrors — it now comes off the denominator.
    expect(mutationRunFromArtifact("atc", { summary: { overall: { ...retained, runtimeErrors: 1 } } }).valid).toBe(124);
  });

  it("the written `valid` wins over the counts when both are present", () => {
    expect(mutationRunFromArtifact("fixture", { summary: { overall: { mutationScore: 100, killed: 1, totalMutants: 3, ignored: 0, compileErrors: 0, runtimeErrors: 1, pending: 1, valid: 1 } } }).valid).toBe(1);
  });
});

describe("testQualityFromArtifact (#1045)", () => {
  const artifact = {
    summary: {
      overall: { mutationScore: 62.5 },
      coveredScope: ["src/auth.ts"],
      survivingMutants: [
        { file: "src/auth.ts", line: 42, mutatorName: "ConditionalExpression", hotspot: true },
        { file: "src/util.ts", line: 7, mutatorName: "BooleanLiteral", hotspot: false },
      ],
    },
    reportRows: [{ module: "src/auth", lineCoverage: 94, mutationScore: 41, survivingCount: 12, hotspotSurvivingCount: 3 }],
    scope: { verified: true, scoped: false, note: "run covered all 1 file(s) matched by the configured mutate globs" },
    lineCoverage: { status: "ran" as const },
  };

  it("carries the overall score, the per-module rows, the scope verdict and the survivors", () => {
    const tq = testQualityFromArtifact(artifact)!;
    expect(tq.mutationScore).toBe(62.5);
    expect(tq.rows).toEqual(artifact.reportRows);
    expect(tq.wholeRepo).toBe(true);
    expect(tq.survivorTotal).toBe(2);
    expect(tq.survivors[0]).toEqual({ file: "src/auth.ts", line: 42, mutator: "ConditionalExpression", hotspot: true });
  });

  it("treats an UNVERIFIABLE scope as not-whole-repo — unproven is not full coverage (#504)", () => {
    const unverified = { ...artifact, scope: { verified: false, scoped: false, note: "configured mutate scope not statically readable" } };
    expect(testQualityFromArtifact(unverified)!.wholeRepo).toBe(false);
    expect(testQualityFromArtifact({ ...artifact, scope: undefined })!.wholeRepo).toBe(false);
  });

  it("carries zero-completed runner uncertainty into the delivered score scope", () => {
    const invalid = { ...artifact, runnerValidity: { schemaVersion: 1, status: "uncheckable", issues: [{ reason: "Runner reported Survived with 0 completed tests; suite could not load." }] } };
    const result = testQualityFromArtifact(invalid)!;
    expect(result.wholeRepo).toBe(false);
    expect(result.scopeNote).toContain("uncheckable");
    expect(result.scopeNote).toContain("suite could not load");
    expect(result.scopeNote).toContain("rerun the affected mutants");
  });

  it("discloses a missing line-coverage verdict as partial rather than assuming it ran (#819)", () => {
    const tq = testQualityFromArtifact({ ...artifact, lineCoverage: undefined })!;
    expect(tq.lineCoverage.status).toBe("partial");
    expect(tq.lineCoverage.reason).toMatch(/no line-coverage verdict/);
  });

  it("returns nothing for an artifact that is not a mutation measurement", () => {
    // The no-test-suite branch: a finding and a moduleRecord, no summary. Inventing a table here
    // would put a fabricated score in front of a client.
    expect(testQualityFromArtifact({ finding: { id: "M8-00" }, moduleRecord: { status: "partial" } })).toBeUndefined();
    expect(testQualityFromArtifact(undefined)).toBeUndefined();
  });

  // #1076: the covered-code score threads through when the artifact carries it, and is simply
  // absent (never fabricated as 0 or copied from mutationScore) for an older artifact that predates it.
  it("carries mutationScoreBasedOnCoveredCode through when present, and omits it (not fabricates) when absent", () => {
    const withCovered = { ...artifact, summary: { ...artifact.summary, overall: { ...artifact.summary.overall, mutationScoreBasedOnCoveredCode: 58.1 } } };
    expect(testQualityFromArtifact(withCovered)!.mutationScoreBasedOnCoveredCode).toBe(58.1);
    expect(testQualityFromArtifact(artifact)!.mutationScoreBasedOnCoveredCode).toBeUndefined();
  });
});

// GitLab #2571 (467-R1-3, 467-R2-1): the root-scoped rung (#655) walks and copies from the workspace root above the target.
// A folder is named once, whichever walk reached it; one beside the target is named in plain words with only its path
// encoded, so the client never reads the label as a path. This is the naming and wording only: the root-scoped rung
// itself is not run here.
describe("unreadableFolderName and unreadableDisclosure (467-R1-3, 467-R2-1)", () => {
  const root = "/ws";
  const target = "/ws/apps/web";
  const names = (walkRoot: string, absolutes: [string, boolean][]) => absolutes.map(([path, directory]) => unreadableFolderName(target, walkRoot, path, directory));

  it("names a folder inside the target relative to the target, whichever root the walk started from", () => {
    expect(names(target, [["/ws/apps/web/locked", true]])).toEqual([{ path: "locked/", outside: false }]);
    expect(names(root, [["/ws/apps/web/locked", true]])).toEqual([{ path: "locked/", outside: false }]);
  });

  it("carries a folder beside the target as data: relative to the root, flagged outside, no label in the path", () => {
    expect(names(root, [["/ws/apps/admin/secret", true]])).toEqual([{ path: "apps/admin/secret/", outside: true }]);
  });

  it("collapses the in-target folder reached by the target walk and the root walk to one name", () => {
    const seen = new Set([...names(target, [["/ws/apps/web/locked", true]]), ...names(root, [["/ws/apps/web/locked", true]])].map((name) => JSON.stringify(name)));
    expect(seen.size).toBe(1);
  });

  it("gives a file no trailing slash, and names neither the target nor the root nor a path outside both", () => {
    expect(names(root, [["/ws/apps/web/src/c.ts", false]])).toEqual([{ path: "src/c.ts", outside: false }]);
    expect(names(root, [[target, true], [root, true], ["/elsewhere/x", true]])).toEqual([undefined, undefined, undefined]);
  });

  it("does not take a sibling whose name starts with the target's as inside the target", () => {
    expect(names(root, [["/ws/apps/web-admin/secret", true]])).toEqual([{ path: "apps/web-admin/secret/", outside: true }]);
  });

  // Every call site passes the original checkout as `root`: the target, or the workspace root above it on the root-scoped
  // rung. Scratch copies are destinations, never walked or listed for unreadable folders, and a copy holds only files
  // that were readable. A walk rooted at a copy would name an in-target folder as beside the target by design: it is
  // not under the target path. This row shows that, so the behaviour is stated rather than assumed.
  it("names a path under a scratch copy as beside the target, never as in the target", () => {
    expect(unreadableFolderName(target, "/tmp/copy", "/tmp/copy/locked", true)).toEqual({ path: "locked/", outside: true });
  });

  const rendered = unreadableDisclosure(["locked/"], ["apps/admin/secret/"])!;

  // 633-S1-3: with nothing unread inside the target, the row's own lead must still give the cause.
  it.each<{ shape: string; causes: Set<"name" | "gone">; why: string }>([
    { shape: "access was refused", causes: new Set(), why: "access was refused, or a path is longer than the system allows" },
    { shape: "a name is not UTF-8", causes: new Set(["name"]), why: "access was refused; a path is longer than the system allows; or a name is not valid UTF-8 text, shown with each byte that does not decode as %XX" },
  ])("words the cause where only a folder beside the target is unread and $shape", ({ causes, why }) => {
    expect(unreadableDisclosure([], ["apps/admin/secret/"], causes)!.row.evidence).toMatch(
      new RegExp(`^mutation-scan reads the target in place, and the checkout holds folders or files beside the target that it could not list or read \\(${why}\\) \\(the paths below are relative to the workspace root, not to the target\\), so it did not read the source files or tests beneath them or the files named: apps/admin/secret/`),
    );
  });

  it("renders the sibling folder in plain words with only its path encoded: no %5B, the label once, in the evidence and the note", () => {
    for (const text of [rendered.row.evidence, rendered.note]) {
      expect(text).not.toContain("%5B");
      expect(text).not.toContain("%20");
      expect(text).toContain("apps/admin/secret/");
      expect(text).toContain("beside the target");
      expect(text).toContain("workspace root");
      expect(text.split("beside the target").length - 1).toBe(1);
    }
    expect(rendered.row.evidence).toContain("locked/");
    expect(rendered.row.title).toContain("2 ");
  });

  // The row is built by the disclosure builder every module shares; the note is M8's own sentence.
  it("encodes only the path of a sibling folder whose name needs it", () => {
    const odd = unreadableDisclosure([], ["apps/my\napp/secret/", "apps/[id] a/"])!;
    for (const text of [odd.row.evidence, odd.note]) expect(text).toContain("apps/my%0Aapp/secret/");
    expect(odd.row.evidence).toContain("apps/%5Bid%5D%20a/");
    expect(odd.note).toContain("apps/[id] a/");
  });

  it("renders in-target folders exactly as before and says nothing about beside the target", () => {
    const inside = unreadableDisclosure(["locked/"], [])!;
    expect(inside.row.evidence).toContain("locked/");
    expect(inside.row.evidence).not.toContain("beside the target");
    expect(inside.note).not.toContain("beside the target");
  });

  // GitLab #2597: a file is named without a trailing slash and is not called a folder.
  it("words a file as a file, a folder as a folder, and both as both", () => {
    const file = unreadableDisclosure(["src/b.ts"], [])!;
    expect(file.note).toContain("1 file the audit could not read (src/b.ts), so that file was not examined");
    expect(file.note).not.toContain("folder");
    expect(file.row.title).toBe("1 file the audit could not read not assessed");
    const both = unreadableDisclosure(["locked/", "src/b.ts"], [])!;
    expect(both.note).toContain("1 folder and 1 file the audit could not list or read (locked/, src/b.ts)");
    expect(both.row.evidence).toContain("locked/");
    expect(both.row.evidence).toContain("src/b.ts");
  });

  it("is undefined when nothing was unreadable", () => {
    expect(unreadableDisclosure([], [])).toBeUndefined();
  });
});

// GitLab #1440 (operator ruling 2026-12-10): a folder the disposable copy left out for being wider than the
// per-directory bound is named in M8-WIDE-00 and in the module record's note, with the copy's own reason.
describe("wideDirectoryDisclosure (GitLab #1440)", () => {
  const reason = "it holds more than 100000 entries, the per-directory enumeration bound; Harvey stopped reading it at the bound and left it out of the scratch copy, so no file beneath it was examined";

  it("names every wide folder with its reason in the row and in the note, in one run, whatever order they arrive in", () => {
    for (const order of [["z/", "a b/"], ["a b/", "z/"]]) {
      const disclosed = wideDirectoryDisclosure(order.map((path) => ({ path, reason })))!;
      expect(disclosed.row).toMatchObject({ id: "M8-WIDE-00", title: "2 directories wider than the per-directory enumeration bound not assessed", category: "Coverage" });
      expect(disclosed.row.evidence).toContain(`a%20b/ (${reason}); z/ (${reason})`);
      expect(disclosed.row.impact).toContain("mutation testing");
      expect(disclosed.note).toBe("Not assessed: 2 folders wider than the per-directory enumeration bound (a b/, z/) were left out of the copy, so the source files and tests beneath them were not examined by mutation testing (M8-WIDE-00).");
    }
  });

  it("words one folder as one, and is undefined when none was left out", () => {
    expect(wideDirectoryDisclosure([{ path: "./", reason }])!.note).toBe("Not assessed: 1 folder wider than the per-directory enumeration bound (./) was left out of the copy, so the source files and tests beneath it were not examined by mutation testing (M8-WIDE-00).");
    expect(wideDirectoryDisclosure([])).toBeUndefined();
  });
});

describe("the one definition of a test file (#3612)", () => {
  it.each(["test/pay.js", "tests/unit/pay.ts", "__tests__/pay.js", "src/pay.test.ts", "pay.spec.mjs", "packages/a/test/pay.cjs"])("counts %s", (path) => {
    expect(isSuiteTestFile(path)).toBe(true);
  });

  it.each(["src/pay.js", "test/data.json", "tests/types.d.ts", "contest/pay.js", "latest/pay.js"])("does not count %s", (path) => {
    expect(isSuiteTestFile(path)).toBe(false);
  });

  it.each([
    ["test/pay.js", "it('adds', () => {});\n", true],
    ["tests/pay.js", "assert.equal(add(1, 2), 3);\n", true],
    ["test/setup.js", "process.env.TZ = 'UTC';\n", false],
    ["test/factory.js", "export const ok = (s) => /@/.test(s);\n", false],
    ["app/test/page.tsx", "export default function Page() { return <main />; }\n", false],
    ["test/always.js", "assert(true);\n", false],
    ["src/pay.test.js", "", true],
    ["__tests__/pay.js", "", true],
    ["test/tap.js", "const tap = require('tap');\ntap.test('adds', (t) => { t.equal(a, 1); });\n", true],
    ["test/tape.js", "const tape = require('tape');\ntape('adds', (t) => { t.equal(a, 1); });\n", true],
    ["test/named.mjs", "import { test as check } from 'node:test';\ncheck('adds', () => { t.ok(a); });\n", true],
    ["test/top.js", "const t = require('tap');\nt.equal(add(1, 2), 3);\n", true],
    ["test/helper.js", "export const check = (t, x) => { t.equal(x, 1); };\n", false],
    ["test/regex.js", "export const no = (re) => re.test('abc');\n", false],
    ["test/setup.js", "import { vi } from 'vitest';\nvi.mock('./db', () => ({}));\n", false],
    ["test/table.js", "it.each\x60\n a\n $\x7b1\x7d\n\x60('adds', () => {});\n", true],
  ])("census verdict on %s holding %j", (path, text, counted) => {
    expect(isCensusTestFile(path, text)).toBe(counted);
  });

  it("reports a gap when test folder files load a runner and none is read as a test", () => {
    const unread = [{ path: "test/math.js", text: "const t = require('tap');\ncheckSums(t, add);\n" }];
    const none = { namedBy: [], choosesFiles: false };
    expect(testSelectionGapReason(none, [], unread)).toContain("load");
    expect(testSelectionGapReason(none, [], [{ path: "test/factory.js", text: "export const b = 2;\n" }])).toBeUndefined();
    expect(testSelectionGapReason(none, [{ path: "src/smoke.test.js", text: "it('x', () => expect(true).toBe(true));\n" }], unread)).toBeUndefined();
  });

  it("does not call a plain assertion script in test/ a placeholder, and still calls a constant one that", () => {
    const harness = { scripts: { test: "node test/pay.js" } };
    const verdict = (text: string) => detectNoTestSuite(harness, false, [{ path: "test/pay.js", text }]).missing;
    expect(verdict("assert(add(1, 2) === 3);\n")).toBe(false);
    expect(verdict("assert(true);\n")).toBe(true);
    expect(verdict("module.exports = {};\n")).toBe(true);
  });
});

describe("settings taken from another local file (#3642)", () => {
  const manifest = { scripts: { test: "jest" }, devDependencies: { jest: "^30.0.0" } };
  const reason = (text: string) => packageTestGapReason(manifest, [{ path: "jest.config.js", text }], [], []);

  it.each(["import './base';", "const base = await import(\n  './base'\n);", "module.exports = require ( '../base' );"])("leaves the suite unassessed for %j", (text) => {
    expect(reason(text)).toContain("not assessed, not absent");
  });

  // One coarse CPU ceiling, since backtracking happens inside one call. The quadratic pattern took seconds on this
  // text, and one that reads each blank once takes about a millisecond.
  it("reads a long run of blanks after `import` once", () => {
    const text = `import${" ".repeat(100_000)}`;
    expect(cpuMsPerPass(() => reason(text))).toBeLessThan(1_000);
  });
});

describe("test settings that choose files (#3612)", () => {
  const vitest = (test: string) => ({ scripts: { test }, devDependencies: { vitest: "1.0.0" } });
  const gap = (pkg: Parameters<typeof testSelection>[0], files: { path: string; text?: string }[] = [], counted: { path: string; text: string }[] = []) => testSelectionGapReason(testSelection(pkg, files), counted);

  it.each([
    ["a runner configuration", vitest("vitest run"), [{ path: "vitest.config.js", text: "export default {};" }]],
    ["a vite configuration with a test block", vitest("vitest run"), [{ path: "vite.config.ts", text: "export default { test: {} };" }]],
    ["package.json runner settings", { jest: { testMatch: ["checks/**"] } } as object, []],
    ["a script naming files", vitest("mocha 'checks/*.js'"), []],
    ["a script naming a configuration", vitest("jest --config ./e2e.json"), []],
    ["node's runner given files", vitest("node --import tsx --test checks/*.ts"), []],
    ["a jest pattern over uncounted names (#3995)", vitest("jest --testMatch '**/*Test.js'"), []],
    ["a jest regex over uncounted names", vitest("jest --testRegex '.*Spec\\.js$'"), []],
    ["a jest pattern over a .e2e-spec ending", vitest("jest --testRegex '.*\\.e2e-spec\\.ts$'"), []],
    ["a jest alternation with one uncounted branch", vitest("jest --testRegex 'checks/.*\\.js$|\\.test\\.js$'"), []],
    ["a jest folder group with one uncounted folder", vitest("jest --testMatch '**/(checks|test)/*.js'"), []],
    ["a second jest pattern over other names", vitest("jest --testMatch '**/*.test.js' --testMatch '**/*Test.js'"), []],
    ["an inline jest regex with an end anchor", vitest("jest --testRegex=Test\\.js$"), []],
    ["a configuration after a usual pattern", vitest("jest --testMatch '**/*.test.js' --config other.json"), []],
    ["npx (#3996)", vitest("npx vitest run --config config/unit.mts"), []],
    ["npx with a pinned version", vitest("cross-env CI=1 npx -y jest@29 --config cfg/unit.js"), []],
    ["npx with a named package", vitest("npx -p jest jest --config cfg/unit.js"), []],
    ["pnpm exec", vitest("pnpm exec vitest run --config config/unit.mts"), []],
    ["pnpm with a bare program", vitest("pnpm vitest run --dir checks"), []],
    ["yarn", vitest("yarn jest --testMatch '**/checks/*.js'"), []],
    ["npm exec", vitest("npm exec -- jest --config cfg/unit.js"), []],
    ["node on the runner's path", vitest("node node_modules/.bin/jest --config cfg/unit.js"), []],
    ["npm run", { scripts: { test: "npm run unit", unit: "jest --config cfg/unit.js" } }, []],
    ["yarn on a script", { scripts: { test: "yarn unit", unit: "mocha 'checks/*.js'" } }, []],
    ["pnpm run with appended arguments", { scripts: { test: "pnpm run unit --config cfg/unit.js", unit: "jest" } }, []],
    ["a chain of scripts longer than Harvey follows", { scripts: { test: "npm run test" } }, []],
    ["a runner after &&", vitest("tsc --noEmit && jest --config cfg/unit.js"), []],
    ["npx after &&", vitest("npx tsc && npx jest --config cfg/unit.js"), []],
    ["two script runs joined by &&", { scripts: { test: "npm run lint && npm run unit", lint: "eslint src/", unit: "jest --config cfg/unit.js" } }, []],
    ["a runner after a redirect and &&", vitest("tsc 2>&1&&jest --config cfg/unit.js"), []],
    ["more script runs than Harvey follows, joined by &&", { scripts: { test: Array(17).fill("npm run unit").join(" && "), unit: "jest" } }, []],
    ["a bracketed alternative, the uncounted one first", vitest("jest --testRegex '(checks/.*|/__tests__/.*)\\.js$'"), []],
    ["a bracketed alternative, the uncounted one last", vitest("jest --testRegex '(/__tests__/.*|/checks/.*)\\.js$'"), []],
    ["an uncounted ending beside a usual one in a group", vitest("jest --testRegex '(/checks/.*\\.js|\\.test\\.js)$'"), []],
    ["a nested bracketed alternative", vitest("jest --testRegex '((checks|/__tests__)/.*|\\.test)\\.js$'"), []],
    ["jest's default regex with one more ending", vitest("jest --testRegex '(/__tests__/.*|(\\.|/)(test|spec|e2e))\\.[jt]sx?$'"), []],
    ["a brace list, the uncounted one last", vitest("jest --testMatch '{**/__tests__/**/*.js,checks/*.js}'"), []],
    ["a brace list, the uncounted one first", vitest("jest --testMatch '{checks/*.js,**/*.test.js}'"), []],
    ["an optional usual ending", vitest("jest --testRegex 'checks/.*(\\.test|\\.spec)?\\.js$'"), []],
    ["more spellings than Harvey expands", vitest(`jest --testMatch '**/*${"{a,b}".repeat(7)}.test.js'`), []],
    ["a pattern with a bracket left open", vitest("jest --testRegex '(\\.test\\.js'"), []],
    ["a quoted environment value with a space", vitest("NODE_OPTIONS=\"--experimental-vm-modules --no-warnings\" jest --config cfg/unit.js"), []],
    ["a command list inside sh -c (#3995)", vitest('sh -c "cd . && mocha checks/*.js"'), []],
    ["a command list inside a wrapper's quoted argument", vitest('concurrently "tsc -w | mocha checks/*.js"'), []],
    // GitLab #4010: wrappers, script runners, shell files and more launcher spellings.
    ["c8", vitest("c8 mocha 'checks/*.js'"), []],
    ["nyc with its own option", vitest("nyc --reporter=html mocha 'checks/*.js'"), []],
    ["dotenv", vitest("dotenv -- jest --config cfg/unit.js"), []],
    ["env-cmd with a file", vitest("env-cmd -f .env jest --config cfg/unit.js"), []],
    ["bunx", vitest("bunx vitest run --config config/unit.mts"), []],
    ["npx on a wrapper", vitest("npx c8 mocha 'checks/*.js'"), []],
    ["a wrapper on npx", vitest("c8 npx jest --config cfg/unit.js"), []],
    ["run-s", { scripts: { test: "run-s unit", unit: "jest --config cfg/unit.js" } }, []],
    ["npm-run-all", { scripts: { test: "npm-run-all unit", unit: "jest --config cfg/unit.js" } }, []],
    ["run-p over a starred name", { scripts: { test: "run-p 'unit:*'", "unit:api": "jest --config cfg/unit.js" } }, []],
    ["more names than run-s is followed through", { scripts: { test: `run-s ${"a ".repeat(17)}`, a: "jest" } }, []],
    ["a shell file", vitest("sh scripts/test.sh"), [{ path: "scripts/test.sh", text: "#!/bin/sh\nset -e\nexec jest --config cfg/unit.js\n" }]],
    ["a shell file started by its path", vitest("./scripts/test.sh"), [{ path: "scripts/test.sh", text: "if true; then jest --config cfg/unit.js; fi\n" }]],
    ["a shell file Harvey does not read", vitest("bash scripts/test.sh"), []],
    ["the dashed jest option", vitest("jest --test-match '**/*Test.js'"), []],
    ["the dashed jest regex option", vitest("jest --test-regex 'Test\\.js$'"), []],
    ["a launcher option with a separate value", vitest("pnpm --reporter silent exec jest --config c.json"), []],
    ["the package's own folder named", vitest("pnpm -C . exec jest --config c.json"), []],
    ["npm --prefix . run", { scripts: { test: "npm --prefix . run unit", unit: "jest --config cfg/unit.js" } }, []],
    ["a single ampersand", vitest("tsc & jest --config c.json"), []],
    ["round brackets", vitest("(jest --config c.json)"), []],
    ["a launcher inside sh -c", vitest('sh -c "npx jest --config c.json"'), []],
    ["npx with a command string", vitest('npx -c "jest --config c.json"'), []],
    ["npm exec with a command string", vitest('npm exec --call="jest --config c.json"'), []],
    ["node with an option value before the runner", vitest("node --max-old-space-size 4096 node_modules/.bin/jest --config c.json"), []],
    ["node on a runner outside node_modules", vitest("node bin/jest.js --config c.json"), []],
    ["node on vitest's own entry", vitest("node node_modules/vitest/dist/cli.js run --dir checks"), []],
    ["yarn node on a runner", vitest("yarn node node_modules/.bin/jest --config c.json"), []],
    ["a one-item negated group", vitest("jest --testMatch '**/!(*.test.js)'"), []],
    ["a one-item optional group", vitest("jest --testMatch '**/checks/?(*.test.)*.js'"), []],
    ["a negative lookahead", vitest("jest --testRegex '^(?!.*\\.test\\.).*\\.js$'"), []],
    ["a negative lookbehind", vitest("jest --testRegex '(?<!\\.test\\.js)$'"), []],
    ["an unescaped dot before test", vitest("jest --testRegex '.test.js$'"), []],
    ["only negated globs", vitest("jest --testMatch '!**/*.test.js'"), []],
    ["an optional slash after a usual folder", vitest("jest --testRegex '/test/?.*\\.js$'"), []],
  ] as const)("cannot say a suite is absent beside %s", (_name, pkg, files) => {
    expect(gap(pkg, [...files])).toContain("not assessed, not absent");
  });

  it.each([
    ["nothing but a runner script", vitest("vitest run"), []],
    ["a vite configuration that says nothing about tests", vitest("vitest run"), [{ path: "vite.config.js", text: "export default { server: {} };" }]],
    ["a script naming only the usual test folder", vitest("mocha 'test/**/*.js'"), []],
    ["a script preloading a module", vitest("mocha --require ts-node/register"), []],
    ["a lint step naming a folder", vitest("eslint src/ && vitest run"), []],
    ["a configuration of an example inside the tree", vitest("vitest run"), [{ path: "examples/a/vitest.config.js", text: "export default {};" }]],
    ["the runner's own program path", vitest("node --experimental-vm-modules node_modules/jest/bin/jest.js"), []],
    ["a coverage folder", vitest("jest --coverage --coverageDirectory ./coverage"), []],
    ["a report output file", vitest("vitest run --outputFile reports/junit.xml"), []],
    ["a helper script beside a bare runner", { scripts: { test: "vitest run", "test:types": "node scripts/check-types.js" } }, []],
    ["a positional after an option Harvey does not know", vitest("mocha --reporter-option output reports/out.xml"), []],
    ["a redirect to a file", vitest("mocha > reports/out.txt"), []],
    ["a mocha colour flag", vitest("mocha -c"), []],
    ["a script too long to read", vitest(`mocha ${"'".repeat(100000)} checks/*.js`), []],
    ["mocha ./test", vitest("mocha ./test"), []],
    ["mocha --recursive ./test", vitest("mocha --recursive ./test"), []],
    ["mocha src/tests", vitest("mocha src/tests"), []],
    ["node's runner on ./test", vitest("node --test ./test"), []],
    ["a test-or-spec brace glob", vitest("mocha 'src/**/*.{test,spec}.ts'"), []],
    ["a --test belonging to a script", vitest("node scripts/build.js --test"), []],
    ["an extension brace after a test ending", vitest("mocha \"src/**/*.test.{js,ts}\""), []],
    ["a --spec naming the usual folder", vitest("mocha --spec ./test"), []],
    ["a jest pattern over test files", vitest("jest --testMatch \"**/test/**/*.js\""), []],
    ["the project folder itself", vitest("mocha ./"), []],
    ["jest's own default patterns", vitest("jest --testMatch '**/__tests__/**/*.[jt]s?(x)' '**/?(*.)+(spec|test).[jt]s?(x)'"), []],
    ["an extglob over both endings", vitest("jest --testMatch '**/*.(test|spec).js'"), []],
    ["jest's own default regex", vitest("jest --testRegex '(/__tests__/.*|(\\.|/)(test|spec))\\.[jt]sx?$'"), []],
    ["a regex over a usual ending", vitest("jest --testRegex='\\.test\\.tsx?$'"), []],
    ["a pattern over a usual folder, output redirected", vitest("jest --testMatch '<rootDir>/test/**/*.js' > out.txt"), []],
    ["npx with a bare runner", vitest("npx jest"), []],
    ["pnpm with a bare runner", vitest("pnpm exec vitest run"), []],
    ["a script run that chooses nothing", { scripts: { test: "npm run unit && yarn lint", unit: "vitest run", lint: "eslint src/" } }, []],
    ["a script run that does not exist", vitest("npm run missing"), []],
    ["npm run without its -- before an option", { scripts: { test: "npm run unit --silent", unit: "jest" } }, []],
    ["a launcher on a program Harvey does not know", vitest("npx tsc -p tsconfig.json"), []],
    ["a run over other packages' test scripts", { scripts: { test: "pnpm -r test" } }, []],
    ["an npm run over the workspaces", { scripts: { test: "npm run test --workspaces" } }, []],
    ["a filtered run of the same script", { scripts: { test: "pnpm --filter web run test" } }, []],
    ["usual endings in a brace list", vitest("jest --testMatch '**/*.{test,spec}.{js,jsx,ts,tsx}'"), []],
    ["usual folders in a brace list", vitest("jest --testMatch '**/{test,__tests__}/**/*.{js,ts}'"), []],
    ["usual endings in a bracketed list", vitest("jest --testRegex '(\\.test|\\.spec)\\.(js|ts)$'"), []],
    ["a non-capturing list of usual endings", vitest("jest --testRegex '\\.(?:test|spec)\\.ts$'"), []],
    ["an extglob list after ?(*.)", vitest("jest --testMatch '**/?(*.)@(spec|test).js'"), []],
    ["commands joined by && that choose nothing", vitest("tsc --noEmit && eslint src/ && vitest run"), []],
    ["a quoted environment value before a bare runner", vitest("NODE_OPTIONS=\"--a --b\" jest"), []],
    // GitLab #4010: the same starts with nothing that chooses a file.
    ...["c8", "nyc", "dotenv --", "env-cmd", "bunx", "npx", "pnpm --reporter silent exec", "pnpm -C . exec"].map((start) => [`${start} with a bare runner`, vitest(`${start} jest`), []] as const),
    ["run-s of a bare script", { scripts: { test: "run-s unit", unit: "jest --coverage" } }, []],
    ["npm-run-all of a bare script", { scripts: { test: "npm-run-all unit", unit: "jest" } }, []],
    ["npm --prefix . run of a bare script", { scripts: { test: "npm --prefix . run unit", unit: "jest" } }, []],
    ["another folder's script", { scripts: { test: "npm --prefix web run unit", unit: "jest --config cfg/unit.js" } }, []],
    ["a shell file with a bare runner", vitest("sh scripts/test.sh"), [{ path: "scripts/test.sh", text: "set -e\n# jest --config x\nexec jest --coverage\n" }]],
    ["sh -c over a bare runner", vitest('sh -c "npx jest"'), []],
    ["npx with a bare command string", vitest('npx -c "jest"'), []],
    ["a bare runner behind an ampersand, in brackets", vitest("(tsc & jest) 2>&1"), []],
    ["node on a runner outside node_modules, bare", vitest("node bin/jest.js"), []],
    ["a negated glob beside a usual one", vitest("jest --testMatch '**/*.test.js' '!**/fixtures/**'"), []],
    ["a one-item negated folder group", vitest("jest --testMatch '**/!(node_modules)/*.test.js'"), []],
    ["an optional group before a usual ending", vitest("jest --testRegex '(\\.unit)?\\.spec\\.js$'"), []],
  ] as const)("leaves the absent verdict beside %s", (_name, pkg, files) => {
    expect(gap(pkg, [...files])).toBeUndefined();
  });

  it("reads a long or deeply bracketed jest pattern as choosing files", () => {
    for (const pattern of ["(a|b)".repeat(800), "(".repeat(4000), "|".repeat(4000)]) expect(testSelection(vitest(`jest --testRegex '${pattern}'`), []).choosesFiles).toBe(true);
  });

  // GitLab #3995, #3996: reading more spellings may only move a project from M8-00 to not assessed. Every script here
  // read not assessed before launchers, jest patterns and quotes were read; each one still has to.
  const READ_BEFORE = [
    "tsc --noEmit && jest --config cfg/unit.js",
    "a && b && ava checks/a.js",
    "standard && tape tests.js",
    'sh -c "cd . && mocha checks/*.js"',
    "bash -c 'tsc; jest --config cfg/unit.js'",
    'concurrently "tsc -w | mocha checks/*.js"',
    'start-server-and-test start http://localhost:3000 "cd e2e && mocha checks/*.js"',
    "jest --testRegex '(\\.|/)(test|spec)\\.ts$'",
  ];
  const CHOOSING = ["mocha 'checks/*.js'", "jest --config cfg/unit.js", "node --test checks/*.ts", "jest --testMatch checks/*.js"];
  const AROUND: ((command: string) => string)[] = [
    (c) => c,
    ...["&&", "||", ";", "|"].flatMap((s) => [(c: string) => `tsc ${s} ${c}`, (c: string) => `${c} ${s} eslint src/`, (c: string) => `tsc 2>&1${s}${c} 2>&1`]),
    (c) => `CI=1 ${c}`,
    (c) => `NODE_OPTIONS="--a --b" true && ${c}`,
    (c) => `cross-env CI=1 ${c}`,
    (c) => `sh -c "cd . && ${c.replaceAll("'", "")}"`,
  ];

  it("never takes back a not assessed reading", () => {
    const scripts = [...READ_BEFORE, ...CHOOSING.flatMap((command) => AROUND.map((around) => around(command)))];
    expect(scripts.filter((test) => !testSelection(vitest(test), []).choosesFiles)).toEqual([]);
  });

  it("follows a bounded number of script runs, each reading one script", () => {
    let reads = 0;
    const scripts = new Proxy({ test: "npm run a && npm run a", a: "npm run a && npm run a" } as Record<string, string>, { get: (target, key: string) => (reads++, target[key]) });
    expect(gap({ scripts })).toContain("not assessed, not absent");
    expect(reads).toBeLessThanOrEqual(20);
  });

  // Bound: names past the follow limit are not matched, and a starred name is matched with no regex of its own.
  it("reads the package's scripts a bounded number of times for run-s", () => {
    let listed = 0;
    const scripts = new Proxy({ test: "run-s 'a*'", a1: "run-s 'a*'", a2: "run-s 'a*'" } as Record<string, string>, { ownKeys: (target) => (listed++, Reflect.ownKeys(target)) });
    expect(gap({ scripts })).toContain("not assessed, not absent");
    expect(listed).toBeLessThanOrEqual(20);
  });

  it("keeps the placeholder verdict unless the settings choose files", () => {
    const counted = [{ path: "test/setup.js", text: "globalThis.x = 1;\n" }];
    const real = [{ path: "a.test.js", text: "it('a', () => { expect(add(1, 2)).toBe(3); });\n" }];
    expect(gap(vitest("vitest run"), [{ path: "vitest.config.js", text: 'export default { test: { include: ["checks/**"] } };' }], real)).toBeUndefined();
    expect(gap(vitest("vitest run"), [{ path: "vitest.config.js", text: "export default {};" }], counted)).toBeUndefined();
    expect(gap(vitest("vitest run"), [{ path: "vitest.config.js", text: 'export default { test: { include: ["checks/**"] } };' }], counted)).toContain("test/setup.js");
  });

});

describe("a lone test that checks through a local helper (GitLab #3985)", () => {
  const CALLS = "const { check } = require('./check');\nit('adds', () => { check(add(1, 2), 3); });\n";
  const reason = (test: string, files: Record<string, string>, path = "test/pay.test.js") => helperCheckGapReason([{ path, text: test }], (name) => files[name]);

  it.each([
    ["a destructured assertion", CALLS, { "test/check.js": "const { strictEqual } = require('node:assert');\nexports.check = (a, b) => strictEqual(a, b);\n" }],
    ["a throwing helper named as a test", CALLS, { "test/check.js": "exports.check = (a, b) => { if (a !== b) throw new Error('no'); };\n" }],
    ["a default import in TypeScript", "import check from './check.js';\nit('adds', () => check(1));\n", { "test/check.ts": "export default (a) => expect(a).toBe(1);\n" }],
    ["a call on the require itself", "require('../support').check(1);\n", { "support/index.js": "exports.check = (a) => expect(a).toBe(1);\n" }],
    ["a helper passed on from outside the test places", "const { check } = require('../support');\ncheck(1);\n", { "support/index.js": "// shim\nexport * from './deeper';\n", "support/deeper.js": "const assert = require('assert');\n" }],
    ...Object.entries({
      "two exports on two lines": "export * from './assertions';\nexport * from './render';\n",
      "two exports on one line": "export * from './render'; export * from './assertions'\n",
      "an export list over several lines": "export {\n  check,\n  other as more,\n} from './assertions';\n",
      "an import then an export": "/* shared */\nimport { check } from './assertions';\nexport { check };\n",
      "an export of a whole file as a name": "export * as checks from './assertions';\n",
      "a type export beside an export": "export type { Check } from './types';\nexport { check } from './assertions';\n",
      "an object of requires": "'use strict';\nmodule.exports = {\n  ...require('./render'),\n  check: require('./assertions').check,\n};\n",
      "names bound from requires": "const { check } = require('./assertions');\nmodule.exports = { check };\n",
      "an export from a package too": "export * from '@testing-library/react';\nexport * from './assertions';\n",
    }).map(([name, index]) => [`an index outside the test places: ${name}`, "import { check } from '../test-utils';\ncheck(1);\n", { "test-utils/index.ts": index, "test-utils/assertions.ts": "export const check = (a) => expect(a).toBe(1);\n", "test-utils/render.ts": "export const other = 1;\n", "test-utils/types.ts": "export type Check = number;\n" }] as const),
    ...["../support/", "../support/.", "../support//"].map((specifier) => [`a folder loaded as \`${specifier}\` beside a file of its name`, `const { check } = require('${specifier}');\ncheck(1);\n`, { "support.js": "exports.check = () => {};\n", "support/index.js": "module.exports = require('./verify');\n", "support/verify.js": "exports.check = (a) => expect(a).toBe(1);\n" }] as const),
    ["a folder passed on with a slash beside a file of its name", "const { check } = require('../support');\ncheck(1);\n", { "support/index.js": "export * from './lib/';\n", "support/lib.js": "exports.check = () => {};\n", "support/lib/index.js": "exports.check = (a) => expect(a).toBe(1);\n" }],
    ["a file beside a folder of its name, loaded without the slash", "const { check } = require('../support');\ncheck(1);\n", { "support.js": "exports.check = (a) => expect(a).toBe(1);\n", "support/index.js": "exports.check = () => {};\n" }],
    ["a helper behind a re-export", CALLS, { "test/check.js": "module.exports = require('./deeper');\n", "test/deeper.js": "const assert = require('assert');\n" }],
    ["an index of the app over more than 16 files", "const { start } = require('../src');\nstart();\n", { "src/index.js": Array.from({ length: 20 }, (_, i) => `export * from './m${i}';`).join("\n"), ...Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`src/m${i}.js`, "module.exports = require('assert');\n"])) }],
    ["a helper Harvey does not read", CALLS, {}],
    ["a helper outside the scanned folder", "const { check } = require('../../shared/check');\ncheck(1);\n", {}],
  ] as const)("is not assessed with %s", (_name, test, files) => {
    expect(reason(test, files)).toContain("not assessed, not absent");
  });

  it.each([
    ["no import", "it('x', () => { add(1, 2); });\n", {}],
    ["a call to the source under test, which throws", "const { add } = require('../src/pay');\nit('x', () => { add(1, 2); });\n", { "src/pay.js": "exports.add = (a, b) => { if (!a) throw new Error('a'); return a + b; };\n" }],
    ["a helper with no check", CALLS, { "test/check.js": "exports.check = () => {};\n" }],
    ["an app of many modules behind its entry", "const { start } = require('../src/app');\nit('starts', () => { start(); });\n", { "src/app.js": Array.from({ length: 20 }, (_, i) => `const m${i} = require('./m${i}');`).join("\n"), ...Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`src/m${i}.js`, "module.exports = 1;\n"])) }],
    ["more than 16 modules of the app loaded by the test", `${Array.from({ length: 20 }, (_, i) => `const m${i} = require('../src/m${i}');`).join("\n")}\nit('x', () => { ${Array.from({ length: 20 }, (_, i) => `m${i}();`).join("")} });\n`, Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`src/m${i}.js`, "module.exports = () => 1;\n"]))],
    ["a deeper module of the app that imports assert", "const { start } = require('../src/app');\nit('starts', () => { start(); });\n", { "src/app.js": "const db = require('./db');\nexports.start = () => db;\n", "src/db.js": "const assert = require('assert');\nmodule.exports = assert;\n" }],
    ["a module of the app that loads a file Harvey does not list", "const { start } = require('../src/app');\nit('starts', () => { start(); });\n", { "src/app.js": "const client = require('../generated/client');\nexports.start = () => client;\n" }],
    ["a passed-on module of the app that is not listed", "const { start } = require('../src/app');\nit('starts', () => { start(); });\n", { "src/app.js": "module.exports = require('../generated/client');\n" }],
    ["two files of the app that pass each other on", "const { start } = require('../src/a');\nit('starts', () => { start(); });\n", { "src/a.js": "module.exports = require('./b');\n", "src/b.js": "module.exports = require('./a');\n" }],
    ["an app file that loads and then does something", "const { start } = require('../src/app');\nstart();\n", { "src/app.js": "const db = require('./db');\ndb.connect();\nmodule.exports = { start: () => db };\n", "src/db.js": "require('assert');\n" }],
    ["an app file too long to be a list of exports", "const { start } = require('../src/app');\nstart();\n", { "src/app.js": `${"// line\n".repeat(10_000)}module.exports = require('./db');\n`, "src/db.js": "require('assert');\n" }],
    ["an app file nested past what the parser takes", "const { start } = require('../src/app');\nstart();\n", { "src/app.js": `module.exports = ${"{a:".repeat(20_000)}`, "src/db.js": "require('assert');\n" }],
    ["an app file the parser throws on", "const { start } = require('../src/app');\nstart();\n", { "src/app.js": "@log\nawait init();\n" }],
    ["an app object made by a call", "const { start } = require('../src/app');\nstart();\n", { "src/app.js": "module.exports = { db: require('./db')(), start: () => 1 };\n", "src/db.js": "require('assert');\n" }],
    ["an import that is never used", "const { check } = require('./check');\nit('x', () => {});\n", { "test/check.js": "exports.check = (a) => expect(a).toBe(1);\n" }],
  ] as const)("is still a placeholder with %s", (_name, test, files) => {
    expect(reason(test, files)).toBeUndefined();
  });

  // 538-R2-2: the work is bounded by the files, however the loads spell them.
  it("reads and looks into each file once, under any spelling", () => {
    const reads: string[] = [];
    const specifiers = Array.from({ length: 600 }, (_, i) => `${i % 2 ? "../src" : `../x${i % 7}/../src`}/${"./".repeat(i % 40)}app${["", ".js", ".cjs", ".mjs"][i % 4]}`);
    const test = `${specifiers.map((specifier) => `require('${specifier}').start();`).join("\n")}\n`;
    const files: Record<string, string> = { "src/app.js": "exports.start = () => 1;\n" };
    expect(helperCheckGapReason([{ path: "test/pay.test.js", text: test }], (path) => (reads.push(path), files[path]))).toBeUndefined();
    expect(reads.length).toBe(new Set(reads).size);
    expect(reads.filter((path) => path in files)).toEqual(["src/app.js"]);
    // The candidates of one file, whatever the number of spellings.
    expect(reads.length).toBeLessThanOrEqual(50);
  });

  it("walks a ring of files that pass each other on once", () => {
    let reads = 0;
    const files: Record<string, string> = { "src/a.js": "module.exports = require('./b');\n", "src/b.js": "export * from './a.js';\nexport * from './b.js';\n" };
    expect(helperCheckGapReason([{ path: "test/pay.test.js", text: "require('../src/a').go();\nrequire('../src/b.js').go();\n" }], (path) => (reads++, files[path]))).toBeUndefined();
    expect(reads).toBeLessThanOrEqual(60);
  });

  // 538-S2-2: one coarse CPU ceiling, since backtracking happens inside one call. Read from each word of the run, this
  // text took seconds.
  it.each(["assert", "test"])("reads a long run of dotted `%s` words once", (word) => {
    const text = `${`${word}.`.repeat(60_000)}x`;
    expect(cpuMsPerPass(() => isPlaceholderSpec(text))).toBeLessThan(2_000);
    expect(isCensusTestFile("test/a.js", text)).toBe(false);
  });

  // One budget on files and text, whatever reaches them: a helper chain, a chain of files that pass each other on, a
  // tree of them, or a few large ones. Running out leaves the answer open.
  const PAY = "test/pay.test.js";
  const chained = (prefix: string, line: (next: number) => string) => {
    const seen = new Set<string>();
    const read = (path: string): string | undefined => {
      const at = new RegExp(`^${prefix}/n(\\d+)\\.js$`).exec(path);
      if (at) seen.add(path);
      return at ? line(Number(at[1])) : undefined;
    };
    return { read, examined: () => seen.size };
  };
  it.each([
    ["a chain of helpers", "test", (n: number) => `require('./n${n + 1}');\n`],
    ["a chain of files that pass each other on", "src", (n: number) => `module.exports = require('./n${n + 1}');\n`],
    ["a tree of files that pass others on", "src", (n: number) => `export * from './n${2 * n + 1}';\nexport * from './n${2 * n + 2}';\n`],
  ])("leaves the answer open past the file budget: %s", (_name, folder, line) => {
    const run = chained(folder, line);
    expect(helperCheckGapReason([{ path: PAY, text: `require('${folder === "test" ? "." : "../src"}/n0').go();\n` }], run.read)).toContain("loads more files, or larger ones, than Harvey follows");
    expect(run.examined()).toBeLessThanOrEqual(65);
  });

  it("leaves the answer open past the text budget", () => {
    const run = chained("test", (n) => `require('./n${n + 1}');\n${"// pad\n".repeat(200_000)}`);
    expect(helperCheckGapReason([{ path: PAY, text: "require('./n0').go();\n" }], run.read)).toContain("larger ones");
    expect(run.examined()).toBeLessThanOrEqual(4);
  });

  // The classes of input the search meets, each with the direction its answer takes.
  const CHECKS = "exports.check = (a) => expect(a).toBe(1);\n";
  const HELPER = { "support/checks.js": CHECKS };
  const LONG = Array.from({ length: 60 }, (_, i) => `  name${i},`).join("\n");
  const INDEX = "const { check } = require('../test-utils');\ncheck(1);\n";
  const index = (text: string) => ({ "test-utils/index.ts": text, "test-utils/assertions.ts": CHECKS });
  const OPEN: readonly (readonly [string, string, Record<string, string>])[] = [
    ["load: a bare require", "require('../support/checks');\n", HELPER],
    ["load: a side-effect import", "import '../support/checks';\n", HELPER],
    ["load: an import clause over 300 characters", `import {\n${LONG}\n} from '../support/checks';\nname1();\n`, HELPER],
    ["load: a second declarator", "const a = 1, h = require('../support/checks');\nit('x', () => h.check(a));\n", HELPER],
    ["load: a require passed as an argument", "describe('pay', require('../support/checks'));\n", HELPER],
    ["load: an unbound dynamic import", "await import('../support/checks');\n", HELPER],
    ["load: a dynamic import with then", "import('../support/checks').then((m) => m.check(1));\n", HELPER],
    ["load: import equals", "import h = require('../support/checks');\nh.check(1);\n", HELPER],
    ["load: a template specifier", "const h = require(`../support/checks`);\nh.check(1);\n", HELPER],
    ["load: a later assignment", "let h;\nh = require('../support/checks');\nh.check(1);\n", HELPER],
    ["load: a name used only by spread", "const h = require('../support/checks');\nrun({ ...h });\n", HELPER],
    ["load: bound unused once, and required again", "const h = require('../support/checks');\nrequire('../support/checks');\n", HELPER],
    ["load: jest.requireActual", "const h = jest.requireActual('../support/checks');\nh.check(1);\n", HELPER],
    ["load: vi.importActual", "const h = await vi.importActual('../support/checks');\nh.check(1);\n", HELPER],
    ["load: vi.importActual with a type", "const h = await vi.importActual<typeof import('./x')>('../support/checks');\nh.check(1);\n", HELPER],
    ["load: a comment before the path", "const h = await import(/* @vite-ignore: a longer comment than the pattern allows */ '../support/checks.js');\nh.check(1);\n", HELPER],
    ["load: a line comment before the path", "const h = require(\n  // the shared one\n  '../support/checks');\nh.check(1);\n", HELPER],
    ["load: requireActual in a followed helper", "require('./h').go();\n", { "test/h.js": "module.exports = jest.requireActual('../support/checks');\n", ...HELPER }],
    ["load: a comment before the path in a followed helper", "require('./h').go();\n", { "test/h.js": "const c = require(/* the shared checks, kept apart */ '../support/checks');\nmodule.exports = c;\n", ...HELPER }],
    ["load: after a regular expression holding a quote", "const q = /'/;\nconst h = jest.requireActual('../support/checks');\nh.check(q);\n", HELPER],
    ["load: after a template with a substitution", "const a = `x ${1} y`;\nconst h = jest.requireActual('../support/checks');\nh.check(a);\n", HELPER],
    ["load: a commented-out unused binding beside a real one", "// const h = require('../support/checks');\njest.requireActual('../support/checks');\n", HELPER],
    ["load: a path given to a helper call", "require(path.join(__dirname, '../support/checks'));\n", HELPER],
    ["layout: a main naming a folder", "require('../support');\n", { "support/package.json": '{"main":"lib"}', "support/lib/index.js": CHECKS }],
    ["layout: a main naming a folder beside an index with no check", "require('../support');\n", { "support/package.json": '{"main":"./lib/"}', "support/lib/index.js": CHECKS, "support/index.js": "exports.x = 1;\n" }],
    ["layout: a main naming nothing that was read, beside an index", "require('../support');\n", { "support/package.json": '{"main":"dist/x.js"}', "support/index.js": "exports.x = 1;\n" }],
    ["layout: a main longer than a path", "require('../support');\n", { "support/package.json": JSON.stringify({ main: `${"./".repeat(3_000)}index.js` }), "support/index.js": "exports.x = 1;\n" }],
    ["load: a call on the require, on the next line", "const h = require('../support/checks')\n(app);\n", HELPER],
    ["specifier: climbing out", "require('../../shared/checks');\n", HELPER],
    ["specifier: backslashes", "require('..\\\\support\\\\checks');\n", HELPER],
    ["specifier: a query", "import h from '../support/checks.js?v=1';\nh();\n", HELPER],
    ["specifier: over 300 characters", `require('../${"a/../".repeat(70)}support/checks');\n`, HELPER],
    ["spelling: .mjs for .mts", "require('../support/checks.mjs');\n", { "support/checks.mts": CHECKS }],
    ["layout: .js beside .ts, the check in the .ts", "require('../support/checks');\n", { "support/checks.js": "exports.x = 1;\n", "support/checks.ts": CHECKS }],
    ["layout: a stale .js beside the .ts it is spelled as", "require('../support/checks.js');\n", { "support/checks.js": "exports.x = 1;\n", "support/checks.ts": CHECKS }],
    ["layout: a file beside a folder", "require('../support');\n", { "support.js": "exports.x = 1;\n", "support/index.js": CHECKS }],
    ["layout: a folder's package.json main", "require('../support');\n", { "support/package.json": '{"main":"lib/x.js"}', "support/lib/x.js": CHECKS }],
    ["layout: a main beside an index with no check", "require('../support');\n", { "support/package.json": '{"main":"lib/x"}', "support/lib/x.js": CHECKS, "support/index.js": "exports.x = 1;\n" }],
    ["layout: a package.json that does not parse", "require('../support');\n", { "support/package.json": "{", "support/index.js": "exports.x = 1;\n" }],
    ["layout: declarations only", "require('../support/checks');\n", { "support/checks.d.ts": "export declare const c: number;\n" }],
    ["pass-on: a byte order mark and a shebang", INDEX, index("\uFEFF#!/usr/bin/env node\nexport * from './assertions';\n")],
    ["pass-on: 17 re-exports, one with the check", INDEX, { ...Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`test-utils/m${i}.ts`, i === 3 ? CHECKS : "export const x = 1;\n"])), "test-utils/index.ts": Array.from({ length: 17 }, (_, i) => `export * from './m${i}';`).join("\n") }],
    ["parser: an overflow on marks the screen takes", INDEX, index(`module.exports = ${"a=".repeat(30_000)}a;\n`)],
  ];
  // Read as a suite that is absent. The second group are limits the client text names.
  const ABSENT: readonly (readonly [string, string, Record<string, string>])[] = [
    ["a bound name never used", "const h = require('../support/checks');\nit('x', () => {});\n", HELPER],
    ["an imported name never used", "import { check } from '../support/checks';\nit('x', () => {});\n", HELPER],
    ["a path alias", "import { check } from '@/support/checks';\ncheck(1);\n", HELPER],
    ["a path built as the test runs", "require(path.join(__dirname, '..', 'support', 'checks'));\n", HELPER],
    ["a string that names no load", "const parts = '1.2'.split('.');\nconst where = './notes';\n", HELPER],
    ["a library whose main names a folder, loaded by its test", "const lib = require('..');\nlib.pay(1);\n", { "package.json": '{"main":"lib"}', "lib/index.js": "exports.pay = (n) => n;\n" }],
    ["pass-on: a declaration beside the export", INDEX, index("export * from './assertions';\nexport const VERSION = '1';\n")],
    ["pass-on: a compiled barrel", INDEX, index("tslib.__exportStar(require('./assertions'), exports);\n")],
    ["pass-on: a wrapped require", INDEX, index("module.exports = Object.freeze(require('./assertions'));\n")],
    ["hostile: nested async calls", INDEX, index(`module.exports = ${"async(a=".repeat(40)}1${")".repeat(40)};\nexport * from './assertions';\n`)],
    ["hostile: a decorator before await", INDEX, index("@log await\nexport * from './assertions';\n")],
    ["hostile: a long property chain", INDEX, { "test-utils/index.ts": `module.exports = require('./plain')${".b".repeat(30_000)};\n`, "test-utils/plain.ts": "export const x = 1;\n" }],
    ["hostile: a chain of names over the text limit", INDEX, index(`module.exports = a${".b".repeat(40_000)};\nexport * from './assertions';\n`)],
    ["hostile: nesting past the depth the screen takes", INDEX, index(`module.exports = ${"{a:".repeat(20_000)}`)],
    ["a check written in a form Harvey does not know", "const h = require('../support/checks');\nh(t);\n", { "support/checks.js": "module.exports = (t) => { t.equal(add(1, 2), 3); };\n" }],
  ];
  const search = (test: string, files: Record<string, string>) => helperCheckGapReason([{ path: PAY, text: test }], (path) => files[path]);

  it.each(OPEN)("leaves the answer open: %s", (_name, test, files) => {
    expect(search(test, files)).toContain("not assessed, not absent");
  });

  it.each(ABSENT)("reads the suite as absent: %s", (_name, test, files) => {
    expect(cpuMsPerPass(() => search(test, files))).toBeLessThan(2_000);
    expect(search(test, files)).toBeUndefined();
  });

  // Neither a further load nor a further file beside the one loaded may turn an open answer into an absent suite.
  it.each(OPEN)("stays open with a load and a file added: %s", (_name, test, files) => {
    // A file beside one that is there; a load with no file at all is left as it is.
    const beside = ["support/checks", "support/index"].filter((base) => `${base}.js` in files || `${base}.ts` in files).map((base) => [`${base}.cts`, "exports.x = 1;\n"]);
    const more = { ...files, "test/extra.js": "exports.x = 1;\n", ...Object.fromEntries(beside) };
    expect(search(`require('./extra').go();\n${test}`, more)).toContain("not assessed, not absent");
  });

  it.each(OPEN)("stays open with only a comment added: %s", (_name, test, files) => {
    const commented = (text: string) => `${text.replace(/(["'`])(?=\.{1,2}\/)/g, "/* a note, well past twenty characters */ $1")}\n// a note\n`;
    expect(search(commented(test), Object.fromEntries(Object.entries(files).map(([path, text]) => [path, path.endsWith(".json") ? text : commented(text)])))).toContain("not assessed, not absent");
  });

  // 538-R5-3: a folder is resolved and its package.json parsed once, and every file read is charged.
  it("parses a large package.json once, however the folder is spelled", () => {
    const manifest = JSON.stringify({ main: "index.js", pad: "x".repeat(3_800_000) });
    const files: Record<string, string> = { "d/package.json": manifest, "d/index.js": "exports.x = 1;\n" };
    const test = Array.from({ length: 5_000 }, (_, i) => `require('../${`x${i % 50}/../`.repeat(1 + (i % 3))}d${"/.".repeat(i % 2)}${"/".repeat(i % 7)}').go();`).join("\n");
    let reads = 0;
    const parse = vi.spyOn(JSON, "parse");
    try {
      expect(cpuMsPerPass(() => helperCheckGapReason([{ path: PAY, text: test }], (path) => (reads++, files[path])))).toBeLessThan(2_000);
      parse.mockClear();
      reads = 0;
      expect(helperCheckGapReason([{ path: PAY, text: test }], (path) => (reads++, files[path]))).toBeUndefined();
      expect(parse.mock.calls.filter(([text]) => text === manifest).length).toBe(1);
      expect(reads).toBeLessThanOrEqual(50);
    } finally {
      parse.mockRestore();
    }
  });

  // 538-S6-1: an expression with no end was re-read to the end of its line at every slash after it.
  const UNENDED = "x=/)[".repeat(80_000);
  it.each([
    ["the lone test", `require('./h');\n${UNENDED}\n`, { "test/h.js": "exports.x = 1;\n" }],
    ["a followed helper", "require('./h');\n", { "test/h.js": UNENDED }],
  ])("reads a long line of unended expressions once, in %s", (_where, test, files) => {
    let reason: string | undefined;
    expect(cpuMsPerPass(() => (reason = search(test, files)))).toBeLessThan(2_000);
    expect(reason).toContain("could not finish reading");
  });

  // A `/'/` after such an expression, left unread, would open a string that swallows the load on the same line.
  it.each([
    ["through requireActual", "jest.requireActual('../support/checks');"],
    ["behind a comment", "require(/* the shared ones */ '../support/checks');"],
  ])("does not lose a load %s after an unended expression on its line", (_name, load) => {
    expect(search(`x=/)[;y=/'/;${load}\n`, HELPER)).toContain("not assessed, not absent");
  });

  // A very long `main` was joined into every candidate path of every load, which is where the time went.
  it("does not follow a very long main, however many loads name its folder", () => {
    const files: Record<string, string> = { "d/package.json": JSON.stringify({ main: "ab/".repeat(1_200_000) }), "d/index.js": "exports.x = 1;\n" };
    const test = Array.from({ length: 80 }, (_, i) => `require('../d${"/.".repeat(i)}').go();`).join("\n");
    const run = () => helperCheckGapReason([{ path: PAY, text: test }], (path) => files[path]);
    expect(cpuMsPerPass(run)).toBeLessThan(2_000);
    expect(run()).toContain("did not read");
  });

  it("leaves the answer open, after a bounded number of reads, past many large manifests", () => {
    const manifest = JSON.stringify({ main: "../shared.js", pad: "x".repeat(1_000_000) });
    const read: string[] = [];
    const test = Array.from({ length: 1_500 }, (_, i) => `require('../d${i}').go();`).join("\n");
    expect(helperCheckGapReason([{ path: PAY, text: test }], (path) => (read.push(path), path === "shared.js" ? "exports.x = 1;\n" : path.endsWith("/package.json") ? manifest : undefined))).toContain("larger ones");
    expect(read.filter((path) => path.endsWith("package.json")).length).toBeLessThanOrEqual(5);
    expect(read.length).toBeLessThanOrEqual(300);
  });

  it.each([
    ["a read that throws", () => { throw Object.assign(new Error("EISDIR"), { code: "EISDIR" }); }],
    ["a read that answers no text", () => null as unknown as string],
    ["a read that answers nothing", () => undefined],
  ])("answers, and leaves the answer open, on %s", (_name, read) => {
    expect(search("require('../support/checks');\n", {})).toContain("did not read");
    expect(helperCheckGapReason([{ path: PAY, text: "require('../support/checks');\n" }], read)).toContain("not assessed, not absent");
  });

  it("says when it could not finish, apart from a file it did not read", () => {
    const thrown = () => { throw new Error("a bug"); };
    expect(helperCheckGapReason([{ path: PAY, text: "require('../support/checks');\n" }], thrown)).toContain("Harvey could not finish reading the files it loads");
  });

  it("answers from a deep caller stack", () => {
    const deep = (n: number): string | undefined => (n ? deep(n - 1) : search(INDEX, index(`module.exports = require('./assertions')${".b".repeat(20_000)};\n`)));
    expect(deep(3_000)).toContain("not assessed, not absent");
  });

  // The one read the command, the planner and the runner share: a listed, regular file inside the root, and not huge.
  it("reads only a listed file inside the root, within the size the search examines", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-helper-read-"));
    const outside = mkdtempSync(join(tmpdir(), "harvey-helper-out-"));
    try {
      writeFileSync(join(root, "a.js"), "a");
      writeFileSync(join(root, "big.js"), "x".repeat(4 * 1024 * 1024 + 1));
      writeFileSync(join(outside, "o.js"), "o");
      symlinkSync(join(outside, "o.js"), join(root, "out.js"));
      mkdirSync(join(root, "dir.js"));
      const read = helperReader(root, new Set(["a.js", "big.js", "out.js", "dir.js"]));
      expect(read("a.js")).toBe("a");
      expect(read("unlisted.js")).toBeUndefined();
      for (const path of ["big.js", "out.js", "dir.js"]) expect(() => read(path), path).toThrow();
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

// The command itself, for what only it prints: its stderr, its record and the falsifier it hands the reader.
describe("the not-assessed record of the command (#3612)", () => {
  const ROOT = fileURLToPath(new URL("../", import.meta.url));
  const project = (files: Record<string, string>): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-3612-cli-"));
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), text);
    }
    return dir;
  };
  const manifest = (scripts: Record<string, string>): string => JSON.stringify({ name: "p", scripts, devDependencies: { vitest: "1.0.0" } });
  const INCLUDE = 'export default { test: { include: ["checks/**"] } };\n';

  it("prints no control character from a script name or a test file name", () => {
    const hostile = "\u001b]0;owned\u0007\n\u202e";
    const dir = project({ "package.json": manifest({ test: "vitest run", [`test:${hostile}`]: "node --test checks/a.js" }), "vitest.config.js": INCLUDE, [`test/sm${"\u001b[2J\n"}oke.js`]: "it('x', () => { expect(true).toBe(true); });\n" });
    try {
      const out = join(dir, "m8.json");
      const scope = join(dir, "scope.json");
      const run = spawnSync("node_modules/.bin/tsx", ["src/cli/mutation-scan.ts", dir, "--detect-only", "--out", out, "--scope-out", scope], { cwd: ROOT, encoding: "utf8" });
      expect(run.status).toBe(0);
      const record = (JSON.parse(readFileSync(out, "utf8")) as { moduleRecord: { note: string } }).moduleRecord.note;
      expect(record).toContain("only one placeholder test file (test/sm%1B%5B2J%0Aoke.js)");
      for (const text of [run.stderr, record, readFileSync(scope, "utf8")]) {
        expect(text).not.toContain("\u001b");
        expect(text).not.toContain("\u202e");
        expect(text).not.toContain("owned");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives a falsifier that exits 1 while the census leaves the gap, and 0 once it counts a test", () => {
    const dir = project({ "package.json": manifest({ test: "vitest run" }), "vitest.config.js": INCLUDE, "tsconfig.json": '{ "compilerOptions": { "outDir": "dist" } }\n', "tests/globals.d.ts": "declare const x: 1;\n", "dist/test/pay.js": "it('x', () => {});\n" });
    try {
      const exit = () => spawnSync("sh", ["-c", testSelectionGapModuleRecord("why").falsifier], { cwd: ROOT, env: { ...process.env, TARGET: dir } }).status;
      expect(exit()).toBe(1);
      mkdirSync(join(dir, "test"));
      writeFileSync(join(dir, "test", "pay.js"), "it('x', () => { expect(add(1, 2)).toBe(3); });\n");
      expect(exit()).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #3985: mocha in the package, and mocha at the repository root, which used to draw M8-04.
  it.each(["own", "root"] as const)("reports a gap for a lone test that checks through a helper, the runner in the %s manifest", (where) => {
    const mocha = { devDependencies: { mocha: "^11.0.0" } };
    const root = project({
      "package.json": JSON.stringify({ name: "shop", private: true, ...(where === "root" ? { workspaces: ["packages/*"], scripts: { test: "mocha" }, ...mocha } : {}) }),
      "packages/a/package.json": JSON.stringify({ name: "a", scripts: { test: "mocha" }, ...mocha }),
      "packages/a/test/pay.test.js": "const check = require('./check');\nit('adds', () => { check(add(1, 2), 3); });\n",
      "packages/a/test/check.js": "const { strictEqual } = require('assert');\nmodule.exports = (a, b) => strictEqual(a, b);\n",
    });
    try {
      mkdirSync(join(root, ".git"));
      const out = join(root, "m8.json");
      const run = spawnSync("node_modules/.bin/tsx", ["src/cli/mutation-scan.ts", join(root, "packages/a"), "--detect-only", "--out", out], { cwd: ROOT, encoding: "utf8" });
      expect(run.status).toBe(0);
      const artifact = JSON.parse(readFileSync(out, "utf8")) as { finding?: unknown; moduleRecord: { note: string } };
      expect(artifact.finding).toBeUndefined();
      expect(artifact.moduleRecord.note).toMatch(/^Not assessed, not absent: the only test file \(test\/pay\.test\.js\).*uses a local file that may hold its checks/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  // 538-S1-1: a root-scoped run has started the client's command, so the row for the helper carries what that run did.
  it("records a failed root-scoped run beside the helper gap", () => {
    const root = project({
      "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["apps/*"], scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "apps/web/package.json": JSON.stringify({ name: "web", scripts: { test: "mocha" }, devDependencies: { mocha: "^11.0.0" } }),
      "apps/web/src/index.js": "exports.add = (a, b) => a + b;\n",
      "apps/web/test/pay.test.js": "const check = require('./check');\nit('adds', () => { check(1, 1); });\n",
      "apps/web/test/check.js": "const { strictEqual } = require('assert');\nmodule.exports = (a, b) => strictEqual(a, b);\n",
      "node_modules/.bin/stryker": "#!/usr/bin/env node\nprocess.stderr.write('stub stryker ran'); process.exit(1);\n",
      "node_modules/@stryker-mutator/core/package.json": "{}",
      "node_modules/@stryker-mutator/vitest-runner/package.json": "{}",
    });
    try {
      mkdirSync(join(root, ".git"));
      chmodSync(join(root, "node_modules/.bin/stryker"), 0o755);
      const out = join(root, "m8.json");
      const run = spawnSync("node_modules/.bin/tsx", ["src/cli/mutation-scan.ts", join(root, "apps/web"), "--out", out], { cwd: ROOT, encoding: "utf8" });
      expect(run.status).toBe(0);
      expect(run.stderr).toContain("stub stryker ran");
      const artifact = JSON.parse(readFileSync(out, "utf8")) as { finding?: unknown; clientSandbox?: unknown; executionReceipt?: unknown; moduleRecord: { note: string } };
      expect(artifact.finding).toBeUndefined();
      expect(artifact.clientSandbox).toBeDefined();
      expect(artifact.executionReceipt).toBeDefined();
      expect(artifact.moduleRecord.note).toMatch(/^Not assessed, not absent: the only test file .*Attempted a root-scoped run \(#655\) but could not complete it/s);
      expect(artifact.moduleRecord.note).toContain("Client-code sandbox");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("reports a gap for test folder files that load tap and hold no test it reads", () => {
    const body = "const t = require('tap');\ncheckSums(t, add);\n";
    const dir = project({ "package.json": manifest({ test: "tap" }), "test/a.js": body, "test/b.js": body });
    try {
      const run = spawnSync("node_modules/.bin/tsx", ["src/cli/mutation-scan.ts", dir, "--detect-only"], { cwd: ROOT, encoding: "utf8" });
      expect(run.stdout).toContain("Not assessed, not absent: 2 files in a test folder (the first: test/a.js) load a test runner");
      expect(run.stdout).not.toContain("M8-00");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("quotes only a plain script name", () => {
    expect(scriptLabel("test:unit-2")).toBe('the "test:unit-2" script');
    expect(scriptLabel("test:\u001b[2J")).toBe("a test script");
    expect(scriptLabel(`test:${"a".repeat(80)}`)).toBe("a test script");
  });
});

describe("script names and paths quoted by the command", () => {
  const ROOT = fileURLToPath(new URL("../", import.meta.url));
  const MARKS = "\u001b]0;title\u0007\u001b[2J\n\u202e";
  // Joined here so that no literal of this shape is committed.
  const SAMPLE = ["ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("_");
  const tree = (files: Record<string, string>): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-m8-quote-"));
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), text);
    }
    return dir;
  };
  // `--scope-out` is asked only of a tree with a test file or none found above or below it: its receipt takes no other.
  const scan = (dir: string, mode: string | readonly string[], scoped = false, env: Record<string, string> = {}) => {
    const out = join(dir, "..", `${basename(dir)}.m8.json`);
    const scope = join(dir, "..", `${basename(dir)}.scope.json`);
    try {
      const run = spawnSync(join(ROOT, "node_modules/.bin/tsx"), ["src/cli/mutation-scan.ts", dir, ...[mode].flat(), "--out", out, ...(scoped ? ["--scope-out", scope] : [])], { cwd: ROOT, encoding: "utf8", env: { ...process.env, ...env } });
      expect(run.status, run.stderr).toBe(0);
      type Row = { title: string; evidence: string };
      const record = JSON.parse(readFileSync(out, "utf8")) as { finding?: Row; findings?: Row[]; moduleRecord?: { note: string } };
      const rows = [...(record.findings ?? []), ...(record.finding ? [record.finding] : [])];
      return { stderr: run.stderr, note: record.moduleRecord?.note ?? "", evidence: rows.map((row) => row.evidence).join("\n"), titles: rows.map((row) => row.title).join("\n"), scope: existsSync(scope) ? readFileSync(scope, "utf8") : "" };
    } finally {
      rmSync(out, { force: true });
      rmSync(scope, { force: true });
    }
  };
  const expectClean = (texts: readonly string[]) => {
    for (const text of texts) for (const piece of ["\u001b", "\u0007", "\u202e", "\\u001b", "\\u202e", "title", SAMPLE]) expect(text).not.toContain(piece);
  };
  const monorepo = (script: string) => tree({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": JSON.stringify({ workspaces: ["apps/*"], scripts: { [script]: "vitest run" } }), "apps/web/package.json": JSON.stringify({ name: "web" }), "apps/web/src/a.ts": "export const a = 1;\n" });

  // GitLab #2433: the local Supabase default makes `postgres` a held value, and projects use the word in their names.
  describe("with an ordinary word held as a credential", () => {
    const env = { SUPABASE_DB_URL: "postgresql://postgres:postgres@127.0.0.1:54322/postgres" };

    it("keeps a file named after the word in the report titles", () => {
      const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
      const mutants = ["1", "2"].map((id) => ({ id, mutatorName: "ConditionalExpression", status: "NoCoverage", location, replacement: "true" }));
      const dir = tree({ "package.json": "{}", "src/lib/postgres.ts": "export const a = 1;\n", "report.json": JSON.stringify({ schemaVersion: "1", files: { "src/lib/postgres.ts": { mutants } } }) });
      try {
        const run = scan(dir, ["--report", join(dir, "report.json")], false, env);
        expect(run.titles).toContain("src/lib/postgres.ts");
        for (const text of [run.titles, run.evidence, run.note]) expect(text).not.toContain("not printed");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it("keeps a workspace folder named after the word, and still withholds a value of another shape", () => {
      const dir = tree({
        "package.json": JSON.stringify({ workspaces: ["packages/*"] }),
        "packages/postgres/package.json": JSON.stringify({ name: "a", scripts: { "test:postgres": "vitest run" } }),
        [`packages/${SAMPLE}/package.json`]: JSON.stringify({ name: "b", scripts: { test: "vitest run" } }),
      });
      try {
        const run = scan(dir, "--detect-only", false, env);
        expect(run.evidence).toContain('packages/postgres (a "test:postgres" script)');
        expect(run.evidence).toContain("[path not printed]");
        for (const text of [run.stderr, run.evidence, run.note]) expect(text).not.toContain(SAMPLE);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  it("reads a path with its terminal sequences kept as well as removed", () => {
    const dir = tree({ "package.json": JSON.stringify({ scripts: { test: "vitest run" } }), [`test/a\u001b]0;${SAMPLE}\u0007.js`]: "it('x', () => { expect(true).toBe(true); });\n" });
    try {
      const run = scan(dir, "--detect-only", true);
      expect(run.evidence).toContain("ONLY test file ([path not printed]) is a placeholder");
      expectClean([run.stderr, run.evidence, run.note, run.scope]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // How a path that passed the checks is printed. A change to that choice changes these rows.
  it.each([
    "src/a.ts",
    "packages/postgres-client/test/x.test.ts",
    "src/app/[id]/page.tsx",
    "apps/@scope/core",
    "src/routes/+page.svelte",
    "app/routes/$slug.tsx",
    "docs/a b.md",
    "docs/a, b.md",
    "docs/#1.md",
    "docs/café.md",
    "docs/日本語.md",
    "docs/<a> & \"b\" `c`.md",
    "docs/100%.md",
  ])("prints the path %j as written", (path) => {
    expect(projectPath(path)).toBe(path);
  });

  it.each([
    ["control character", "a\u001bb.ts", "a%1Bb.ts"],
    ["line break", "a\nb.ts", "a%0Ab.ts"],
    ["line separator", "a\u2028b.ts", "a%E2%80%A8b.ts"],
    ["direction override", "a\u202eb.ts", "a%E2%80%AEb.ts"],
    ["direction mark", "a\u200fb.ts", "a%E2%80%8Fb.ts"],
    ["zero-width space", "a\u200bb.ts", "a%E2%80%8Bb.ts"],
    ["byte-order mark", "a\ufeffb.ts", "a%EF%BB%BFb.ts"],
    ["soft hyphen", "a\u00adb.ts", "a%C2%ADb.ts"],
    ["blank filler letter", "a\u3164b.ts", "a%E3%85%A4b.ts"],
    ["private-use code point", "a\ue000b.ts", "a%EE%80%80b.ts"],
    ["unpaired surrogate", "a\ud800b.ts", "a%EF%BF%BDb.ts"],
  ])("prints a path holding a %s encoded", (_what, path, printed) => {
    expect(projectPath(path)).toBe(printed);
  });

  it("names the root script in the examined-scope record through the shared helper", () => {
    const dir = tree({
      ".git/HEAD": "ref: refs/heads/main\n",
      "package.json": JSON.stringify({ workspaces: ["apps/*"], scripts: { [`test:${SAMPLE}`]: "vitest run" } }),
      "apps/web/package.json": JSON.stringify({ name: "web", scripts: { test: "vitest run" } }),
      "apps/web/test/a.test.js": "it('x', () => { expect(true).toBe(true); });\n",
    });
    try {
      const run = scan(join(dir, "apps/web"), "--detect-only", true);
      expect(run.scope).toContain('"ancestorWorkspaceSuite": "a root test script;');
      expectClean([run.scope]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives a command for a node:test workspace only under its real, plain folder name", () => {
    const member = (name: string) => JSON.stringify({ name, scripts: { test: "node --test" } });
    const test = "require('node:test');\n";
    const dir = tree({
      "package.json": JSON.stringify({ workspaces: ["packages/*", "packages/@acme/*"] }),
      "packages/@acme/core/package.json": member("core"),
      "packages/@acme/core/src/a.js": "module.exports = 1;\n",
      "packages/@acme/core/test/a.test.js": test,
      "packages/b c/package.json": member("bc"),
      "packages/b c/src/a.js": "module.exports = 1;\n",
      "packages/b c/test/a.test.js": test,
    });
    try {
      const run = scan(dir, []);
      expect(run.evidence).toContain("its own folder (`mutation-scan packages/@acme/core`)");
      expect(run.evidence).toContain("when the scan target is the folder this row's location is in, through");
      expect(run.evidence.match(/`mutation-scan /g)).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names a folder above the target by its distance, and an ordinary script as written", () => {
    const dir = monorepo("test:unit.ci");
    try {
      const run = scan(join(dir, "apps/web"), "--detect-only");
      const where = 'a workspace-root test suite was detected at ../.. from the scanned folder (a root "test:unit.ci" script; package.json workspaces marks it a monorepo root)';
      expect(run.evidence).toContain(where);
      expect(run.note.toLowerCase()).toContain(where);
      for (const text of [run.evidence, run.note]) expect(text).not.toContain(basename(dir));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.each([["first", `test:${MARKS}`], ["second", `test:${SAMPLE}`]])("quotes a root script name through the shared helper, %s sample", (_what, script) => {
    const dir = monorepo(script);
    try {
      const run = scan(join(dir, "apps/web"), "--detect-only");
      expect(run.evidence).toContain("(a root test script; package.json workspaces marks it a monorepo root)");
      expectClean([run.stderr, run.evidence, run.note]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("quotes a member's script name and folder name through the shared helper", () => {
    const folder = `packages/a${MARKS}b`;
    const dir = tree({ "package.json": JSON.stringify({ workspaces: ["packages/*"] }), [`${folder}/package.json`]: JSON.stringify({ name: "a", scripts: { [`test:${SAMPLE}`]: "vitest run" } }) });
    try {
      const run = scan(dir, "--detect-only");
      expect(run.evidence).toContain("test suite: packages/a%1B%5D0%3Btitle%07%1B%5B2J%0A%E2%80%AEb (a test script)");
      for (const text of [run.stderr, run.evidence, run.note]) for (const piece of ["\u001b", "\u202e", SAMPLE]) expect(text).not.toContain(piece);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("quotes a lone placeholder test's file name through the shared helper", () => {
    const dir = tree({ "package.json": JSON.stringify({ scripts: { test: "vitest run" } }), [`test/${SAMPLE}\u001b[2J\u202e.js`]: "it('x', () => { expect(true).toBe(true); });\n" });
    try {
      const run = scan(dir, "--detect-only", true);
      expect(run.evidence).toContain("ONLY test file ([path not printed]) is a placeholder");
      expectClean([run.stderr, run.evidence, run.note]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("quotes a test file name through the shared helper in the scope record", () => {
    const dir = tree({ "package.json": JSON.stringify({ scripts: { test: "tap" }, devDependencies: { tap: "1.0.0" } }), [`test/${SAMPLE}.js`]: "const t = require('tap');\ncheckSums(t, add);\n" });
    try {
      const run = scan(dir, "--detect-only", true);
      expect(run.scope).toContain("the first: [path not printed]");
      expectClean([run.stderr, run.note, run.scope]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("quotes a planned workspace's folder and sources the same way", () => {
    const folder = "packages/a\u202eb";
    const source = `src/${SAMPLE}.vue`;
    const dir = tree({ "package.json": JSON.stringify({ workspaces: ["packages/*"] }), [`${folder}/package.json`]: JSON.stringify({ name: "a" }), [`${folder}/${source}`]: "<template />\n", "packages/c/package.json": JSON.stringify({ name: "c" }), "packages/c/src/c.ts": "export const c = 1;\n" });
    try {
      const run = scan(dir, "--plan");
      expect(run.titles).toContain("Mutation coverage: packages/a%E2%80%AEb — ");
      for (const text of [run.titles, run.evidence, run.note]) for (const piece of ["\u202e", SAMPLE]) expect(text).not.toContain(piece);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a lone test file that checks through the test callback's parameter (#3667)", () => {
  const ROOT = fileURLToPath(new URL("../", import.meta.url));
  const AVA = "import test from 'ava';\nimport { add } from './pay.js';\ntest('adds', (t) => { t.is(add(1, 2), 3); });\n";

  it.each([
    ["ava", AVA],
    ["ava without a title", "import test from 'ava';\ntest(async (t) => { t.deepEqual(await load(), [1]); });\n"],
    ["ava taking the check out of the parameter", "import test from 'ava';\ntest('adds', ({ is }) => { is(add(1, 2), 3); });\n"],
    ["tape under its own name", "const tape = require('tape');\ntape('adds', function (assert) { assert.equal(add(1, 2), 3); assert.end(); });\n"],
    ["tap subtests", "import tap from 'tap';\ntap.test('adds', async (t) => { t.test('one', (inner) => { inner.equal(add(1, 0), 1); }); });\n"],
    ["tap checks on its import, with no test case", "const t = require('tap');\nt.equal(add(1, 2), 3);\n"],
    ["a typed parameter", "import test from 'ava';\ntest('adds', (t: ExecutionContext<Context>): void => { t.true(ok()); });\n"],
    ["a lone fail() behind a check", "import test from 'ava';\ntest('adds', (t) => { if (add(1, 2) !== 3) t.fail(); });\n"],
  ])("is not a placeholder: %s", (_name, text) => {
    expect(isPlaceholderSpec(text)).toEqual({ placeholder: false });
  });

  it.each([
    ["no assertion at all", "import test from 'ava';\ntest('adds', (t) => { add(1, 2); });\n", "contain zero assertions"],
    ["only bookkeeping calls", "import test from 'ava';\ntest('adds', (t) => { t.plan(0); t.log('x'); t.end(); });\n", "contain zero assertions"],
    ["only pass()", "import test from 'ava';\ntest('adds', (t) => { t.pass(); });\n", "tautological"],
    ["a check over a constant", "const tape = require('tape');\ntape('adds', (t) => { t.ok(true); });\n", "tautological"],
    ["a method on something that is not the callback's parameter", "it('adds', () => { db.is(user, admin); });\n", "contain zero assertions"],
    ["no test case and no check", "import test from 'ava';\nexport const x = 1;\n", "declares no test cases"],
  ])("is still a placeholder: %s", (_name, text, why) => {
    expect(isPlaceholderSpec(text).why).toContain(why);
  });

  it("builds the same number of patterns however many parameter names a file declares", () => {
    const file = (count: number): string => Array.from({ length: count }, (_, i) => `test('a${i}', (t${i}) => { t${i}.is(add(${i}), 1); });`).join("\n");
    const built = (text: string): number[] => {
      const scans = vi.spyOn(String.prototype, "matchAll");
      expect(isPlaceholderSpec(text).placeholder).toBe(false);
      const patterns = scans.mock.calls.map(([pattern]) => (pattern as RegExp).source.length);
      scans.mockRestore();
      return patterns;
    };
    expect(built(file(3000))).toEqual(built(file(2)));
  });

  it("counts a lone ava file as a suite through the command, with no M8-00", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-3667-cli-"));
    try {
      mkdirSync(join(dir, "src"));
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "p", type: "module", scripts: { test: "ava" }, devDependencies: { ava: "^6.0.0" } }));
      writeFileSync(join(dir, "src", "pay.js"), "export const add = (a, b) => a + b;\n");
      writeFileSync(join(dir, "src", "pay.test.js"), AVA);
      const run = spawnSync("node_modules/.bin/tsx", ["src/cli/mutation-scan.ts", dir, "--detect-only"], { cwd: ROOT, encoding: "utf8" });
      expect(run.status).toBe(0);
      expect(run.stdout).not.toContain("M8-00");
      expect(run.stderr).toContain("test suite detected");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

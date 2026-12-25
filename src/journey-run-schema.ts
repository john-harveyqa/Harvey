// M8 Journey Coverage — execution plan, admission and run-health artifact (GitLab #1159).
//
// The discovery child (#1163) freezes suite/project/test identities in JourneyInventoryV2. This
// schema binds an execution PLAN and a RUN artifact to those exact identities: every inventory
// suite, project and test closes on exactly one health row, whether or not anything was spawned.
// A row that could not be produced from evidence is `present-unrun` or `not-assessed` with the
// exact blocker and a falsifier; it is never a blank or a clean `passing`.
import { createHash } from "node:crypto";
import type { CommandExecutionReceipt } from "./producer-execution-receipt.js";
import type { PackageManager } from "./package-manager.js";
import {
  JOURNEY_ADAPTER_IDS,
  type JourneyAdapterId,
  type JourneyCommandId,
  type JourneyInventoryV2,
  type JourneyProjectId,
  type JourneySuiteId,
  type JourneyTestId,
} from "./journey-schema.js";
import type { WorkspaceId } from "./workspaces.js";

export const JOURNEY_HEALTH_STATES = ["passing", "failing", "flaky", "crashed", "timed-out", "present-unrun", "not-assessed"] as const;
export type JourneyHealthState = (typeof JOURNEY_HEALTH_STATES)[number];

export type JourneyTaskId = `journey-task:${string}`;

export interface JourneyRunReason {
  reasonCode: string;
  reason: string;
  /** Exits 0 when the blocker is gone; 127 when the check itself is unavailable. */
  falsifier: string;
}

export type JourneyOriginClassification = "loopback" | "private-network" | "public" | "unresolved";

export interface JourneyRunOrigin {
  /** Normalized `scheme://host[:port]`; null when the value lives only in an environment variable. */
  origin: string | null;
  classification: JourneyOriginClassification;
  source: { kind: "config" | "test-source" | "environment"; path?: string; pointer?: string; envName?: string };
  decision: "admitted" | "refused" | "pending";
  decisionReason: string;
}

export interface JourneyRunService {
  kind: "web-server" | "remote-driver";
  url?: string;
  port?: number;
  /** Repository-relative config path and JSON-pointer-ish field; the command text itself is never retained. */
  source: { path: string; pointer: string };
}

export interface JourneyRunRepetition {
  requested: number;
  mechanism: "repeat-each" | "unsupported" | "not-requested";
  applied: number;
  /** Present when the request could not be honoured by the framework. */
  falsifier?: string;
}

export interface JourneyRunShuffle {
  requested: boolean;
  mechanism: "sequence-shuffle" | "unsupported" | "not-requested";
  seed?: number;
  falsifier?: string;
}

export type JourneyReportExpectation =
  | { kind: "playwright-json"; parser: "implemented"; envName: string }
  | { kind: "vitest-json"; parser: "implemented"; envName?: undefined }
  | { kind: "cypress-harvey-reporter" | "webdriverio-harvey-reporter"; parser: "implemented"; envName: string }
  | { kind: "none"; parser: "not-implemented"; reason: string; falsifier: string };

export interface JourneyRunCommandSelection {
  candidateCommandIds: JourneyCommandId[];
  selectedCommandId: JourneyCommandId | null;
  rule: string;
  ciEvidenceCommandIds: JourneyCommandId[];
}

export interface JourneyRunTaskPlanV1 {
  id: JourneyTaskId;
  suiteIds: JourneySuiteId[];
  projectIds: JourneyProjectId[];
  testIds: JourneyTestId[];
  adapterId: JourneyAdapterId;
  workspaceId: WorkspaceId;
  /** Repository-relative POSIX directory the command runs in. */
  cwd: string;
  selection: JourneyRunCommandSelection;
  /** Exactly the inventory command, never re-tokenized from a script body. */
  declared: { bin: PackageManager; args: string[] } | null;
  /** Arguments Harvey adds, each group disclosed separately from the declared command. */
  harveyArgs: { safety: string[]; forwarding: "direct" | "double-dash"; observation: string[]; repetition: string[]; shuffle: string[] };
  argv: string[];
  requiredEnvNames: string[];
  browsers: string[];
  services: JourneyRunService[];
  origins: JourneyRunOrigin[];
  report: JourneyReportExpectation;
  repetition: JourneyRunRepetition;
  shuffle: JourneyRunShuffle;
  dependencies: { status: "installed" | "missing"; packages: { name: string; version: string | null; path: string }[]; checked: string[]; falsifier: string; readinessStageId: string };
  status: "planned" | "rejected";
  rejection?: JourneyRunReason & { inventedDefault?: { bin: string; args: string[] } };
}

export interface JourneyRunPlanV1 {
  schemaVersion: 1;
  kind: "harvey-journey-run-plan";
  inventorySha256: string;
  tasks: JourneyRunTaskPlanV1[];
  summary: { tasks: number; planned: number; rejected: number; suitesCovered: number; testsCovered: number };
}

export interface JourneyTaskAuthorization {
  suiteId: JourneySuiteId;
  effect: "local-browser-run";
  source: string;
  reason: string;
  falsifier: string;
}

export interface JourneyAdmittedOrigin {
  origin: string;
  classification: "non-production";
  source: string;
  reason: string;
  falsifier: string;
}

/** Operator-authored; names and reviewed effects only, never environment values. */
export interface JourneyRunAuthorizationV1 {
  schemaVersion: 1;
  inventorySha256: string;
  taskAuthorizations: JourneyTaskAuthorization[];
  admittedOrigins: JourneyAdmittedOrigin[];
  approvedEnvNames: string[];
  toolchainPath?: string;
  timeoutMs?: number;
}

export type JourneyRunAuthorizationStateV1 =
  | { status: "bound"; sha256: string; taskAuthorizations: number; admittedOrigins: number; approvedEnvNames: string[] }
  | { status: "absent"; reason: string; falsifier: string }
  | { status: "invalid"; problems: string[]; falsifier: string };

export interface JourneyRunLimitsV1 {
  timeoutMs: number;
  killGraceMs: number;
  outputRetainBytes: number;
  artifactByteBudget: number;
  artifactFileBudget: number;
  concurrency: 1;
}

export interface JourneyRunContainmentV1 {
  kind: "native-process-group";
  descendantOwnership: "unproven";
  networkEnforcement: "declared-origin-admission-only";
  sourceTree: "in-place";
  reason: string;
  falsifier: string;
}

export interface JourneyTaskAdmission {
  decision: "admitted" | "refused" | "rejected";
  reasonCode: string;
  reason: string;
  falsifier: string;
  authority: { source: string; reason: string; falsifier: string } | null;
}

export interface JourneyRunArtifactFile {
  /** Path relative to the task artifact directory when copied; the original absolute path otherwise, which for a file in Harvey's own output folder (GitLab #2497) no longer exists after the run, so its digest and size are what is kept. */
  path: string;
  bytes: number;
  sha256: string;
  copied: boolean;
}

export type JourneyClassificationEvidence = "machine-report" | "exit-code-only" | "framework-output" | "harvey-deadline" | "none";

export interface JourneyTaskExecution {
  receipt: CommandExecutionReceipt;
  state: "exited" | "signaled" | "timed-out" | "spawn-failed";
  exitCode: number | null;
  signal: string | null;
  startedAt: string;
  firstByteAt: string | null;
  endedAt: string;
  durationMs: number;
  fromFirstByteMs: number | null;
  termination: { reason: "deadline" | null; attempts: { at: string; signal: "SIGTERM" | "SIGKILL"; status: "signalled" | "gone" | "failed" }[] };
  logs: { stdout: string; stderr: string; stdoutTruncated: boolean; stderrTruncated: boolean };
  report: { status: "parsed" | "absent" | "unreadable" | "not-expected"; path: string | null; bytes: number | null; sha256: string | null; problem?: string };
  artifacts: { outputDirs: string[]; files: JourneyRunArtifactFile[]; truncated: boolean; totalBytes: number };
  classification: { evidence: JourneyClassificationEvidence; matched: string[] };
  /** The run's own execution order when the framework report lists tests as they ran (needed to read a shuffle). */
  order?: { source: "verbose-reporter-stdout"; tests: string[] } | { source: "unavailable"; tests: []; reason: string };
}

export interface JourneyRunTaskV1 extends JourneyRunTaskPlanV1 {
  admission: JourneyTaskAdmission;
  execution: JourneyTaskExecution | null;
  health: JourneyHealthState;
  healthReason: JourneyRunReason | null;
  /** GitLab #2497 (450-R1-1): the framework's raw output folder Harvey could not remove; it may hold unredacted test output. */
  rawOutputLeft?: { path: string; reason: string };
}

export interface JourneyHealthEvidence {
  denominator: number;
  passed: number;
  failed: number;
  timedOut: number;
  skipped: number;
  interrupted: number;
  mechanism: "single-run" | "repeat-each" | "retries" | "repeat-each+retries" | "none";
}

export interface JourneySuiteHealthV1 {
  id: JourneySuiteId;
  taskId: JourneyTaskId | null;
  health: JourneyHealthState;
  reason: JourneyRunReason | null;
  evidence: JourneyHealthEvidence;
}

export interface JourneyProjectHealthV1 {
  id: JourneyProjectId;
  suiteId: JourneySuiteId;
  taskId: JourneyTaskId | null;
  health: JourneyHealthState;
  reason: JourneyRunReason | null;
  evidence: JourneyHealthEvidence;
}

export interface JourneyTestHealthV1 {
  id: JourneyTestId;
  suiteId: JourneySuiteId;
  taskId: JourneyTaskId | null;
  health: JourneyHealthState;
  reason: JourneyRunReason | null;
  evidence: JourneyHealthEvidence;
  /** Framework-reported error excerpts, redacted and bounded. */
  diagnostics: string[];
  /** Present exactly on a parametrised test (GitLab #1918): each generated test the run bound to this row, per project. */
  generatedCases?: JourneyGeneratedCaseV1[];
}

export interface JourneyGeneratedCaseV1 {
  titlePath: string[];
  projectName: string;
  health: JourneyHealthState;
}

export interface JourneyReportOnlyTestV1 {
  taskId: JourneyTaskId;
  path: string;
  titlePath: string[];
  projectName: string;
  health: JourneyHealthState;
}

export interface JourneyRunConservationV1 {
  suites: { inventory: number; rows: number };
  projects: { inventory: number; rows: number };
  tests: { inventory: number; rows: number; bound: number; notObserved: number; reportOnly: number };
  ok: boolean;
  problems: string[];
}

export type JourneyHealthCounts = Record<JourneyHealthState, number>;

export interface JourneyRunArtifactV1 {
  schemaVersion: 1;
  kind: "harvey-journey-run";
  startedAt: string;
  endedAt: string;
  durationMs: number;
  controller: { node: string; platform: string; arch: string };
  target: { root: string; packageManager: PackageManager | null };
  inventory: { sha256: string; summary: JourneyInventoryV2["summary"] };
  authorization: JourneyRunAuthorizationStateV1;
  limits: JourneyRunLimitsV1;
  containment: JourneyRunContainmentV1;
  environment: { toolchainPath: string[]; passthroughNames: string[]; approvedNames: string[]; harveyNames: string[]; fixedNames: string[] };
  tasks: JourneyRunTaskV1[];
  suites: JourneySuiteHealthV1[];
  projects: JourneyProjectHealthV1[];
  tests: JourneyTestHealthV1[];
  reportOnlyTests: JourneyReportOnlyTestV1[];
  conservation: JourneyRunConservationV1;
  summary: { suites: JourneyHealthCounts; projects: JourneyHealthCounts; tests: JourneyHealthCounts; tasks: { planned: number; rejected: number; admitted: number; refused: number; executed: number } };
}

function digest(parts: readonly string[]): string {
  return createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 24);
}

export function journeyTaskId(workspaceId: WorkspaceId, adapterId: JourneyAdapterId, commandId: JourneyCommandId | null, suiteIds: readonly JourneySuiteId[]): JourneyTaskId {
  return `journey-task:${digest([workspaceId, adapterId, commandId ?? "", ...[...suiteIds].sort()])}`;
}

export function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function emptyHealthCounts(): JourneyHealthCounts {
  return { passing: 0, failing: 0, flaky: 0, crashed: 0, "timed-out": 0, "present-unrun": 0, "not-assessed": 0 };
}

export function emptyEvidence(): JourneyHealthEvidence {
  return { denominator: 0, passed: 0, failed: 0, timedOut: 0, skipped: 0, interrupted: 0, mechanism: "none" };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, allowed: readonly string[], required: readonly string[], at: string, problems: string[]): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(value)) if (!allowedSet.has(key)) problems.push(`${at}: unexpected field ${key}`);
  for (const key of required) if (!(key in value)) problems.push(`${at}: missing field ${key}`);
}

function checkReason(value: unknown, at: string, problems: string[]): void {
  if (!isObject(value)) { problems.push(`${at}: expected reason object`); return; }
  for (const key of ["reasonCode", "reason", "falsifier"]) {
    if (typeof value[key] !== "string" || (value[key] as string).trim() === "") problems.push(`${at}.${key}: expected non-empty string`);
  }
  if (typeof value.falsifier === "string" && value.falsifier.length < 12) problems.push(`${at}.falsifier: expected concrete falsifier`);
}

function checkEvidence(value: unknown, at: string, problems: string[]): void {
  if (!isObject(value)) { problems.push(`${at}: expected evidence object`); return; }
  exactKeys(value, ["denominator", "passed", "failed", "timedOut", "skipped", "interrupted", "mechanism"], ["denominator", "passed", "failed", "timedOut", "skipped", "interrupted", "mechanism"], at, problems);
  for (const key of ["denominator", "passed", "failed", "timedOut", "skipped", "interrupted"]) {
    if (!Number.isInteger(value[key]) || (value[key] as number) < 0) problems.push(`${at}.${key}: expected non-negative integer`);
  }
  if (!["single-run", "repeat-each", "retries", "repeat-each+retries", "none"].includes(String(value.mechanism))) problems.push(`${at}.mechanism: unsupported mechanism`);
  const parts = ["passed", "failed", "timedOut", "skipped", "interrupted"].reduce((sum, key) => sum + (Number.isInteger(value[key]) ? (value[key] as number) : 0), 0);
  if (Number.isInteger(value.denominator) && parts !== value.denominator) problems.push(`${at}.denominator: ${value.denominator} does not equal the sum of its parts (${parts})`);
}

function checkHealthRow(row: unknown, at: string, problems: string[], extra: readonly string[] = []): JourneyHealthState | undefined {
  if (!isObject(row)) { problems.push(`${at}: expected health row`); return undefined; }
  exactKeys(row, ["id", "taskId", "health", "reason", "evidence", ...extra], ["id", "taskId", "health", "reason", "evidence", ...extra], at, problems);
  if (typeof row.id !== "string") problems.push(`${at}.id: expected string`);
  if (row.taskId !== null && (typeof row.taskId !== "string" || !row.taskId.startsWith("journey-task:"))) problems.push(`${at}.taskId: expected task id or null`);
  if (!(JOURNEY_HEALTH_STATES as readonly string[]).includes(String(row.health))) problems.push(`${at}.health: unsupported health state`);
  if (row.reason !== null) checkReason(row.reason, `${at}.reason`, problems);
  if (["present-unrun", "not-assessed", "crashed", "timed-out"].includes(String(row.health)) && row.reason === null) problems.push(`${at}.reason: ${String(row.health)} rows require a reason and falsifier`);
  checkEvidence(row.evidence, `${at}.evidence`, problems);
  return (JOURNEY_HEALTH_STATES as readonly string[]).includes(String(row.health)) ? row.health as JourneyHealthState : undefined;
}

function checkCounts(value: unknown, at: string, expected: JourneyHealthCounts, problems: string[]): void {
  if (!isObject(value)) { problems.push(`${at}: expected health counts`); return; }
  exactKeys(value, JOURNEY_HEALTH_STATES, JOURNEY_HEALTH_STATES, at, problems);
  for (const state of JOURNEY_HEALTH_STATES) if (value[state] !== expected[state]) problems.push(`${at}.${state}: expected ${expected[state]}`);
}

function countHealth(states: readonly (JourneyHealthState | undefined)[]): JourneyHealthCounts {
  const counts = emptyHealthCounts();
  for (const state of states) if (state) counts[state] += 1;
  return counts;
}

/**
 * Validate the run artifact against the inventory it claims to execute. The inventory is the
 * identity authority: every suite/project/test id must close on exactly one health row, and the
 * conservation and summary blocks must be arithmetic over the rows, not restated claims.
 */
export function validateJourneyRunArtifactV1(value: unknown, inventory: JourneyInventoryV2): string[] {
  const problems: string[] = [];
  if (!isObject(value)) return ["artifact: expected object"];
  const keys = ["schemaVersion", "kind", "startedAt", "endedAt", "durationMs", "controller", "target", "inventory", "authorization", "limits", "containment", "environment", "tasks", "suites", "projects", "tests", "reportOnlyTests", "conservation", "summary"];
  exactKeys(value, keys, keys, "artifact", problems);
  if (value.schemaVersion !== 1) problems.push("artifact.schemaVersion: expected 1");
  if (value.kind !== "harvey-journey-run") problems.push("artifact.kind: expected harvey-journey-run");
  for (const key of ["startedAt", "endedAt"]) if (typeof value[key] !== "string" || Number.isNaN(Date.parse(value[key] as string))) problems.push(`artifact.${key}: expected ISO timestamp`);
  if (!Number.isFinite(value.durationMs) || (value.durationMs as number) < 0) problems.push("artifact.durationMs: expected non-negative number");
  if (!isObject(value.inventory) || value.inventory.sha256 !== undefined && !/^[a-f0-9]{64}$/.test(String(value.inventory.sha256))) problems.push("artifact.inventory.sha256: expected sha256");
  if (isObject(value.inventory) && JSON.stringify(value.inventory.summary) !== JSON.stringify(inventory.summary)) problems.push("artifact.inventory.summary: does not match the bound inventory");
  if (!isObject(value.authorization) || !["bound", "absent", "invalid"].includes(String(value.authorization.status))) problems.push("artifact.authorization.status: expected bound, absent or invalid");
  if (!isObject(value.containment) || value.containment.kind !== "native-process-group" || value.containment.descendantOwnership !== "unproven" || value.containment.sourceTree !== "in-place" || value.containment.networkEnforcement !== "declared-origin-admission-only") problems.push("artifact.containment: native process-group containment must disclose unproven descendants, in-place source tree and admission-only network enforcement");
  if (isObject(value.containment) && (typeof value.containment.falsifier !== "string" || value.containment.falsifier.length < 12)) problems.push("artifact.containment.falsifier: expected concrete falsifier");
  if (!isObject(value.limits) || value.limits.concurrency !== 1 || !Number.isInteger(value.limits.timeoutMs) || (value.limits.timeoutMs as number) < 1) problems.push("artifact.limits: expected concurrency 1 and a positive timeout");

  const tasks = Array.isArray(value.tasks) ? value.tasks.filter(isObject) : [];
  if (!Array.isArray(value.tasks)) problems.push("artifact.tasks: expected array");
  const taskIds = new Set<string>();
  const taskStats = { planned: 0, rejected: 0, admitted: 0, refused: 0, executed: 0 };
  tasks.forEach((task, index) => {
    const at = `artifact.tasks[${index}]`;
    if (typeof task.id !== "string" || !task.id.startsWith("journey-task:")) problems.push(`${at}.id: expected task id`);
    else if (taskIds.has(task.id)) problems.push(`${at}.id: duplicate task id`);
    else taskIds.add(task.id);
    if (!(JOURNEY_ADAPTER_IDS as readonly string[]).includes(String(task.adapterId))) problems.push(`${at}.adapterId: unsupported adapter`);
    if (!Array.isArray(task.argv) || !task.argv.every((arg) => typeof arg === "string" && arg.length > 0 && !/[\n\r\0]/.test(arg))) problems.push(`${at}.argv: expected safe token array`);
    if (task.status === "planned") taskStats.planned += 1;
    else if (task.status === "rejected") { taskStats.rejected += 1; checkReason(task.rejection, `${at}.rejection`, problems); }
    else problems.push(`${at}.status: expected planned or rejected`);
    if (!isObject(task.admission) || !["admitted", "refused", "rejected"].includes(String(task.admission.decision))) problems.push(`${at}.admission.decision: expected admitted, refused or rejected`);
    else {
      if (task.admission.decision === "admitted") taskStats.admitted += 1;
      if (task.admission.decision === "refused") taskStats.refused += 1;
      if (task.admission.decision !== "admitted") checkReason(task.admission, `${at}.admission`, problems);
      if (task.admission.decision === "admitted" && task.status !== "planned") problems.push(`${at}.admission: a rejected plan cannot be admitted`);
      if (task.admission.decision !== "admitted" && task.execution !== null) problems.push(`${at}.execution: a refused or rejected task must not carry execution evidence`);
    }
    if (task.execution !== null) {
      taskStats.executed += 1;
      if (!isObject(task.execution) || !isObject(task.execution.receipt) || !isObject(task.execution.report) || !isObject(task.execution.artifacts)) problems.push(`${at}.execution: expected receipt, report and artifacts`);
    }
    if (!(JOURNEY_HEALTH_STATES as readonly string[]).includes(String(task.health))) problems.push(`${at}.health: unsupported health state`);
    if (task.health === "passing" && task.execution === null) problems.push(`${at}.health: passing requires execution evidence`);
    if (task.healthReason !== null) checkReason(task.healthReason, `${at}.healthReason`, problems);
    if (task.rawOutputLeft !== undefined && !(isObject(task.rawOutputLeft) && typeof task.rawOutputLeft.path === "string" && typeof task.rawOutputLeft.reason === "string" && task.rawOutputLeft.reason.length > 0)) problems.push(`${at}.rawOutputLeft: expected the folder's path and a reason`);
    for (const key of ["suiteIds", "projectIds", "testIds"] as const) {
      const ids = Array.isArray(task[key]) ? task[key] as unknown[] : [];
      if (!Array.isArray(task[key])) problems.push(`${at}.${key}: expected array`);
      const population = key === "suiteIds" ? inventory.suites : key === "projectIds" ? inventory.projects : inventory.tests;
      const known = new Set<string>(population.map((row) => row.id));
      for (const id of ids) if (!known.has(String(id))) problems.push(`${at}.${key}: unknown ${String(id)}`);
    }
    const origins = Array.isArray(task.origins) ? task.origins.filter(isObject) : [];
    for (const origin of origins) {
      if (!["loopback", "private-network", "public", "unresolved"].includes(String(origin.classification))) problems.push(`${at}.origins: unsupported classification`);
      if (!["admitted", "refused", "pending"].includes(String(origin.decision))) problems.push(`${at}.origins: unsupported decision`);
      if (origin.decision === "pending" && isObject(task.admission) && task.admission.decision === "admitted") problems.push(`${at}.origins: an admitted task cannot leave an origin pending`);
      if (origin.decision === "refused" && isObject(task.admission) && task.admission.decision === "admitted") problems.push(`${at}.origins: an admitted task cannot carry a refused origin`);
    }
  });

  const closure = <T extends { id: string }>(rows: unknown, population: readonly T[], at: string, extraOf: (id: unknown) => readonly string[] = () => []): JourneyHealthState[] => {
    if (!Array.isArray(rows)) { problems.push(`${at}: expected array`); return []; }
    const states: JourneyHealthState[] = [];
    const seen = new Set<string>();
    rows.forEach((row, index) => {
      const state = checkHealthRow(row, `${at}[${index}]`, problems, extraOf(isObject(row) ? row.id : undefined));
      if (state) states.push(state);
      if (isObject(row) && typeof row.id === "string") {
        if (seen.has(row.id)) problems.push(`${at}[${index}].id: duplicate ${row.id}`);
        seen.add(row.id);
        if (row.taskId !== null && !taskIds.has(String(row.taskId))) problems.push(`${at}[${index}].taskId: unknown task`);
      }
    });
    const expected = population.map((row) => row.id).sort();
    const actual = [...seen].sort();
    if (JSON.stringify(expected) !== JSON.stringify(actual)) problems.push(`${at}: rows do not close exactly once over the inventory ids (${expected.length} expected, ${actual.length} distinct)`);
    return states;
  };
  const suiteStates = closure(value.suites, inventory.suites, "artifact.suites");
  const projectStates = closure(value.projects, inventory.projects, "artifact.projects", () => ["suiteId"]);
  // A parametrised test carries the generated tests bound to it; a literal test has none to carry.
  const parametrised = new Set<unknown>(inventory.tests.filter((row) => row.parametrised !== undefined).map((row) => row.id));
  const testStates = closure(value.tests, inventory.tests, "artifact.tests", (id) => ["suiteId", "diagnostics", ...(parametrised.has(id) ? ["generatedCases"] : [])]);
  const tests = Array.isArray(value.tests) ? value.tests.filter(isObject) : [];
  for (const [index, row] of tests.entries()) {
    if (!Array.isArray(row.diagnostics) || !row.diagnostics.every((entry) => typeof entry === "string")) problems.push(`artifact.tests[${index}].diagnostics: expected string array`);
    if (!parametrised.has(row.id) || !("generatedCases" in row)) continue;
    const at = `artifact.tests[${index}].generatedCases`;
    const cases = Array.isArray(row.generatedCases) ? row.generatedCases : [];
    if (!Array.isArray(row.generatedCases)) problems.push(`${at}: expected array`);
    for (const [caseIndex, entry] of cases.entries()) {
      if (!isObject(entry)) { problems.push(`${at}[${caseIndex}]: expected object`); continue; }
      exactKeys(entry, ["titlePath", "projectName", "health"], ["titlePath", "projectName", "health"], `${at}[${caseIndex}]`, problems);
      if (!Array.isArray(entry.titlePath) || entry.titlePath.length === 0 || !entry.titlePath.every((title) => typeof title === "string")) problems.push(`${at}[${caseIndex}].titlePath: expected non-empty string array`);
      if (typeof entry.projectName !== "string") problems.push(`${at}[${caseIndex}].projectName: expected string`);
      if (!(JOURNEY_HEALTH_STATES as readonly string[]).includes(String(entry.health))) problems.push(`${at}[${caseIndex}].health: unsupported health state`);
    }
    // The row's verdict is the worst of its generated tests, so a verdict no generated test holds was not read from them.
    if ((row.health === "passing" || row.health === "failing" || row.health === "flaky") && !cases.some((entry) => isObject(entry) && entry.health === row.health)) problems.push(`${at}: a ${String(row.health)} parametrised test requires a generated test in that state`);
  }

  const reportOnly = Array.isArray(value.reportOnlyTests) ? value.reportOnlyTests.filter(isObject) : [];
  if (!Array.isArray(value.reportOnlyTests)) problems.push("artifact.reportOnlyTests: expected array");
  for (const [index, row] of reportOnly.entries()) {
    if (!taskIds.has(String(row.taskId))) problems.push(`artifact.reportOnlyTests[${index}].taskId: unknown task`);
    if (typeof row.path !== "string" || !Array.isArray(row.titlePath) || typeof row.projectName !== "string") problems.push(`artifact.reportOnlyTests[${index}]: expected path, titlePath and projectName`);
  }

  if (!isObject(value.conservation)) problems.push("artifact.conservation: expected object");
  else {
    const c = value.conservation;
    const notObserved = tests.filter((row) => isObject(row.reason) && row.reason.reasonCode === "not-observed").length;
    const bound = tests.filter((row) => row.taskId !== null && !(isObject(row.reason) && row.reason.reasonCode === "not-observed") && row.health !== "not-assessed" && row.health !== "present-unrun" && row.health !== "crashed" && row.health !== "timed-out").length;
    const expected = {
      suites: { inventory: inventory.suites.length, rows: Array.isArray(value.suites) ? value.suites.length : 0 },
      projects: { inventory: inventory.projects.length, rows: Array.isArray(value.projects) ? value.projects.length : 0 },
      tests: { inventory: inventory.tests.length, rows: tests.length, bound, notObserved, reportOnly: reportOnly.length },
    };
    for (const key of ["suites", "projects", "tests"] as const) {
      if (JSON.stringify(c[key]) !== JSON.stringify(expected[key])) problems.push(`artifact.conservation.${key}: expected ${JSON.stringify(expected[key])}`);
    }
    const problemsExpected = problems.filter((entry) => entry.includes("do not close exactly once"));
    if (c.ok !== (problemsExpected.length === 0)) problems.push(`artifact.conservation.ok: expected ${problemsExpected.length === 0}`);
    if (!Array.isArray(c.problems)) problems.push("artifact.conservation.problems: expected array");
  }

  if (!isObject(value.summary)) problems.push("artifact.summary: expected object");
  else {
    exactKeys(value.summary, ["suites", "projects", "tests", "tasks"], ["suites", "projects", "tests", "tasks"], "artifact.summary", problems);
    checkCounts(value.summary.suites, "artifact.summary.suites", countHealth(suiteStates), problems);
    checkCounts(value.summary.projects, "artifact.summary.projects", countHealth(projectStates), problems);
    checkCounts(value.summary.tests, "artifact.summary.tests", countHealth(testStates), problems);
    if (JSON.stringify(value.summary.tasks) !== JSON.stringify(taskStats)) problems.push(`artifact.summary.tasks: expected ${JSON.stringify(taskStats)}`);
  }
  return problems;
}

export function serializeJourneyRunArtifactV1(artifact: JourneyRunArtifactV1, inventory: JourneyInventoryV2): string {
  const problems = validateJourneyRunArtifactV1(artifact, inventory);
  if (problems.length > 0) throw new Error(`JourneyRunArtifactV1 is invalid:\n${problems.join("\n")}`);
  return `${JSON.stringify(artifact, null, 2)}\n`;
}

/** Strict operator-file parser. Values are never read here; only names and reviewed effects. */
export function parseJourneyRunAuthorizationV1(value: unknown): { ok: true; authorization: JourneyRunAuthorizationV1 } | { ok: false; problems: string[] } {
  const problems: string[] = [];
  if (!isObject(value)) return { ok: false, problems: ["authorization: expected object"] };
  exactKeys(value, ["schemaVersion", "inventorySha256", "taskAuthorizations", "admittedOrigins", "approvedEnvNames", "toolchainPath", "timeoutMs"], ["schemaVersion", "inventorySha256", "taskAuthorizations", "admittedOrigins", "approvedEnvNames"], "authorization", problems);
  if (value.schemaVersion !== 1) problems.push("authorization.schemaVersion: expected 1");
  if (typeof value.inventorySha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.inventorySha256)) problems.push("authorization.inventorySha256: expected sha256 of the exact inventory bytes");
  if (!Array.isArray(value.taskAuthorizations)) problems.push("authorization.taskAuthorizations: expected array");
  else {
    const seen = new Set<string>();
    value.taskAuthorizations.forEach((row, index) => {
      const at = `authorization.taskAuthorizations[${index}]`;
      if (!isObject(row)) { problems.push(`${at}: expected object`); return; }
      exactKeys(row, ["suiteId", "effect", "source", "reason", "falsifier"], ["suiteId", "effect", "source", "reason", "falsifier"], at, problems);
      if (typeof row.suiteId !== "string" || !row.suiteId.startsWith("journey-suite:")) problems.push(`${at}.suiteId: expected journey-suite id`);
      else if (seen.has(row.suiteId)) problems.push(`${at}.suiteId: duplicate authorization`);
      else seen.add(row.suiteId);
      if (row.effect !== "local-browser-run") problems.push(`${at}.effect: expected local-browser-run`);
      for (const key of ["source", "reason", "falsifier"]) if (typeof row[key] !== "string" || (row[key] as string).trim() === "") problems.push(`${at}.${key}: expected non-empty string`);
    });
  }
  if (!Array.isArray(value.admittedOrigins)) problems.push("authorization.admittedOrigins: expected array");
  else value.admittedOrigins.forEach((row, index) => {
    const at = `authorization.admittedOrigins[${index}]`;
    if (!isObject(row)) { problems.push(`${at}: expected object`); return; }
    exactKeys(row, ["origin", "classification", "source", "reason", "falsifier"], ["origin", "classification", "source", "reason", "falsifier"], at, problems);
    const normalized = typeof row.origin === "string" ? normalizeOrigin(row.origin) : null;
    if (!normalized) problems.push(`${at}.origin: expected an absolute http(s) origin`);
    else if (normalized.origin !== row.origin) problems.push(`${at}.origin: expected the normalized origin ${normalized.origin}`);
    else if (normalized.classification === "loopback") problems.push(`${at}.origin: loopback origins are admitted by default and must not be listed`);
    if (row.classification !== "non-production") problems.push(`${at}.classification: expected the explicit non-production review`);
    for (const key of ["source", "reason", "falsifier"]) if (typeof row[key] !== "string" || (row[key] as string).trim() === "") problems.push(`${at}.${key}: expected non-empty string`);
  });
  if (!Array.isArray(value.approvedEnvNames) || !value.approvedEnvNames.every((name) => typeof name === "string")) problems.push("authorization.approvedEnvNames: expected string array");
  if (value.toolchainPath !== undefined && (typeof value.toolchainPath !== "string" || value.toolchainPath.trim() === "")) problems.push("authorization.toolchainPath: expected non-empty string");
  if (value.timeoutMs !== undefined && (!Number.isSafeInteger(value.timeoutMs) || (value.timeoutMs as number) < 1 || (value.timeoutMs as number) > 3_600_000)) problems.push("authorization.timeoutMs: expected 1..3600000");
  if (problems.length > 0) return { ok: false, problems };
  return { ok: true, authorization: value as unknown as JourneyRunAuthorizationV1 };
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1", "0.0.0.0", "[::]"]);

/**
 * Classify an absolute URL by its host. Anything that is not loopback is treated as production-class
 * or otherwise unauthorized until an operator admits it explicitly; private ranges are named so the
 * refusal reads correctly for a staging host.
 */
export function normalizeOrigin(value: string): { origin: string; classification: Exclude<JourneyOriginClassification, "unresolved"> } | null {
  if (typeof value !== "string" || /[\s\0]/.test(value) || value.includes("${")) return null;
  let url: URL;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== "http:" && url.protocol !== "https:" && url.protocol !== "ws:" && url.protocol !== "wss:") return null;
  const host = url.hostname.toLowerCase();
  if (LOOPBACK_HOSTS.has(host) || host.endsWith(".localhost") || /^127\.\d+\.\d+\.\d+$/.test(host)) return { origin: url.origin, classification: "loopback" };
  if (/^10\.\d+\.\d+\.\d+$/.test(host) || /^192\.168\.\d+\.\d+$/.test(host) || /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(host) || /\.(local|internal|test|lan|home\.arpa)$/.test(host) || host.startsWith("[fd") || host.startsWith("[fe80")) {
    return { origin: url.origin, classification: "private-network" };
  }
  return { origin: url.origin, classification: "public" };
}

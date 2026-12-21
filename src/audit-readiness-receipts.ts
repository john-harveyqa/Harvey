import { createHash } from "node:crypto";
import { delimiter, isAbsolute, relative, sep } from "node:path";
import { constants as osConstants } from "node:os";
import { serializeReadinessPlanV1, validateReadinessPlanV1, type ReadinessPlanV1, type ReadinessStageV1, type ReadinessWorkspaceV1 } from "./audit-readiness.js";
import { type ReadinessAuthorityReceipt, type ReadinessPlanBindingV1, type ReadinessSpawnRequest, type ReadinessStageAdmission } from "./audit-readiness-authority.js";
import { type DisposableCleanupReceipt, type SourceSentinelV1 } from "./disposable-target.js";
import { SecretRegistry, type SecretExcerptContext } from "./secret-argv.js";
import type { ReadinessProcessContainment } from "./bounded-process.js";
import { DAEMON_CLOCK_OFFSET_BOUND_MS, daemonClockEvidence, observerTimes, type DaemonClockEvidence } from "./audit-readiness-clock.js";
import { READINESS_DISK_FULL_BYTES, READINESS_DISK_LIMIT_BYTES, readinessDiskCapBytes, readinessDiskReadingProblem, type ReadinessDiskReading } from "./readiness-disk-limit.js";

type StageId = ReadinessStageV1["id"];
type Admitted = Extract<ReadinessStageAdmission, { status: "admitted" }>;
type Provenance = ReadinessStageV1["provenance"];

/** Structural input boundary shared with the bounded runner; no argv, environment, or raw error objects. */
export interface ReadinessProcessEvidenceV1 {
  state: "exited" | "timed-out" | "aborted" | "spawn-error" | "io-error" | "observer-error" | "redaction-error" | "descendant-cleanup" | "termination-unconfirmed" | "unsupported-platform" | "containment-unavailable";
  containment: ReadinessProcessContainment;
  succeeded: boolean;
  pid: number | null;
  queuedAt: string;
  startedAt: string;
  spawnedAt: string | null;
  firstByteAt: string | null;
  endedAt: string;
  queueDurationMs: number;
  durationMs: number;
  fromFirstByteMs: number | null;
  exit: { at: string; code: number | null; signal: NodeJS.Signals | null } | null;
  close: { at: string; code: number | null; signal: NodeJS.Signals | null } | null;
  errors: { phase: "spawn" | "stdout" | "stderr" | "observer" | "redaction" | "termination"; code: string }[];
  termination: {
    reason: "timeout" | "abort" | "process-error" | "io-error" | "observer-error" | "descendants" | null;
    attempts: { at: string; signal: "SIGTERM" | "SIGKILL"; status: "sent" | "absent" | "failed"; code: string | null }[];
    tree: "not-started" | "absent" | "unconfirmed";
    stdioForcedClosed: boolean;
  };
  stdout: ReadinessStreamEvidenceV1;
  stderr: ReadinessStreamEvidenceV1;
}

interface ReadinessStreamEvidenceV1 {
  bytes: number;
  sha256: string;
  head: string;
  tail: string;
  headBytes: number;
  tailBytes: number;
  omittedBytes: number;
  truncated: boolean;
  redactionTruncated: boolean;
  complete: boolean;
}

export interface ReadinessProcessLimitsV1 {
  timeoutMs: number;
  killGraceMs: number;
  closeGraceMs: number;
  headBytes: number;
  tailBytes: number;
}

interface ReadinessDiagnosticV1 {
  reasonCode: string;
  reason: string;
  provenance: string[];
  falsifier: string;
}

interface ReadinessToolchainV1 {
  executable: string;
  searchPath: string[];
  controller: { node: string; platform: string; arch: string };
  requestedVersion: string | null;
  observedVersion: { status: "observed"; version: string; provenance: string }
    | ({ status: "not-assessed" } & ReadinessDiagnosticV1);
}

interface ReadinessStageReceiptBaseV1 {
  schemaVersion: 1;
  stageId: StageId;
  kind: ReadinessStageV1["kind"];
  workspaceId: ReadinessStageV1["workspaceId"];
  prerequisiteStageIds: StageId[];
  requiredEnvNames: string[];
  environment: { approvedNames: string[]; presentNames: string[] };
  provenance: Provenance;
  authority: ReadinessAuthorityReceipt | null;
  command: { bin: string; args: string[]; plannedCwd: string; actualCwd: string | null; source: { kind: string; path: string; pointer?: string } } | null;
  toolchain: ReadinessToolchainV1 | null;
}

type ProcessExecution = { kind: "process"; limits: ReadinessProcessLimitsV1; process: ReadinessProcessEvidenceV1 };
type LifecycleExecution = { kind: "install-lifecycle"; fulfilledByStageId: StageId; startedAt: string; endedAt: string; durationMs: number };

export type StageReceiptV1 =
  | (ReadinessStageReceiptBaseV1 & { status: "passed"; execution: ProcessExecution | LifecycleExecution })
  | (ReadinessStageReceiptBaseV1 & { status: "failed"; execution: ProcessExecution | { kind: "unverified"; assessedAt: string }; diagnostic: ReadinessDiagnosticV1 })
  | (ReadinessStageReceiptBaseV1 & { status: "not-assessed"; execution: { kind: "not-run"; assessedAt: string }; diagnostic: ReadinessDiagnosticV1; blockedByStageIds: StageId[] });

export interface ReadinessExecutionV1 {
  schemaVersion: 1;
  kind: "harvey-audit-readiness-execution";
  planSha256: string;
  source: SourceSentinelV1;
  status: "passed" | "failed" | "not-assessed";
  stages: StageReceiptV1[];
  cleanup: DisposableCleanupReceipt;
  /**
   * Committed source links the disposable copy left out because they resolve to nothing (GitLab #1439), each with its
   * own reason. Absent when there is none, so a receipt from a tree without one is unchanged.
   */
  copyOmissions?: ReadinessCopyOmissionV1[];
  /**
   * The install stage's dependency fetch before containment (GitLab#3155): what was fetched, from where, verified how,
   * and why the install did or did not run. Absent when no install was admitted, and in receipts from producers before it.
   */
  dependencyPrefetch?: ReadinessDependencyPrefetchV1;
}

/** The stage container's platform, which decides which optional per-platform packages npm installs. */
export interface ReadinessStagePlatform {
  os: string;
  /** Node's `process.arch` name; null when the image's architecture has no known Node name, so no cpu filter is applied. */
  cpu: string | null;
}

/** Written by src/readiness-dependency-prefetch.ts (GitLab#3155); validated here with the receipts it sits beside. */
export interface ReadinessDependencyPrefetchV1 {
  stageId: string;
  manager: string;
  status: "passed" | "failed" | "not-assessed";
  reasonCode: string;
  reason: string;
  falsifier: string;
  lockfile: string | null;
  registryHost: string | null;
  platform: ReadinessStagePlatform;
  /** entries = planned + duplicates + otherPlatform + local: every lockfile package entry is one of the four. */
  packages: { entries: number; planned: number; duplicates: number; otherPlatform: number; local: number; verified: number };
  bytes: number;
  startedAt: string;
  endedAt: string;
  durationMs: number;
}

/** One source link the disposable copy left out; every readiness stage ran without it. */
interface ReadinessCopyOmissionV1 {
  path: string;
  reasonCode: "unresolvable-source-link";
  reason: string;
  falsifier: string;
}

type StageExpectationBase = Pick<ReadinessStageV1, "id" | "kind" | "workspaceId" | "prerequisiteStageIds" | "requiredEnvNames" | "safety" | "provenance"> & {
  /** Hash of retained execution configuration before redaction, excluding display prose. */
  configurationSha256: string;
};

/** Redacted evidence expectations, never an executable plan or an admission capability. */
export type ReadinessStageExpectationV1 = StageExpectationBase & (
  | { assessment: "planned"; command: NonNullable<StageReceiptV1["command"]> & { actualCwd: null } }
  | Pick<Extract<ReadinessStageV1, { assessment: "implicit" }>, "assessment" | "fulfilledByStageId" | "reason" | "falsifier">
  | Pick<Extract<ReadinessStageV1, { assessment: "absent" }>, "assessment" | "reasonCode" | "reason" | "falsifier">
  | Pick<Extract<ReadinessStageV1, { assessment: "not-assessed" }>, "assessment" | "reasonCode" | "reason" | "falsifier">
);

export interface ReadinessValidationProjectionV1 {
  originalPlanSha256: string;
  environment: { approvedNames: string[]; presentNames: string[] };
  /** Names/provenance are redacted; V1 identities and their paths are retained or export is withheld. */
  workspaces: ReadinessWorkspaceV1[];
  stages: ReadinessStageExpectationV1[];
  workspaceObservations: ReadinessPlanV1["workspaceInventory"]["observations"];
  applicationWorkspaceIds: ReadinessPlanV1["workspaceInventory"]["applicationWorkspaceIds"];
}

export interface ReadinessReceiptContext {
  /** Connect to B1 before admission; values live only in a private per-run registry. */
  readonly registerSecret: (value: string) => void;
  /** Connect directly to the bounded runner, before it retains stdout/stderr/error text. */
  readonly redact: (text: string, context?: SecretExcerptContext & { stream?: "stdout" | "stderr" | "error" }) => string;
}

interface ReceiptState {
  plan: ReadinessPlanV1;
  planSha256: string;
  registry: SecretRegistry;
  approvedNames: string[];
  presentNames: Set<string>;
  prepared: WeakMap<ReadinessSpawnRequest, StageId>;
}

const states = new WeakMap<ReadinessReceiptContext, ReceiptState>();
const SHA256 = /^[a-f0-9]{64}$/;
const EMPTY_SHA256 = createHash("sha256").digest("hex");
const PROCESS_STATES = ["exited", "timed-out", "aborted", "spawn-error", "io-error", "observer-error", "redaction-error", "descendant-cleanup", "termination-unconfirmed", "unsupported-platform", "containment-unavailable"];

function invalid(part: string): never { throw new Error(`Invalid readiness execution evidence: ${part}.`); }
function object(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("object shape");
  const row = value as Record<string, unknown>;
  if (required.some((key) => !Object.hasOwn(row, key)) || Object.keys(row).some((key) => !required.includes(key) && !optional.includes(key))) invalid("object fields");
  return row;
}
function text(value: unknown): asserts value is string { if (typeof value !== "string" || value.trim() === "" || value.includes("\0")) invalid("text"); }
function integer(value: unknown, minimum = 0): asserts value is number { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) invalid("integer"); }
function duration(value: unknown): asserts value is number { if (typeof value !== "number" || !Number.isFinite(value) || value < 0) invalid("duration"); }
function instant(value: unknown): asserts value is string { if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) invalid("timestamp"); }
function flag(value: unknown): asserts value is boolean { if (typeof value !== "boolean") invalid("boolean"); }
function strings(value: unknown): asserts value is string[] {
  if (!Array.isArray(value)) invalid("text list");
  for (const item of value) text(item);
}
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, "en")).map(([key, nested]) => [key, canonical(nested)]));
  return value;
}
function equal(a: unknown, b: unknown): boolean { return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b)); }
function immutable<T>(value: T): T {
  if (value && typeof value === "object") {
    for (const nested of Object.values(value)) immutable(nested);
    Object.freeze(value);
  }
  return value;
}
function stateOf(context: ReadinessReceiptContext): ReceiptState {
  const state = states.get(context);
  if (!state) invalid("unknown receipt context");
  return state;
}
function stageOf(state: ReceiptState, stageId: StageId): ReadinessStageV1 {
  const stage = state.plan.stages.find((row) => row.id === stageId);
  if (!stage) invalid("unplanned stage identity");
  return stage;
}

function assertPublicIdentities(state: ReceiptState, additional: readonly string[] = []): void {
  const { plan } = state;
  const identities = [
    ...additional,
    ...state.approvedNames, ...state.presentNames,
    plan.workspaceInventory.repoRootId,
    ...plan.workspaceInventory.packages.flatMap((workspace) => [workspace.id, workspace.dir, workspace.manifestPath]),
    ...plan.workspaceInventory.applicationWorkspaceIds,
    ...plan.workspaceInventory.observations.flatMap((observation) => [
      observation.kind, ...("path" in observation ? [observation.path] : []),
      ...("glob" in observation ? [observation.glob, observation.sourcePath] : []),
      ...(observation.kind === "excluded" ? [observation.reason] : []),
    ]),
    ...plan.workspaces.flatMap((workspace) => [workspace.id, workspace.dir, workspace.manifestPath, workspace.installStageId, ...workspace.stageIds]),
    ...plan.stages.flatMap((stage) => [stage.id, stage.workspaceId, ...stage.prerequisiteStageIds, ...stage.requiredEnvNames, ...(stage.assessment === "implicit" ? [stage.fulfilledByStageId] : [])]),
  ];
  // V1 embeds source-controlled paths in identities. Redaction would break their binding;
  // even short-value collisions must fail closed instead of exempting the identity text.
  if (identities.some((value) => state.registry.redact(value) !== value)) invalid("producer-known value in identity");
}

/** The context itself is safe to stringify: no plan text, approved value, or environment is enumerable. */
export function createReadinessReceiptContext(planInput: unknown, options: {
  approvedEnvNames: readonly string[];
  environment: Readonly<Record<string, string | undefined>>;
}): ReadinessReceiptContext {
  const plan = immutable(validateReadinessPlanV1(structuredClone(planInput)));
  const approvedNames = [...new Set(options.approvedEnvNames)].sort();
  if (approvedNames.some((name) => !/^[A-Z][A-Z0-9_]*$/.test(name))) invalid("approved environment names");
  const registry = new SecretRegistry({ includeShortValues: true });
  const presentNames = new Set<string>();
  for (const name of approvedNames) {
    const value = Object.hasOwn(options.environment, name) ? options.environment[name] : undefined;
    if (value === undefined || value === "") continue;
    if (typeof value !== "string" || value.includes("\0")) invalid("approved environment value");
    registry.register(value);
    presentNames.add(name);
  }
  const context: ReadinessReceiptContext = Object.freeze({
    registerSecret: (value: string) => { registry.register(value); },
    redact: (value: string, excerpt?: SecretExcerptContext) => registry.redact(value, excerpt ?? "whole"),
  });
  states.set(context, { plan, planSha256: createHash("sha256").update(serializeReadinessPlanV1(plan)).digest("hex"), registry, approvedNames, presentNames, prepared: new WeakMap() });
  return context;
}

/** Call immediately before run(request, ...); request.env is deliberately non-enumerable in B1. */
export function prepareReadinessSpawn(context: ReadinessReceiptContext, admission: Admitted): ReadinessSpawnRequest {
  const state = stateOf(context);
  const stage = stageOf(state, admission.stageId);
  if (admission.status !== "admitted" || admission.authority.stageId !== stage.id || admission.authority.decision !== "allowed"
    || !equal([...admission.authority.approvedEnvNames].sort(), state.approvedNames) || stage.assessment !== "planned") invalid("admission");
  const request = admission.request;
  if (request.shell !== false || request.bin !== stage.command.bin || !equal(request.args, stage.command.args)
    || !isAbsolute(request.cwd) || !Object.isFrozen(request) || !Object.isFrozen(request.env)) invalid("spawn request binding");
  for (const name of admission.authority.approvedEnvNames) {
    const value = Object.hasOwn(request.env, name) ? request.env[name] : undefined;
    if (value !== undefined && value !== "") { state.registry.register(value); state.presentNames.add(name); }
  }
  state.registry.assertArgvClean("readiness execution", [request.bin, ...request.args]);
  state.prepared.set(request, stage.id);
  return request;
}

function safeProvenance(state: ReceiptState, provenance: Provenance): Provenance {
  return provenance.map((row) => ({
    kind: row.kind, path: state.registry.redact(row.path), detail: state.registry.redact(row.detail),
    ...(row.pointer === undefined ? {} : { pointer: state.registry.redact(row.pointer) }),
    ...(row.rawScript === undefined ? {} : { rawScript: state.registry.redact(row.rawScript) }),
  }));
}
function safeAuthority(state: ReceiptState, input: ReadinessAuthorityReceipt | null): ReadinessAuthorityReceipt | null {
  if (input === null) return null;
  validateAuthority(input);
  assertPublicIdentities(state, [input.stageId, ...input.requiredEnvNames, ...input.approvedEnvNames]);
  return {
    stageId: input.stageId, decision: input.decision, effect: input.effect,
    source: state.registry.redact(input.source), reasonCode: state.registry.redact(input.reasonCode),
    reason: state.registry.redact(input.reason), falsifier: state.registry.redact(input.falsifier),
    requiredEnvNames: [...input.requiredEnvNames], approvedEnvNames: [...input.approvedEnvNames],
    lifecycle: input.lifecycle.map((row) => ({ path: state.registry.redact(row.path), pointer: state.registry.redact(row.pointer) })),
  };
}
function diagnostic(state: ReceiptState, input: ReadinessDiagnosticV1): ReadinessDiagnosticV1 {
  validateDiagnostic(input);
  return { reasonCode: state.registry.redact(input.reasonCode), reason: state.registry.redact(input.reason), provenance: input.provenance.map((row) => state.registry.redact(row)), falsifier: state.registry.redact(input.falsifier) };
}
function base(state: ReceiptState, stage: ReadinessStageV1, authority: ReadinessAuthorityReceipt | null, request?: ReadinessSpawnRequest): ReadinessStageReceiptBaseV1 {
  assertPublicIdentities(state);
  return {
    schemaVersion: 1, stageId: stage.id, kind: stage.kind, workspaceId: stage.workspaceId,
    prerequisiteStageIds: [...stage.prerequisiteStageIds], requiredEnvNames: [...stage.requiredEnvNames],
    environment: { approvedNames: [...state.approvedNames], presentNames: [...state.presentNames].sort() },
    provenance: safeProvenance(state, stage.provenance), authority: safeAuthority(state, authority),
    command: stage.assessment === "planned" ? {
      bin: state.registry.redact(stage.command.bin), args: stage.command.args.map((arg) => state.registry.redact(arg)),
      plannedCwd: state.registry.redact(stage.command.cwd), actualCwd: request ? state.registry.redact(request.cwd) : null,
      source: { kind: stage.command.source.kind, path: state.registry.redact(stage.command.source.path), ...(stage.command.source.pointer === undefined ? {} : { pointer: state.registry.redact(stage.command.source.pointer) }) },
    } : null,
    toolchain: request ? {
      executable: state.registry.redact(request.bin), searchPath: (request.env.PATH ?? "").split(delimiter).filter(Boolean).map((path) => state.registry.redact(path)),
      controller: { node: process.version, platform: process.platform, arch: process.arch },
      requestedVersion: state.plan.packageManager.status === "selected" ? state.plan.packageManager.requestedVersion ?? null : null,
      observedVersion: { status: "not-assessed", reasonCode: "version-not-probed", reason: "A package-manager version probe was not executed; the requested version is a declaration only.", provenance: ["admitted executable and toolchain PATH"], falsifier: "Retain a separately authorized version-probe observation for this same toolchain." },
    } : null,
  };
}

/** Fingerprint only configuration retained by the plan; source files not retained there are not inferred. */
export function readinessStageConfigurationSha256(plan: ReadinessPlanV1, stage: ReadinessStageV1): string {
  const manager = plan.packageManager;
  const configuration = {
    assessment: stage.assessment, safety: stage.safety,
    prerequisiteStageIds: [...stage.prerequisiteStageIds].sort(), requiredEnvNames: [...stage.requiredEnvNames].sort(),
    command: stage.assessment === "planned" ? stage.command : null,
    fulfilledByStageId: stage.assessment === "implicit" ? stage.fulfilledByStageId : null,
    packageManager: manager.status === "selected" ? { status: manager.status, manager: manager.manager, requestedVersion: manager.requestedVersion ?? null } : { status: manager.status },
    sources: stage.provenance.map((row) => ({
      kind: row.kind, path: row.path, pointer: row.pointer ?? null, rawScript: row.rawScript ?? null,
    })).sort((a, b) => JSON.stringify(canonical(a)).localeCompare(JSON.stringify(canonical(b)), "en")),
  };
  return createHash("sha256").update(JSON.stringify(canonical(configuration))).digest("hex");
}

function stageExpectation(state: ReceiptState, stage: ReadinessStageV1): ReadinessStageExpectationV1 {
  const common: StageExpectationBase = {
    id: stage.id, kind: stage.kind, workspaceId: stage.workspaceId, safety: stage.safety,
    prerequisiteStageIds: [...stage.prerequisiteStageIds], requiredEnvNames: [...stage.requiredEnvNames],
    provenance: safeProvenance(state, stage.provenance), configurationSha256: readinessStageConfigurationSha256(state.plan, stage),
  };
  if (stage.assessment === "planned") {
    const command = base(state, stage, null).command;
    if (!command) invalid("missing planned command expectation");
    return { ...common, assessment: "planned", command: { ...command, actualCwd: null } };
  }
  const explanation = { reason: state.registry.redact(stage.reason), falsifier: state.registry.redact(stage.falsifier) };
  if (stage.assessment === "implicit") return { ...common, ...explanation, assessment: stage.assessment, fulfilledByStageId: stage.fulfilledByStageId };
  return { ...common, ...explanation, assessment: stage.assessment, reasonCode: stage.reasonCode } as ReadinessStageExpectationV1;
}

type ExecutionExpectations = Pick<ReadinessValidationProjectionV1, "originalPlanSha256" | "environment" | "stages">;

function executionExpectations(state: ReceiptState): ExecutionExpectations {
  return {
    originalPlanSha256: state.planSha256,
    environment: { approvedNames: [...state.approvedNames], presentNames: [...state.presentNames].sort() },
    stages: state.plan.stages.map((stage) => stageExpectation(state, stage)),
  };
}

/** Snapshot only after execution and secret registration settle. Nothing in this view authorizes work. */
export function createReadinessValidationProjectionV1(context: ReadinessReceiptContext): ReadinessValidationProjectionV1 {
  const state = stateOf(context);
  assertPublicIdentities(state);
  const redact = (value: string): string => state.registry.redact(value);
  const expectations = executionExpectations(state);
  return immutable({
    ...expectations,
    stages: expectations.stages.sort((a, b) => a.id.localeCompare(b.id, "en")),
    workspaces: state.plan.workspaces.map((workspace) => ({
      id: workspace.id, dir: redact(workspace.dir), manifestPath: redact(workspace.manifestPath),
      ...(workspace.name === undefined ? {} : { name: redact(workspace.name) }),
      installStageId: workspace.installStageId, stageIds: [...workspace.stageIds].sort(),
      provenance: safeProvenance(state, workspace.provenance),
    })).sort((a, b) => a.id.localeCompare(b.id, "en")),
    workspaceObservations: state.plan.workspaceInventory.observations.map((observation) => {
      if (observation.kind === "excluded") return { ...observation };
      return { ...observation, reason: redact(observation.reason) };
    }),
    applicationWorkspaceIds: [...state.plan.workspaceInventory.applicationWorkspaceIds].sort(),
  });
}

/** Raw executable-plan exports remain V1 or are withheld; descriptors grant no execution authority. */
export function prepareReadinessPlanExportV1(context: ReadinessReceiptContext):
  | { status: "ready"; json: string }
  | ({ status: "withheld" } & ReadinessDiagnosticV1) {
  const state = stateOf(context);
  const unsafe = (value: unknown): boolean => {
    if (typeof value === "string") return state.registry.redact(value) !== value;
    if (value && typeof value === "object") return Object.values(value).some(unsafe);
    return false;
  };
  if (unsafe(state.plan)) return {
    status: "withheld", reasonCode: "approved-value-in-plan",
    reason: "The raw executable plan cannot be exported because it contains a producer-known value. A redacted validation descriptor is available only when its identities contain no known values.",
    provenance: ["producer receipt registry and original readiness plan"],
    falsifier: "Remove the known value from the source plan and rediscover it before requesting a raw plan export.",
  };
  return { status: "ready", json: serializeReadinessPlanV1(state.plan) + "\n" };
}

export function createReadinessProcessReceipt(context: ReadinessReceiptContext, admission: Admitted, result: ReadinessProcessEvidenceV1, limits: ReadinessProcessLimitsV1): StageReceiptV1 {
  const state = stateOf(context);
  const stage = stageOf(state, admission.stageId);
  if (state.prepared.get(admission.request) !== stage.id) invalid("unprepared process request");
  validateLimits(limits);
  validateProcess(result, limits);
  const processEvidence = sanitizeProcess(state, result, limits);
  const execution: ProcessExecution = { kind: "process", limits: { ...limits }, process: processEvidence };
  const common = base(state, stage, admission.authority, admission.request);
  if (cleanProcess(processEvidence)) return immutable({ ...common, status: "passed", execution });
  // GitLab#3218: output past the kept head and tail is shortened in the receipt (readinessOutputNote), which changes no result and
  // hides no reason; deliveries before it read "output-truncated" here.
  const reasonCode = successfulLifecycle(processEvidence) && !containedWork(processEvidence.containment)
    ? "containment-unproven" : result.state === "exited" ? "process-failed" : result.state;
  const provenance = [`bounded process observation for ${stage.id}`, ...result.errors.map((error) => `${error.phase}: ${error.code}`)];
  // GitLab#3215 with GitLab#3203 and GitLab#3182: a limit or withheld-network reason explains why a command that failed on its own
  // failed, from records that carry no time (the daemon's out-of-memory flag, the kernel's count, the command's exit, Harvey's
  // termination attempts, the captured output). So it is read with the clock record set aside and given first, and a clock record
  // of any other status than verified is added to its provenance. The clock reason is given to any other command that ran and ended.
  const own = reasonCode === "process-failed" && failedOnItsOwn(processEvidence);
  const cause = own ? stageLimitStop(processEvidence, provenance) ?? withheldNetwork(processEvidence, provenance) : null;
  const clock = result.state === "exited" ? daemonClockReason(processEvidence, provenance) : null;
  return immutable({
    ...common, status: "failed", execution,
    diagnostic: diagnostic(state, (cause && clock ? { ...cause, provenance: [...cause.provenance, ...clock.provenance.slice(provenance.length)] } : cause ?? clock) ?? {
      reasonCode, reason: `The stage did not produce complete successful process evidence (${reasonCode}).`, provenance,
      falsifier: "Rerun the authorized stage with verified private-namespace containment; retain actual target spawn, exit 0, close 0, complete bounded streams, matching unprivileged target identity, terminal namespace evidence, and confirmed owned-container removal.",
    }),
  });
}

const amount = (bytes: number): string => bytes % 2 ** 30 === 0 ? `${bytes / 2 ** 30} GiB` : bytes % 2 ** 20 === 0 ? `${bytes / 2 ** 20} MiB` : `${bytes} bytes`;
const ended = (process: ReadinessProcessEvidenceV1): string => process.exit?.signal ? `on ${process.exit.signal}` : `with exit code ${process.exit?.code}`;

/**
 * GitLab#3203: a failure Harvey's own memory or process limit caused or may have caused, from what the containment recorded and never
 * from the stage's output (194-S1-1). No reading says the limit stopped the stage as fact: the daemon's flag is per container and
 * the kernel's oom_kill count per cgroup, so neither names the process killed, and a SIGKILL Harvey did not send may be one the target
 * sent itself after a child of it was killed (199-S1-1). Where the command itself ended on such a SIGKILL while the daemon reported an
 * out-of-memory kill, the limit "most likely" stopped it; a failure of any other shape after such a kill, or after process creations
 * the kernel refused at the limit, "may" come from it. A package script runs under a shell, which reports its killed child as exit code 137 (MEASURED 2026-12-20 for `npm run`), a
 * code the target could also choose, so such a stage reads "may" too. The daemon's flag is read first: an out-of-memory kill ends a
 * process outright, where a refused creation is an error the command may handle.
 */
function stageLimitStop(process: ReadinessProcessEvidenceV1, provenance: readonly string[]): ReadinessDiagnosticV1 | null {
  const limits = process.containment.kind === "docker-pid-namespace" ? process.containment.stageLimits : undefined;
  if (!limits) return null;
  const memory = `Harvey's stage memory limit (${amount(limits.memoryBytes)}, no swap)`;
  const processes = `Harvey's stage process limit (${limits.pidsLimit} processes)`;
  if (limits.oomKilled === true) {
    const evidence = `the daemon's inspection of the ended stage container: State.OOMKilled true at a ${limits.memoryBytes}-byte memory limit`;
    const falsifier = "Rerun the stage's command with more memory than the stage limit, outside Harvey's containment or in a container of its own; a pass shows the limit stopped it, and the same failure shows it did not.";
    if (process.exit?.signal === "SIGKILL" && process.termination.attempts.length === 0) return {
      reasonCode: "process-failed-memory-limit-likely",
      reason: `The stage's command ended on SIGKILL, which Harvey did not send, while the kernel killed a process of the stage's container for exceeding ${memory}, so that limit most likely stopped the stage. Neither the daemon nor the kernel names the process it killed, so this does not show that the killed process was the command.`,
      provenance: [...provenance, evidence, "the stage's command ended on SIGKILL with no termination attempt by Harvey"], falsifier,
    };
    return {
      reasonCode: "process-failed-memory-limit",
      reason: `The kernel killed a process of the stage's container for exceeding ${memory}, and the stage's command then ended ${ended(process)}${process.exit?.code === 137 ? ", the code a shell reports for a command it ran that was killed by SIGKILL" : ""}. This failure may come from that limit rather than from the target's own code.`,
      provenance: [...provenance, evidence], falsifier,
    };
  }
  if (limits.pidsLimitHits !== null && limits.pidsLimitHits > 0) return {
    reasonCode: "process-failed-process-limit",
    reason: `The kernel refused ${limits.pidsLimitHits === 1 ? "a new process or thread" : `new processes or threads ${limits.pidsLimitHits} times`} in the stage's container at ${processes}, and the stage's command then ended ${ended(process)}. This failure may come from that limit rather than from the target's own code.`,
    provenance: [...provenance, `the kernel's count of refused process creations in the stage container's own cgroup (pids.events max): ${limits.pidsLimitHits}`],
    falsifier: "Rerun the stage's command with more processes allowed than the stage limit, outside Harvey's containment or in a container of its own; a pass shows the limit caused the failure, and the same failure shows it did not.",
  };
  // GitLab#3205: the run's disposable copy sits on a filesystem Harvey required to be within its disk cap, so a stage that leaves it
  // all but full when it fails may have been stopped by that cap, read from the filesystem's free space and never from the output.
  if (limits.disk && limits.disk.capacityBytes <= readinessDiskCapBytes(limits.disk.blockBytes) && limits.disk.availableBytes < READINESS_DISK_FULL_BYTES) return {
    reasonCode: "process-failed-disk-limit",
    reason: `The stage's command ended ${ended(process)} with ${limits.disk.availableBytes} bytes left free on the ${limits.disk.capacityBytes}-byte filesystem that holds the run's disposable copy, which Harvey requires to be at most ${READINESS_DISK_LIMIT_BYTES / 1e9} GB so that the stages' writes there are held to its size. A write fails once that space runs out, so this failure may come from the space Harvey's disk limit left, which the host's own free space can lower further, rather than from the target's own code.`,
    provenance: [...provenance, `Harvey's reading of that filesystem (statfs) once the stage's container ended: ${limits.disk.availableBytes} of ${limits.disk.capacityBytes} bytes free, below the ${READINESS_DISK_FULL_BYTES} bytes Harvey reads as full`],
    falsifier: "Rerun the stage's command with more free disk space than Harvey's cap leaves, outside Harvey's containment or on a larger filesystem; a pass shows the cap stopped it, and the same failure shows it did not.",
  };
  return null;
}

function withheldNetwork(process: ReadinessProcessEvidenceV1, provenance: readonly string[]): ReadinessDiagnosticV1 | null {
  const network = withheldNetworkSign(process);
  return network === null ? null : {
    reasonCode: "process-failed-network-withheld",
    reason: `The stage's command exited without success after a network lookup or connection failed (its output reads "${network}"). Readiness stages run with no network by design, so this failure may come from that containment rather than from the target's own code.`,
    provenance: [...provenance, `network failure sign in the stage's captured output: ${network}`],
    falsifier: "Rerun the stage with the network service it reached for provided inside the stage, or with that access removed from the command; a pass shows the containment caused the failure, and the same failure shows it did not.",
  };
}

/**
 * GitLab#3215: a stage whose command ran and ended in its container, but whose daemon clock record does not place its work inside
 * the window Harvey observed, is failed with that reason rather than a generic one, naming the offset Harvey measured.
 */
function daemonClockReason(process: ReadinessProcessEvidenceV1, provenance: readonly string[]): ReadinessDiagnosticV1 | null {
  const clock = process.containment.kind === "docker-pid-namespace" ? process.containment.daemonClock : undefined;
  if (!clock || clock.status === "verified") return null;
  const offsets = [clock.offsetMs.beforeStart, clock.offsetMs.afterEnd].filter((offset) => offset !== null);
  const seconds = (ms: number) => `${(ms / 1000).toFixed(3)} s`;
  const bound = seconds(clock.offsetBoundMs);
  const measured = offsets.length === 0 ? "Harvey took no reading of it"
    : `Harvey measured it at between ${seconds(Math.min(...offsets.map((offset) => offset.low)))} and ${seconds(Math.max(...offsets.map((offset) => offset.high)))} from its own (ahead when positive)`;
  const detail = {
    "container-times-unread": [`the container runtime did not report both when the stage's container started and when it ended; ${measured}`,
      "Rerun the stage against a container runtime that reports an ended container's StartedAt and FinishedAt; a pass shows the missing times caused this."],
    "offset-unread": [`Harvey could not read the container runtime's clock ${clock.samples.beforeStart ? "after the stage's container ended" : clock.samples.afterEnd ? "before the stage's container started" : "before the stage's container started or after it ended"}`,
      "Rerun the stage against a container runtime that answers GET /info with its SystemTime; a pass shows the missing reading caused this."],
    "offset-beyond-bound": [`the container runtime's clock differed from Harvey's by more than the ${bound} Harvey accepts either way: ${measured}`,
      `Bring the container runtime's clock within ${bound} of this machine's (a Colima or Lima virtual machine's guest agent sets it; restart the machine if it has not), then rerun the stage; a pass shows the clock difference caused this.`],
    "daemon-times-out-of-order": [`the container runtime's own times for the stage are out of order (its clock reading before the start, the container's start, the command's spawn, exit and close and any signal Harvey's observer sent, the container's end, its reading after the end); ${measured}, so its clock may have been set during the stage`,
      "Rerun the stage while the container runtime's clock is left alone (a Colima or Lima virtual machine's guest agent sets it when it drifts); times in order and a pass show a clock change caused this, and the same result shows the observer's record does not match its container."],
  }[clock.status];
  return {
    reasonCode: "containment-clock-unverified",
    reason: `The stage's command ran in its container, but Harvey could not place its work inside the window it observed: ${detail[0]}. The container runtime stamps the container's start and end and the command's spawn, exit and close on its own clock, which Harvey reads beside its own, so without that the stage is not counted as passed.`,
    provenance: [...provenance, `the stage's containment evidence: the container runtime's clock record, status ${clock.status}: ${detail[0]}`],
    falsifier: detail[1]!,
  };
}

// GitLab#3182: what a lookup or connection prints where the stage has no route and only a loopback nameserver (MEASURED
// 2026-12-20 in a stage container on Docker 29.2.1: Node's `getaddrinfo EAI_AGAIN <name>` and `connect ENETUNREACH <address>`,
// and Python's glibc texts for the same two errors). A sign is read only from a contained run whose target work began, so the network the
// stage reached for was withheld by Harvey's containment.
const NETWORK_WITHHELD_SIGNS = [/\bgetaddrinfo EAI_AGAIN\b/, /\bTemporary failure in name resolution\b/, /\bENETUNREACH\b/, /\bNetwork is unreachable\b/];

/**
 * The command itself ended without success (a non-zero exit or a signal) while every other part of the contained run is clean: no
 * error, no termination, nothing left running, both streams drained, and the container verified, terminated and removed. Only such a
 * run's failure is the command's own to explain; any other failed check keeps the generic reason (review finding 194-S1-1). The
 * daemon clock record (GitLab#3215) is set aside here: it places the run's times, not its outcome.
 */
function failedOnItsOwn(process: ReadinessProcessEvidenceV1): boolean {
  return process.state === "exited" && process.pid !== null && process.exit !== null && (process.exit.code !== 0 || process.exit.signal !== null)
    && process.close !== null && process.errors.length === 0 && process.termination.reason === null && process.termination.attempts.length === 0
    && process.termination.tree === "absent" && !process.termination.stdioForcedClosed
    && [process.stdout, process.stderr].every((stream) => stream.complete) && containedWorkApartFromClock(process.containment);
}

function withheldNetworkSign(process: ReadinessProcessEvidenceV1): string | null {
  if (process.containment.kind !== "docker-pid-namespace" || process.containment.isolation.network !== "none" || process.containment.targetWork !== "begun") return null;
  for (const text of [process.stderr.head, process.stderr.tail, process.stdout.head, process.stdout.tail]) {
    for (const sign of NETWORK_WITHHELD_SIGNS) { const match = sign.exec(text); if (match) return match[0]; }
  }
  return null;
}

export function createReadinessNotAssessedReceipt(context: ReadinessReceiptContext, stageId: StageId, input: ReadinessDiagnosticV1 & {
  authority?: ReadinessAuthorityReceipt | null;
  blockedByStageIds?: readonly StageId[];
  assessedAt?: string;
}): StageReceiptV1 {
  const state = stateOf(context);
  const stage = stageOf(state, stageId);
  const assessedAt = input.assessedAt ?? new Date().toISOString();
  instant(assessedAt);
  const blockedByStageIds = [...new Set(input.blockedByStageIds ?? [])].sort();
  if (blockedByStageIds.some((id) => !stage.prerequisiteStageIds.includes(id))) invalid("blocked prerequisite identity");
  return immutable({
    ...base(state, stage, input.authority ?? null), status: "not-assessed", execution: { kind: "not-run", assessedAt },
    diagnostic: diagnostic(state, { reasonCode: input.reasonCode, reason: input.reason, provenance: [...input.provenance], falsifier: input.falsifier }), blockedByStageIds,
  });
}

/** An adapter failure may have started work; missing lifecycle evidence is a failure, never a skip. */
export function createReadinessFailureReceipt(context: ReadinessReceiptContext, stageId: StageId, input: ReadinessDiagnosticV1 & {
  authority?: ReadinessAuthorityReceipt | null;
  assessedAt?: string;
}): StageReceiptV1 {
  const state = stateOf(context);
  const stage = stageOf(state, stageId);
  if (stage.assessment !== "planned") invalid("unverified execution for unplanned stage");
  const assessedAt = input.assessedAt ?? new Date().toISOString();
  instant(assessedAt);
  return immutable({
    ...base(state, stage, input.authority ?? null), status: "failed", execution: { kind: "unverified", assessedAt },
    diagnostic: diagnostic(state, { reasonCode: input.reasonCode, reason: input.reason, provenance: [...input.provenance], falsifier: input.falsifier }),
  });
}

/** A lifecycle observation points at the one actual install; it never invents a second spawn/exit. */
export function createReadinessImplicitReceipt(context: ReadinessReceiptContext, stageId: StageId, fulfilledBy: StageReceiptV1): StageReceiptV1 {
  const state = stateOf(context);
  const stage = stageOf(state, stageId);
  validateStage(executionExpectations(state), fulfilledBy);
  if (stage.assessment !== "implicit" || stage.fulfilledByStageId !== fulfilledBy.stageId || fulfilledBy.kind !== "install"
    || fulfilledBy.status !== "passed" || fulfilledBy.execution.kind !== "process") invalid("install lifecycle evidence");
  return immutable({
    ...base(state, stage, null), toolchain: structuredClone(fulfilledBy.toolchain), status: "passed",
    execution: { kind: "install-lifecycle", fulfilledByStageId: fulfilledBy.stageId, startedAt: fulfilledBy.execution.process.startedAt, endedAt: fulfilledBy.execution.process.endedAt, durationMs: fulfilledBy.execution.process.durationMs },
  });
}

function validateDiagnostic(value: unknown): void {
  const row = object(value, ["reasonCode", "reason", "provenance", "falsifier"]);
  text(row.reasonCode); text(row.reason); strings(row.provenance); text(row.falsifier);
  if (row.provenance.length === 0) invalid("missing diagnostic provenance");
}
function validateAuthority(value: unknown): void {
  const row = object(value, ["stageId", "decision", "effect", "source", "reasonCode", "reason", "falsifier", "requiredEnvNames", "approvedEnvNames", "lifecycle"]);
  text(row.stageId); text(row.source); text(row.reasonCode); text(row.reason); text(row.falsifier);
  strings(row.requiredEnvNames); strings(row.approvedEnvNames);
  if (!["allowed", "denied"].includes(row.decision as string) || !["disposable-local", "target-install", "network-or-service", "unknown"].includes(row.effect as string) || !Array.isArray(row.lifecycle)) invalid("authority decision");
  for (const item of row.lifecycle) { const source = object(item, ["path", "pointer"]); text(source.path); text(source.pointer); }
}
function validateLimits(value: unknown): asserts value is ReadinessProcessLimitsV1 {
  const row = object(value, ["timeoutMs", "killGraceMs", "closeGraceMs", "headBytes", "tailBytes"]);
  integer(row.timeoutMs, 1); integer(row.killGraceMs, 1); integer(row.closeGraceMs, 1); integer(row.headBytes, 1); integer(row.tailBytes, 1);
  if (row.timeoutMs > 2_147_483_647 || row.killGraceMs > 60_000 || row.closeGraceMs > 60_000 || row.headBytes > 1024 * 1024 || row.tailBytes > 1024 * 1024) invalid("process limits");
}
function validateStream(value: unknown, limits: ReadinessProcessLimitsV1): void {
  const row = object(value, ["bytes", "sha256", "head", "tail", "headBytes", "tailBytes", "omittedBytes", "truncated", "redactionTruncated", "complete"]);
  integer(row.bytes); integer(row.headBytes); integer(row.tailBytes); integer(row.omittedBytes);
  flag(row.truncated); flag(row.redactionTruncated); flag(row.complete);
  if (typeof row.sha256 !== "string" || !SHA256.test(row.sha256) || typeof row.head !== "string" || typeof row.tail !== "string"
    || row.headBytes > limits.headBytes || row.tailBytes > limits.tailBytes
    || row.bytes !== row.headBytes + row.tailBytes + row.omittedBytes || row.truncated !== (row.omittedBytes > 0)
    || Buffer.byteLength(row.head) > limits.headBytes || Buffer.byteLength(row.tail) > limits.tailBytes
    || (row.bytes === 0 && (row.sha256 !== EMPTY_SHA256 || row.head !== "" || row.tail !== ""))) invalid("stream conservation/bounds");
}
function validateProcess(value: unknown, limits: ReadinessProcessLimitsV1): asserts value is ReadinessProcessEvidenceV1 {
  const row = object(value, ["state", "containment", "succeeded", "pid", "queuedAt", "startedAt", "spawnedAt", "firstByteAt", "endedAt", "queueDurationMs", "durationMs", "fromFirstByteMs", "exit", "close", "errors", "termination", "stdout", "stderr"]);
  if (!PROCESS_STATES.includes(row.state as string)) invalid("process state");
  flag(row.succeeded); if (row.pid !== null) integer(row.pid, 1);
  instant(row.queuedAt); instant(row.startedAt); instant(row.endedAt); duration(row.queueDurationMs); duration(row.durationMs);
  if (Date.parse(row.queuedAt) > Date.parse(row.startedAt) || Date.parse(row.startedAt) > Date.parse(row.endedAt)) invalid("process time ordering");
  // GitLab#3215: with a daemon clock record the observer's spawn, exit and close are on the daemon host's clock, ordered against that
  // clock alone (validateDaemonClock); without one, as from deliveries before it, they are read on the controller's clock as before.
  const daemonClocked = isDaemonClocked(row.containment);
  for (const name of ["spawnedAt", "firstByteAt"] as const) {
    if (row[name] !== null) {
      instant(row[name]);
      if (!(name === "spawnedAt" && daemonClocked) && (Date.parse(row[name]) < Date.parse(row.startedAt) || Date.parse(row[name]) > Date.parse(row.endedAt))) invalid("process observation time");
    }
  }
  if ((row.pid === null) !== (row.spawnedAt === null)) invalid("spawn observation");
  if (row.fromFirstByteMs !== null) duration(row.fromFirstByteMs);
  if ((row.fromFirstByteMs === null) !== (row.firstByteAt === null)) invalid("first byte duration");
  for (const name of ["exit", "close"] as const) {
    if (row[name] === null) continue;
    const observation = object(row[name], ["at", "code", "signal"]);
    instant(observation.at); if (observation.code !== null) integer(observation.code, Number.MIN_SAFE_INTEGER);
    if (observation.signal !== null && (typeof observation.signal !== "string" || !Object.hasOwn(osConstants.signals, observation.signal))) invalid("process signal");
    if (!daemonClocked && (Date.parse(observation.at) < Date.parse(row.startedAt) || Date.parse(observation.at) > Date.parse(row.endedAt))) invalid("exit/close time");
  }
  if (!Array.isArray(row.errors)) invalid("process errors");
  for (const item of row.errors) {
    const error = object(item, ["phase", "code"]); text(error.code);
    if (!["spawn", "stdout", "stderr", "observer", "redaction", "termination"].includes(error.phase as string)) invalid("process error phase");
  }
  const termination = object(row.termination, ["reason", "attempts", "tree", "stdioForcedClosed"]);
  if (termination.reason !== null && !["timeout", "abort", "process-error", "io-error", "observer-error", "descendants"].includes(termination.reason as string)) invalid("termination reason");
  if (!["not-started", "absent", "unconfirmed"].includes(termination.tree as string) || !Array.isArray(termination.attempts)) invalid("process tree evidence");
  flag(termination.stdioForcedClosed);
  for (const item of termination.attempts) {
    const attempt = object(item, ["at", "signal", "status", "code"]); instant(attempt.at); if (attempt.code !== null) text(attempt.code);
    if (!["SIGTERM", "SIGKILL"].includes(attempt.signal as string) || !["sent", "absent", "failed"].includes(attempt.status as string)) invalid("termination attempt");
  }
  validateStream(row.stdout, limits); validateStream(row.stderr, limits);
  const process = value as ReadinessProcessEvidenceV1;
  if (process.stdout.bytes + process.stderr.bytes > 0 && process.firstByteAt === null) invalid("missing first byte observation");
  validateContainment(process);
  if (process.succeeded && !successfulLifecycle(process)) invalid("inconsistent successful process");
  if (process.containment.kind === "docker-pid-namespace" && process.succeeded !== (successfulLifecycle(process) && containedWork(process.containment))
    && !shortenedOutputBeforeGitLab3218(process)) invalid("inconsistent contained process success");
}

function validateContainment(process: ReadinessProcessEvidenceV1): void {
  const value = process.containment;
  const kind = (value as ReadinessProcessContainment | null)?.kind;
  if (kind === "native-process-group") {
    const row = object(value, ["kind", "descendantOwnership", "groupObservation"]);
    if (row.descendantOwnership !== "unproven" || row.groupObservation !== process.termination.tree || process.state === "containment-unavailable") invalid("native containment scope");
    return;
  }
  if (kind === "unavailable") {
    const row = object(value, ["kind", "reasonCode"]); text(row.reasonCode);
    if (!["containment-unavailable", "aborted"].includes(process.state) || process.succeeded || process.pid !== null || process.spawnedAt !== null
      || process.exit !== null || process.close !== null || process.firstByteAt !== null || process.termination.tree !== "not-started"
      || process.termination.attempts.length !== 0 || process.termination.stdioForcedClosed
      || process.termination.reason !== (process.state === "aborted" ? "abort" : null)
      || [process.stdout, process.stderr].some((stream) => stream.bytes !== 0 || stream.complete)) invalid("unavailable containment has execution facts");
    return;
  }
  if (kind !== "docker-pid-namespace") invalid("containment kind");
  const row = object(value, ["kind", "imageId", "containerId", "leaseName", "runtimeVersion", "apiVersion", "namespace", "targetWork", "terminalObservation", "metadata", "cleanup", "isolationVerified", "isolation", "targetIdentity", "observerNodeVersion"], ["stageLimits", "daemonClock"]);
  if (typeof row.imageId !== "string" || !/^sha256:[a-f0-9]{64}$/.test(row.imageId)
    || (row.containerId !== null && (typeof row.containerId !== "string" || !SHA256.test(row.containerId)))
    || (row.leaseName !== null && (typeof row.leaseName !== "string" || !/^harvey-readiness-[a-f0-9]{32}$/.test(row.leaseName)))) invalid("containment identity");
  text(row.runtimeVersion); text(row.apiVersion);
  if (!/^\d+\.\d+$/.test(row.apiVersion) || Number(row.apiVersion) < 1.44) invalid("containment API version");
  flag(row.isolationVerified);
  if (!["not-started", "terminated", "unconfirmed"].includes(row.namespace as string) || !["not-started", "begun", "unknown"].includes(row.targetWork as string)
    || !["verified", "unavailable"].includes(row.metadata as string) || !["not-required", "removed", "retained"].includes(row.cleanup as string)) invalid("containment observations");
  const isolation = object(row.isolation, ["privatePidNamespace", "network", "noNewPrivileges", "capDrop", "observerCapabilities", "targetUid", "targetGid", "mountScope", "rootfs"]);
  integer(isolation.targetUid); integer(isolation.targetGid);
  if (isolation.privatePidNamespace !== true || isolation.network !== "none" || isolation.noNewPrivileges !== true || isolation.capDrop !== "ALL"
    || !equal(isolation.observerCapabilities, ["SETUID", "SETGID"]) || isolation.mountScope !== "disposable-root-only" || isolation.rootfs !== "private-writable-overlay") invalid("containment hardening");
  if (row.terminalObservation !== null) {
    const terminal = object(row.terminalObservation, ["at", "running", "pid"]); instant(terminal.at);
    const at = Date.parse(terminal.at);
    if (terminal.running !== false || terminal.pid !== 0 || at < Date.parse(process.startedAt) || at > Date.parse(process.endedAt)
      || (!Object.hasOwn(row, "daemonClock") && [process.spawnedAt, process.exit?.at, process.close?.at].some((time) => time != null && Date.parse(time) > at))) invalid("terminal namespace observation");
  }
  if (row.observerNodeVersion !== null && (typeof row.observerNodeVersion !== "string" || !/^v\d+\.\d+\.\d+$/.test(row.observerNodeVersion))) invalid("observer Node version");
  if (row.targetIdentity !== null) {
    const identity = object(row.targetIdentity, ["uid", "gid", "capEff", "noNewPrivileges"]); integer(identity.uid); integer(identity.gid);
    if (identity.uid !== isolation.targetUid || identity.gid !== isolation.targetGid || identity.capEff !== "0000000000000000" || identity.noNewPrivileges !== true
      || row.metadata !== "verified" || row.targetWork !== "begun") invalid("contained target identity");
  }
  if (process.pid !== null) integer(process.pid, 2);
  if (row.namespace === "unconfirmed" && (row.terminalObservation !== null || row.cleanup !== "retained" || process.termination.tree !== "unconfirmed")) invalid("unconfirmed namespace evidence");
  if (row.namespace === "terminated" && (row.terminalObservation === null || row.containerId === null || process.termination.tree !== "absent" || row.cleanup === "not-required")) invalid("terminated namespace evidence");
  if (row.namespace === "not-started" && (row.targetWork !== "not-started" || process.termination.tree !== "not-started" || row.metadata !== "unavailable")) invalid("unstarted namespace evidence");
  if (row.cleanup === "removed" && (row.containerId === null || row.leaseName === null || row.terminalObservation === null)) invalid("owned container removal evidence");
  if (row.cleanup === "not-required" && (row.containerId !== null || row.namespace !== "not-started" || row.terminalObservation !== null)) invalid("unrequired container cleanup");
  if (row.metadata === "unavailable") {
    if (row.targetIdentity !== null || row.observerNodeVersion !== null || process.pid !== null || process.spawnedAt !== null || process.exit !== null || process.close !== null
      || row.targetWork === "begun") invalid("unverified target metadata");
  } else if (row.namespace !== "terminated" || row.isolationVerified !== true || row.observerNodeVersion === null
    || row.targetWork !== (process.pid === null ? "not-started" : "begun")) invalid("verified target metadata");
  if (process.state === "containment-unavailable" && (process.pid !== null || process.exit !== null || process.close !== null || row.targetWork !== "not-started")) invalid("unavailable target lifecycle");
  // GitLab#3203: recorded only once a started container ended, and a kernel count only from the observer's verified record.
  if (Object.hasOwn(row, "stageLimits")) {
    const limits = object(row.stageLimits, ["memoryBytes", "pidsLimit", "oomKilled", "pidsLimitHits"], ["disk"]);
    integer(limits.memoryBytes, 1); integer(limits.pidsLimit, 1);
    if (Object.hasOwn(limits, "disk")) {
      const disk = object(limits.disk, ["capacityBytes", "availableBytes", "blockBytes"]);
      // GitLab#3205: the rule the run applies before any stage, so a record is only ever a reading that shows a size. It reads each
      // field with Number.isSafeInteger, so a value of another type is refused, not trusted.
      if (readinessDiskReadingProblem(disk as unknown as ReadinessDiskReading) !== null) invalid("stage disk observation");
    }
    if (limits.oomKilled !== null && typeof limits.oomKilled !== "boolean") invalid("stage limit observation");
    if (limits.pidsLimitHits !== null) integer(limits.pidsLimitHits);
    if (row.namespace !== "terminated" || (limits.pidsLimitHits !== null && row.metadata !== "verified")) invalid("stage limit evidence");
  }
  if (Object.hasOwn(row, "daemonClock")) validateDaemonClock(row.daemonClock, row, process);
}

function isDaemonClocked(containment: unknown): boolean {
  return !!containment && typeof containment === "object" && (containment as { kind?: unknown }).kind === "docker-pid-namespace" && Object.hasOwn(containment, "daemonClock");
}

/**
 * GitLab#3215 (src/audit-readiness-clock.ts): each clock is ordered on its own. On the controller's: the stage's start, the reading
 * before the container started, the observed end, the reading after it and the stage's end. The daemon's times and the derived
 * offsets and status must be exactly what the record's own readings give.
 */
function validateDaemonClock(value: unknown, containment: Record<string, unknown>, process: ReadinessProcessEvidenceV1): void {
  const clock = object(value, ["container", "samples", "offsetMs", "offsetBoundMs", "status"]);
  if (containment.namespace !== "terminated" || containment.terminalObservation === null) invalid("daemon clock without an observed end");
  if (clock.container !== null) { const times = object(clock.container, ["startedAt", "finishedAt"]); instant(times.startedAt); instant(times.finishedAt); }
  const samples = object(clock.samples, ["beforeStart", "afterEnd"]);
  for (const sample of [samples.beforeStart, samples.afterEnd]) {
    if (sample === null) continue;
    const row = object(sample, ["requestedAt", "daemonAt", "answeredAt"]); instant(row.requestedAt); instant(row.daemonAt); instant(row.answeredAt);
  }
  const before = samples.beforeStart as DaemonClockEvidence["samples"]["beforeStart"], after = samples.afterEnd as DaemonClockEvidence["samples"]["afterEnd"];
  const terminalAt = (containment.terminalObservation as { at: string }).at;
  const controller = [process.startedAt, before?.requestedAt, before?.answeredAt, terminalAt, after?.requestedAt, after?.answeredAt, process.endedAt]
    .filter((time): time is string => time !== undefined).map((time) => Date.parse(time));
  if (controller.some((time, index) => index > 0 && time < controller[index - 1]!)) invalid("daemon clock readings outside the stage");
  if (clock.offsetBoundMs !== DAEMON_CLOCK_OFFSET_BOUND_MS
    || !equal(clock, daemonClockEvidence(clock.container as DaemonClockEvidence["container"], { beforeStart: before, afterEnd: after }, observerTimes(process)))) invalid("daemon clock record");
}

/** Generic adapter success describes only the lifecycle that the adapter actually observed. */
function successfulLifecycle(process: ReadinessProcessEvidenceV1): boolean {
  return process.state === "exited" && process.pid !== null && process.spawnedAt !== null
    && process.exit?.code === 0 && process.exit.signal === null && process.close?.code === 0 && process.close.signal === null
    && Date.parse(process.spawnedAt) <= Date.parse(process.exit.at) && Date.parse(process.exit.at) <= Date.parse(process.close.at)
    && process.errors.length === 0 && process.termination.reason === null && process.termination.attempts.length === 0
    && process.termination.tree === "absent" && !process.termination.stdioForcedClosed
    && [process.stdout, process.stderr].every((stream) => stream.complete);
}

/**
 * GitLab#3218: a delivery made before then carried a contained run whose only fault was its shortened output as not succeeded, and
 * failed it ("output-truncated"). That record still validates, and still fails: it is the weaker claim.
 */
function shortenedOutputBeforeGitLab3218(process: ReadinessProcessEvidenceV1): boolean {
  return !process.succeeded && [process.stdout, process.stderr].some((stream) => stream.truncated || stream.redactionTruncated);
}

/**
 * GitLab#3218: each stream keeps a bounded head and tail, and its byte count and SHA-256 cover every byte it carried. A stream kept
 * in part changes no stage result; the report and SARIF say it was shortened, beside the stage's result. Null when nothing was cut,
 * and for a delivery made before then that failed the stage as "output-truncated", which the note would contradict.
 */
export function readinessStageOutputNote(receipt: StageReceiptV1): string | null {
  if (receipt.execution.kind !== "process" || ("diagnostic" in receipt && receipt.diagnostic.reasonCode === "output-truncated")) return null;
  return readinessOutputNote(receipt.execution.process);
}

function readinessOutputNote(process: Pick<ReadinessProcessEvidenceV1, "stdout" | "stderr">): string | null {
  const cut = (["stdout", "stderr"] as const).filter((name) => process[name].truncated || process[name].redactionTruncated);
  if (cut.length === 0) return null;
  const parts = cut.map((name) => {
    const stream = process[name];
    const kept = stream.truncated ? `the first ${stream.headBytes} and the last ${stream.tailBytes} of its ${stream.bytes} bytes are kept` : `its ${stream.bytes} bytes are kept`;
    return `${name === "stdout" ? "standard output" : "standard error"}: ${kept}${stream.redactionTruncated ? ", cut again where redaction lengthened them" : ""}`;
  });
  return `The stage's output is shortened in this receipt (${parts.join("; ")}). Each stream's byte count and SHA-256 cover all of it, and shortening it does not change the stage's result.`;
}

function containedWork(containment: ReadinessProcessContainment): boolean {
  return containedWorkApartFromClock(containment) && containment.kind === "docker-pid-namespace"
    && (containment.daemonClock === undefined || containment.daemonClock.status === "verified");
}

function containedWorkApartFromClock(containment: ReadinessProcessContainment): boolean {
  return containment.kind === "docker-pid-namespace" && containment.containerId !== null && containment.leaseName !== null
    && containment.isolationVerified && containment.namespace === "terminated" && containment.terminalObservation !== null
    && containment.targetWork === "begun" && containment.metadata === "verified" && containment.cleanup === "removed"
    && containment.targetIdentity !== null && containment.isolation.targetUid > 0 && containment.isolation.targetGid > 0;
}

function cleanProcess(process: ReadinessProcessEvidenceV1): boolean {
  return process.succeeded && successfulLifecycle(process) && containedWork(process.containment);
}

function assertContainmentIdentities(state: ReceiptState, containment: ReadinessProcessContainment): void {
  if (containment.kind !== "docker-pid-namespace") return;
  const stringsIn = (value: unknown): string[] => typeof value === "string" ? [value]
    : value && typeof value === "object" ? Object.values(value).flatMap(stringsIn) : [];
  assertPublicIdentities(state, stringsIn(containment));
}

function clipUtf8(value: string, limit: number, tail: boolean): string {
  const characters = [...value];
  if (tail) characters.reverse();
  const retained: string[] = [];
  let bytes = 0;
  for (const character of characters) {
    bytes += Buffer.byteLength(character);
    if (bytes > limit) break;
    retained.push(character);
  }
  return (tail ? retained.reverse() : retained).join("");
}
function sanitizeProcess(state: ReceiptState, input: ReadinessProcessEvidenceV1, limits: ReadinessProcessLimitsV1): ReadinessProcessEvidenceV1 {
  const copy = structuredClone(input);
  assertContainmentIdentities(state, copy.containment);
  if (copy.containment.kind === "unavailable") copy.containment.reasonCode = state.registry.redact(copy.containment.reasonCode);
  for (const stream of [copy.stdout, copy.stderr]) {
    const head = state.registry.redact(stream.head, "head");
    const tail = state.registry.redact(stream.tail, "tail");
    stream.head = clipUtf8(head, limits.headBytes, false);
    stream.tail = clipUtf8(tail, limits.tailBytes, true);
    stream.redactionTruncated ||= stream.head !== head || stream.tail !== tail;
  }
  copy.errors = copy.errors.map((error) => ({ phase: error.phase, code: state.registry.redact(error.code) }));
  copy.termination.attempts = copy.termination.attempts.map((attempt) => ({ ...attempt, code: attempt.code === null ? null : state.registry.redact(attempt.code) }));
  return copy;
}
function validateToolchain(value: unknown): void {
  const row = object(value, ["executable", "searchPath", "controller", "requestedVersion", "observedVersion"]);
  text(row.executable); strings(row.searchPath);
  const controller = object(row.controller, ["node", "platform", "arch"]); text(controller.node); text(controller.platform); text(controller.arch);
  if (row.requestedVersion !== null) text(row.requestedVersion);
  const version = row.observedVersion as Record<string, unknown>;
  if (version?.status === "observed") { object(version, ["status", "version", "provenance"]); text(version.version); text(version.provenance); }
  else {
    object(version, ["status", "reasonCode", "reason", "provenance", "falsifier"]);
    if (version.status !== "not-assessed") invalid("toolchain version");
    validateDiagnostic({ reasonCode: version.reasonCode, reason: version.reason, provenance: version.provenance, falsifier: version.falsifier });
  }
}
function validateStage(expected: ExecutionExpectations, value: unknown): asserts value is StageReceiptV1 {
  const row = value as Record<string, unknown>;
  const common = ["schemaVersion", "stageId", "kind", "workspaceId", "prerequisiteStageIds", "requiredEnvNames", "environment", "provenance", "authority", "command", "toolchain", "status", "execution"];
  object(value, [...common, ...(row?.status === "failed" ? ["diagnostic"] : row?.status === "not-assessed" ? ["diagnostic", "blockedByStageIds"] : [])]);
  if (row.schemaVersion !== 1 || !["passed", "failed", "not-assessed"].includes(row.status as string)) invalid("stage receipt version/status");
  const stage = expected.stages.find((candidate) => candidate.id === row.stageId);
  if (!stage) invalid("unplanned stage identity");
  if (row.kind !== stage.kind || row.workspaceId !== stage.workspaceId || !equal(row.prerequisiteStageIds, stage.prerequisiteStageIds)
    || !equal(row.requiredEnvNames, stage.requiredEnvNames) || !equal(row.provenance, stage.provenance)) invalid("stage plan binding");
  const environment = object(row.environment, ["approvedNames", "presentNames"]);
  strings(environment.approvedNames); strings(environment.presentNames);
  if (!equal(environment.approvedNames, expected.environment.approvedNames) || !equal(environment.presentNames, expected.environment.presentNames)) invalid("environment names");
  if (row.authority !== null) {
    validateAuthority(row.authority);
    const authority = row.authority as ReadinessAuthorityReceipt;
    if (authority.stageId !== stage.id || !equal([...authority.approvedEnvNames].sort(), expected.environment.approvedNames)) invalid("authority stage binding");
  }
  if (stage.assessment === "planned") {
    const command = object(row.command, ["bin", "args", "plannedCwd", "actualCwd", "source"]);
    if (!equal({ ...command, actualCwd: null }, stage.command) || (command.actualCwd !== null && (typeof command.actualCwd !== "string" || !isAbsolute(command.actualCwd)))) invalid("planned command binding");
  } else if (row.command !== null) invalid("unplanned command");
  if (row.toolchain !== null) validateToolchain(row.toolchain);
  const execution = row.execution as Record<string, unknown>;
  if (row.status === "not-assessed") {
    object(execution, ["kind", "assessedAt"]); instant(execution.assessedAt); validateDiagnostic(row.diagnostic); strings(row.blockedByStageIds);
    if (execution.kind !== "not-run" || row.toolchain !== null || (row.command !== null && (row.command as { actualCwd: unknown }).actualCwd !== null)
      || !equal(row.blockedByStageIds, [...new Set(row.blockedByStageIds)].sort()) || row.blockedByStageIds.some((id) => !stage.prerequisiteStageIds.includes(id as StageId))) invalid("withheld stage evidence");
    return;
  }
  if (execution?.kind === "unverified") {
    object(execution, ["kind", "assessedAt"]); instant(execution.assessedAt); validateDiagnostic(row.diagnostic);
    if (row.status !== "failed" || stage.assessment !== "planned" || row.toolchain !== null || (row.command as { actualCwd: unknown }).actualCwd !== null) invalid("unverified failure evidence");
    return;
  }
  if (execution?.kind === "install-lifecycle") {
    object(execution, ["kind", "fulfilledByStageId", "startedAt", "endedAt", "durationMs"]);
    instant(execution.startedAt); instant(execution.endedAt); duration(execution.durationMs);
    if (row.status !== "passed" || stage.assessment !== "implicit" || execution.fulfilledByStageId !== stage.fulfilledByStageId || row.authority !== null || row.toolchain === null) invalid("lifecycle stage binding");
    return;
  }
  object(execution, ["kind", "limits", "process"]);
  validateLimits(execution.limits); validateProcess(execution.process, execution.limits);
  const authority = row.authority as ReadinessAuthorityReceipt | null;
  if (execution.kind !== "process" || stage.assessment !== "planned" || authority?.decision !== "allowed" || row.toolchain === null
    || (row.command as { actualCwd: unknown }).actualCwd === null) invalid("process stage binding");
  if (row.status === "passed" ? !cleanProcess(execution.process) : cleanProcess(execution.process)) invalid("process status mismatch");
  if (row.status === "failed") validateDiagnostic(row.diagnostic);
}

function validateSource(value: unknown): asserts value is SourceSentinelV1 {
  const row = object(value, ["schemaVersion", "sourceRoot", "contentSha256", "entries", "bytes", "git"]);
  if (row.schemaVersion !== 1 || typeof row.sourceRoot !== "string" || !isAbsolute(row.sourceRoot) || typeof row.contentSha256 !== "string" || !SHA256.test(row.contentSha256)) invalid("source sentinel");
  integer(row.entries, 1); integer(row.bytes);
  const git = row.git as Record<string, unknown>;
  if (git?.status === "present") {
    object(git, ["status", "head", "statusSha256"]);
    if ((git.head !== null && (typeof git.head !== "string" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(git.head))) || typeof git.statusSha256 !== "string" || !SHA256.test(git.statusSha256)) invalid("source Git sentinel");
  } else { object(git, ["status"]); if (git.status !== "absent") invalid("source Git status"); }
}
function validateCleanup(value: unknown, source: SourceSentinelV1): asserts value is DisposableCleanupReceipt {
  const row = value as Record<string, unknown>;
  if (row?.status === "not-required") {
    object(row, ["status", "root", "reason"]); text(row.reason); if (row.root !== null) invalid("unrequired cleanup root"); return;
  }
  if (!row || !["passed", "failed"].includes(row.status as string)) invalid("cleanup status");
  if (!Object.hasOwn(row, "removal")) {
    object(row, ["status", "root", "reasonCode", "reason", "falsifier"]); text(row.reasonCode); text(row.reason); text(row.falsifier);
    if (row.status !== "failed" || !["unbound-temporary-root", "unrecognized-target"].includes(row.reasonCode) || (row.root !== null && (typeof row.root !== "string" || !isAbsolute(row.root)))) invalid("failed cleanup"); return;
  }
  object(row, ["status", "root", "startedAt", "endedAt", "durationMs", "removal", "source"]);
  if (typeof row.root !== "string" || !isAbsolute(row.root)) invalid("cleanup root");
  instant(row.startedAt); instant(row.endedAt); duration(row.durationMs);
  if (Date.parse(row.startedAt) > Date.parse(row.endedAt)) invalid("cleanup time ordering");
  const removal = row.removal as Record<string, unknown>;
  if (removal?.status === "removed") object(removal, ["status"]);
  else { object(removal, ["status", "reasonCode", "reason", "falsifier"]); if (removal.status !== "failed") invalid("removal status"); text(removal.reasonCode); text(removal.reason); text(removal.falsifier); }
  const preservation = row.source as Record<string, unknown>;
  if (preservation?.status === "passed") { object(preservation, ["status", "before", "after"]); validateSource(preservation.before); validateSource(preservation.after); if (!equal(preservation.before, preservation.after)) invalid("source preservation mismatch"); }
  else {
    object(preservation, ["status", "before", "reasonCode", "reason", "falsifier"], ["after"]);
    if (preservation.status !== "failed") invalid("source preservation status");
    validateSource(preservation.before); if (preservation.after !== undefined) validateSource(preservation.after);
    text(preservation.reasonCode); text(preservation.reason); text(preservation.falsifier);
    if (!["source-changed", "source-unreadable"].includes(preservation.reasonCode)) invalid("source preservation reason");
  }
  if (!equal(preservation.before, source) || (row.status === "passed") !== (removal.status === "removed" && preservation.status === "passed")) invalid("cleanup/source result binding");
}
function validateCopyOmissions(value: unknown): asserts value is ReadinessCopyOmissionV1[] {
  if (!Array.isArray(value) || value.length === 0) invalid("copy omissions");
  const paths: string[] = [];
  for (const item of value) {
    const row = object(item, ["path", "reasonCode", "reason", "falsifier"]);
    text(row.path); text(row.reason); text(row.falsifier);
    if (row.reasonCode !== "unresolvable-source-link" || isAbsolute(row.path) || row.path.split("/").some((part) => part === "" || part === "." || part === "..")) invalid("copy omission");
    paths.push(row.path);
  }
  if (new Set(paths).size !== paths.length) invalid("duplicate copy omission");
}
/**
 * GitLab#3155 (187-S1-1): what a delivery may say about the install's dependencies. The prefetch record describes only the
 * fetch, which happens before the install's container exists; the sentence that the install ran offline from that store is
 * added only when the install receipt itself shows contained target work began. Null when no passed prefetch served `stageId`.
 */
export function readinessDependencyPrefetchSummary(execution: Pick<ReadinessExecutionV1, "dependencyPrefetch" | "stages">, stageId: string): string | null {
  const prefetch = execution.dependencyPrefetch;
  if (prefetch?.status !== "passed" || prefetch.stageId !== stageId) return null;
  const install = execution.stages.find((stage) => stage.stageId === stageId);
  const ran = install?.execution.kind === "process" && install.execution.process.containment.kind === "docker-pid-namespace"
    && install.execution.process.containment.targetWork === "begun";
  return ran ? `${prefetch.reason} The install stage then ran npm ci --offline from that store with no network.` : prefetch.reason;
}

const PREFETCH_COUNTS = ["entries", "planned", "duplicates", "otherPlatform", "local", "verified"] as const;
/** A prefetch record agrees with itself and with the install receipt it served: no install ran on a prefetch that did not pass. */
function validateDependencyPrefetch(value: unknown, stages: readonly StageReceiptV1[]): void {
  const row = object(value, ["stageId", "manager", "status", "reasonCode", "reason", "falsifier", "lockfile", "registryHost", "platform", "packages", "bytes", "startedAt", "endedAt", "durationMs"]);
  text(row.stageId); text(row.manager); text(row.reasonCode); text(row.reason); text(row.falsifier);
  if (!["passed", "failed", "not-assessed"].includes(row.status as string) || !(row.reasonCode as string).startsWith("prefetch-")) invalid("dependency prefetch status");
  if (row.lockfile !== null) text(row.lockfile);
  if (row.registryHost !== null) text(row.registryHost);
  const platform = object(row.platform, ["os", "cpu"]); text(platform.os); if (platform.cpu !== null) text(platform.cpu);
  const packages = object(row.packages, [...PREFETCH_COUNTS]);
  for (const name of PREFETCH_COUNTS) integer(packages[name]);
  integer(row.bytes); instant(row.startedAt); instant(row.endedAt); duration(row.durationMs);
  if (Date.parse(row.startedAt) > Date.parse(row.endedAt) || (packages.verified as number) > (packages.planned as number)) invalid("dependency prefetch observations");
  if (row.status === "passed" && (packages.verified !== packages.planned || row.lockfile === null || row.reasonCode !== "prefetch-verified"
    || (packages.planned as number) + (packages.duplicates as number) + (packages.otherPlatform as number) + (packages.local as number) !== packages.entries
    || ((packages.planned as number) > 0) !== (row.registryHost !== null))) invalid("dependency prefetch accounting");
  const install = stages.find((stage) => stage.stageId === row.stageId);
  if (!install || install.kind !== "install") invalid("dependency prefetch stage binding");
  if (row.status !== "passed" && install.execution.kind === "process") invalid("install ran without a passed dependency prefetch");
  if (install.status === "not-assessed" && install.diagnostic.reasonCode.startsWith("prefetch-") && (row.status === "passed" || install.diagnostic.reasonCode !== row.reasonCode)) invalid("dependency prefetch diagnostic binding");
}

function aggregate(stages: readonly StageReceiptV1[], cleanup: DisposableCleanupReceipt): ReadinessExecutionV1["status"] {
  if (cleanup.status === "failed" || stages.some((stage) => stage.status === "failed")) return "failed";
  if (cleanup.status === "not-required" && stages.some((stage) => stage.execution.kind !== "not-run")) return "failed";
  return stages.every((stage) => stage.status === "passed") && cleanup.status === "passed" ? "passed" : "not-assessed";
}
function safeSource(state: ReceiptState, source: SourceSentinelV1): SourceSentinelV1 {
  return { ...structuredClone(source), sourceRoot: state.registry.redact(source.sourceRoot) };
}
function safeCleanup(state: ReceiptState, input: DisposableCleanupReceipt): DisposableCleanupReceipt {
  if (input.status === "not-required") return { ...input, reason: state.registry.redact(input.reason) };
  if (!("source" in input)) return { ...input, root: input.root === null ? null : state.registry.redact(input.root), reason: state.registry.redact(input.reason), falsifier: state.registry.redact(input.falsifier) };
  const source = input.source.status === "passed"
    ? { status: "passed" as const, before: safeSource(state, input.source.before), after: safeSource(state, input.source.after) }
    : { ...input.source, before: safeSource(state, input.source.before), ...(input.source.after === undefined ? {} : { after: safeSource(state, input.source.after) }), reason: state.registry.redact(input.source.reason), falsifier: state.registry.redact(input.source.falsifier) };
  return {
    ...input, root: state.registry.redact(input.root), source,
    removal: input.removal.status === "removed" ? { status: "removed" }
      : { ...input.removal, reasonCode: state.registry.redact(input.removal.reasonCode), reason: state.registry.redact(input.removal.reason), falsifier: state.registry.redact(input.removal.falsifier) },
  };
}
function safeReceipt(state: ReceiptState, input: StageReceiptV1): StageReceiptV1 {
  const receipt = structuredClone(input);
  receipt.provenance = safeProvenance(state, receipt.provenance);
  receipt.authority = safeAuthority(state, receipt.authority);
  if (receipt.command) {
    receipt.command.bin = state.registry.redact(receipt.command.bin);
    receipt.command.args = receipt.command.args.map((arg) => state.registry.redact(arg));
    receipt.command.plannedCwd = state.registry.redact(receipt.command.plannedCwd);
    receipt.command.actualCwd = receipt.command.actualCwd === null ? null : state.registry.redact(receipt.command.actualCwd);
    receipt.command.source.path = state.registry.redact(receipt.command.source.path);
    if (receipt.command.source.pointer !== undefined) receipt.command.source.pointer = state.registry.redact(receipt.command.source.pointer);
  }
  if (receipt.toolchain) {
    receipt.toolchain.executable = state.registry.redact(receipt.toolchain.executable);
    receipt.toolchain.searchPath = receipt.toolchain.searchPath.map((path) => state.registry.redact(path));
    receipt.toolchain.requestedVersion = receipt.toolchain.requestedVersion === null ? null : state.registry.redact(receipt.toolchain.requestedVersion);
    receipt.toolchain.controller = Object.fromEntries(Object.entries(receipt.toolchain.controller).map(([key, value]) => [key, state.registry.redact(value)])) as ReadinessToolchainV1["controller"];
    const version = receipt.toolchain.observedVersion;
    receipt.toolchain.observedVersion = version.status === "observed"
      ? { status: "observed", version: state.registry.redact(version.version), provenance: state.registry.redact(version.provenance) }
      : { status: "not-assessed", ...diagnostic(state, { reasonCode: version.reasonCode, reason: version.reason, provenance: version.provenance, falsifier: version.falsifier }) };
  }
  if (receipt.status !== "passed") receipt.diagnostic = diagnostic(state, receipt.diagnostic);
  if (receipt.execution.kind === "process") receipt.execution.process = sanitizeProcess(state, receipt.execution.process, receipt.execution.limits);
  return receipt;
}
function safeExecution(state: ReceiptState, input: ReadinessExecutionV1): ReadinessExecutionV1 {
  assertPublicIdentities(state);
  // Version/status/time/hash fields are typed observations. Identity text is checked above;
  // it must never be silently exempted from the producer's known-value guard.
  return {
    ...input, source: safeSource(state, input.source), stages: input.stages.map((stage) => safeReceipt(state, stage)), cleanup: safeCleanup(state, input.cleanup),
    ...(input.copyOmissions === undefined ? {} : { copyOmissions: input.copyOmissions.map((row) => ({
      ...row, path: state.registry.redact(row.path), reason: state.registry.redact(row.reason), falsifier: state.registry.redact(row.falsifier),
    })) }),
    ...(input.dependencyPrefetch === undefined ? {} : { dependencyPrefetch: {
      ...input.dependencyPrefetch, manager: state.registry.redact(input.dependencyPrefetch.manager),
      reasonCode: state.registry.redact(input.dependencyPrefetch.reasonCode), reason: state.registry.redact(input.dependencyPrefetch.reason),
      falsifier: state.registry.redact(input.dependencyPrefetch.falsifier),
      lockfile: input.dependencyPrefetch.lockfile === null ? null : state.registry.redact(input.dependencyPrefetch.lockfile),
    } }),
  };
}

/** Exact plan-ID closure is mandatory before any receipt set can be serialized or called clean. */
export function closeReadinessExecutionV1(context: ReadinessReceiptContext, input: {
  binding: ReadinessPlanBindingV1;
  receipts: readonly StageReceiptV1[];
  cleanup: DisposableCleanupReceipt;
  copyOmissions?: readonly ReadinessCopyOmissionV1[];
  dependencyPrefetch?: ReadinessDependencyPrefetchV1;
}): ReadinessExecutionV1 {
  const state = stateOf(context);
  assertPublicIdentities(state);
  object(input.binding, ["schemaVersion", "planSha256", "source"]);
  if (input.binding.schemaVersion !== 1 || input.binding.planSha256 !== state.planSha256) invalid("plan hash binding");
  validateSource(input.binding.source);
  validateCleanup(input.cleanup, input.binding.source);
  const expected = executionExpectations(state);
  for (const receipt of input.receipts) validateStage(expected, receipt);
  const omissions = input.copyOmissions?.length ? structuredClone([...input.copyOmissions]).sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) : undefined;
  if (omissions) validateCopyOmissions(omissions);
  const value: ReadinessExecutionV1 = {
    schemaVersion: 1, kind: "harvey-audit-readiness-execution", planSha256: state.planSha256,
    source: structuredClone(input.binding.source),
    status: aggregate(input.receipts, input.cleanup), stages: structuredClone([...input.receipts]).sort((a, b) => a.stageId.localeCompare(b.stageId, "en")),
    cleanup: structuredClone(input.cleanup),
    ...(omissions ? { copyOmissions: omissions } : {}),
    ...(input.dependencyPrefetch ? { dependencyPrefetch: structuredClone(input.dependencyPrefetch) } : {}),
  };
  return immutable(validateReadinessExecutionV1(context, safeExecution(state, value)));
}

export function validateReadinessExecutionV1(context: ReadinessReceiptContext, input: unknown): ReadinessExecutionV1 {
  const state = stateOf(context);
  assertPublicIdentities(state);
  const execution = validateReadinessExecutionAgainstExpectationsV1(executionExpectations(state), input);
  for (const stage of execution.stages) if (stage.execution.kind === "process") assertContainmentIdentities(state, stage.execution.process.containment);
  return execution;
}

/** Pure evidence checks shared by the live producer and offline importer; never grants execution authority. */
export function validateReadinessExecutionAgainstExpectationsV1(expected: ExecutionExpectations, input: unknown, expectedSource?: SourceSentinelV1): ReadinessExecutionV1 {
  const row = object(input, ["schemaVersion", "kind", "planSha256", "source", "status", "stages", "cleanup"], ["copyOmissions", "dependencyPrefetch"]);
  if (row.schemaVersion !== 1 || row.kind !== "harvey-audit-readiness-execution" || row.planSha256 !== expected.originalPlanSha256 || !Array.isArray(row.stages)) invalid("execution version/plan binding");
  validateSource(row.source); validateCleanup(row.cleanup, row.source);
  if (row.copyOmissions !== undefined) {
    validateCopyOmissions(row.copyOmissions);
    // Only a disposable copy that was made can have left a link out of it.
    if (!Object.hasOwn(row.cleanup, "removal")) invalid("copy omissions without a disposable copy");
  }
  if (expectedSource !== undefined) { validateSource(expectedSource); if (!equal(row.source, expectedSource)) invalid("expected source binding"); }
  for (const stage of row.stages) validateStage(expected, stage);
  const stages = row.stages as StageReceiptV1[];
  if (row.dependencyPrefetch !== undefined) validateDependencyPrefetch(row.dependencyPrefetch, stages);
  else if (stages.some((stage) => stage.status === "not-assessed" && stage.diagnostic.reasonCode.startsWith("prefetch-"))) invalid("prefetch diagnostic without its prefetch record");
  const ids = stages.map((stage) => stage.stageId);
  const expectedIds = expected.stages.map((stage) => stage.id).sort((a, b) => a.localeCompare(b, "en"));
  if (!equal(ids, expectedIds)) invalid("missing, duplicate, unknown, or unordered stage receipt");
  for (const stage of stages) {
    if (stage.execution.kind === "install-lifecycle") {
      const fulfilledByStageId = stage.execution.fulfilledByStageId;
      const install = stages.find((candidate) => candidate.stageId === fulfilledByStageId);
      if (!install || install.kind !== "install" || install.status !== "passed" || install.execution.kind !== "process"
        || !equal([stage.execution.startedAt, stage.execution.endedAt, stage.execution.durationMs], [install.execution.process.startedAt, install.execution.process.endedAt, install.execution.process.durationMs])
        || !equal(stage.toolchain, install.toolchain)) invalid("missing successful install lifecycle parent");
    }
    if (stage.status === "not-assessed") {
      if (stage.blockedByStageIds.some((id) => stages.find((candidate) => candidate.stageId === id)?.status === "passed")) invalid("successful prerequisite marked blocked");
    } else if (stage.execution.kind !== "unverified" && stage.prerequisiteStageIds.some((id) => stages.find((candidate) => candidate.stageId === id)?.status !== "passed")) invalid("executed stage without successful prerequisite");
    if (stage.execution.kind === "process" && row.cleanup.root !== null && stage.command?.actualCwd) {
      const path = relative(row.cleanup.root, stage.command.actualCwd);
      if (isAbsolute(path) || path === ".." || path.startsWith(`..${sep}`)) invalid("executed cwd outside cleanup root");
      if ("startedAt" in row.cleanup && Date.parse(stage.execution.process.endedAt) > Date.parse(row.cleanup.startedAt)) invalid("cleanup before process evidence closes");
    }
  }
  if (row.status !== aggregate(stages, row.cleanup)) invalid("aggregate status");
  return input as ReadinessExecutionV1;
}

/** Revalidate at the final artifact boundary against the supported environment/error field set. */
export function serializeReadinessExecutionV1(context: ReadinessReceiptContext, input: unknown): string {
  assertPublicIdentities(stateOf(context));
  const value = validateReadinessExecutionV1(context, input);
  const safe = validateReadinessExecutionV1(context, safeExecution(stateOf(context), value));
  return JSON.stringify(safe, null, 2) + "\n";
}

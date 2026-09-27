import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import { READINESS_STAGE_KINDS, serializeReadinessPlanV1, validateReadinessPlanV1, type ReadinessPlanV1 } from "./audit-readiness.js";
import { parseReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { validateReadinessDeliveryV1, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import { validateFindings } from "./findings.js";
import { EXTERNAL_CORPUS, type CorpusInstallationPolicy } from "./scan/external-corpus.js";
import type { SourceSentinelV1 } from "./disposable-target.js";
import type { ReadinessPopulations } from "./readiness-conservation.js";

interface Diagnostic { reasonCode: string; reason: string; provenance: string[]; falsifier: string }
/** Retained bytes, including whitespace. Digests prove consistency, never execution authenticity. */
export interface CorpusBytesV1 { encoding: "base64"; data: string; bytes: number; sha256: string }
interface Interval { startedAt: string; endedAt: string }
interface CommandObservation {
  argv: string[];
  cwd: string;
  interval: Interval;
  outcome: { kind: "exited"; code: number } | { kind: "signalled"; signal: string } | ({ kind: "not-started" } & Diagnostic);
  stdout: CorpusBytesV1;
  stderr: CorpusBytesV1;
}
interface ToolIdentity {
  harveyRevision: string;
  harveySourceSha256: string;
  gitStatusSha256: string;
  entrypointSha256: string;
  controller: { node: string; platform: string; arch: string };
}
interface TargetToolchain {
  status: "observed";
  imageId: string;
  runtimeVersion: string;
  apiVersion: string;
  nodeVersion: string;
  searchPath: string[];
  executable: "npm" | "pnpm" | "yarn";
  version: string;
  controller: ToolIdentity["controller"];
  /** Authorized separately, before target admission, in the same immutable image and PATH. */
  probe: CommandObservation;
  scopeEvidence: CorpusBytesV1;
}
interface PreparedAdmission {
  state: "prepared";
  admittedAt: string;
  source: CorpusBytesV1;
  plan: CorpusBytesV1;
  cold: CorpusBytesV1;
  toolchain: TargetToolchain | ({ status: "not-assessed"; evidence: CorpusBytesV1 } & Diagnostic);
  command: { argv: string[]; cwd: string };
}
interface UnpreparedAdmission {
  state: "unprepared";
  constraints: Record<"source" | "toolchain" | "platform" | "lockfiles" | "scripts", Diagnostic>;
}
interface UnavailableAdmission extends Diagnostic {
  state: "unavailable";
  evidence: CorpusBytesV1;
}
interface TargetPin {
  slug: string;
  repo: string;
  revision: string;
  requestedStageKinds: typeof READINESS_STAGE_KINDS[number][];
  /** Historical corpus policy is retained as context; it grants no readiness authority. */
  priorInstallationPolicy: CorpusInstallationPolicy | null;
  admission: UnpreparedAdmission | PreparedAdmission | UnavailableAdmission;
}
export interface AuditReadinessCorpusManifestV1 {
  schemaVersion: 1;
  kind: "harvey-audit-readiness-corpus-manifest";
  state: "preparation" | "frozen";
  population: { source: "src/scan/external-corpus.ts"; sha256: string };
  tool: ToolIdentity | null;
  targets: TargetPin[];
}
interface AttemptBase {
  slug: string;
  tool: ToolIdentity;
  interval: Interval;
  producer: CommandObservation;
}
interface DeliveredAttempt extends AttemptBase {
  state: "delivered";
  sourceAfter: CorpusBytesV1;
  descriptor: CorpusBytesV1;
  execution: CorpusBytesV1;
  carrier: CorpusBytesV1;
}
interface UndeliveredAttempt extends AttemptBase, Diagnostic {
  state: "failed" | "not-assessed";
  evidence: CorpusBytesV1;
  /** Requested output slots are explicit even when a producer failed to write them. */
  retained: Record<"sourceAfter" | "descriptor" | "execution" | "carrier", CorpusBytesV1 | null>;
}
export type AuditReadinessCorpusAttemptV1 = DeliveredAttempt | UndeliveredAttempt;
export interface AuditReadinessCorpusObservationsV1 {
  schemaVersion: 1;
  kind: "harvey-audit-readiness-corpus-observations";
  manifestSha256: string;
  interval: Interval;
  attempts: AuditReadinessCorpusAttemptV1[];
}
type Distribution = Record<"passed" | "failed" | "not-assessed", number>;
interface TargetMeasurement {
  slug: string;
  revision: string;
  status: keyof Distribution;
  diagnostic: Diagnostic | null;
  planObserved: boolean;
  plannedPopulation: { workspaceIds: string[]; stageIds: string[]; workspaceStageEdges: { workspaceId: string; stageId: string }[] } | null;
  populations: ReadinessPopulations | null;
  workspaces: Distribution;
  stages: Distribution;
  plannedExecutableStages: number;
  processAttempts: number;
  executedStages: number;
  installLifecycleReceipts: number;
  wallMs: number;
  producerRunnerMs: number;
  readinessRunnerMs: number;
  readinessIntervals: (Interval & { stageId: string })[];
}
const INTERPRETATION = {
  executionAuthenticity: "not-established",
  executionAuthority: "none",
  coldAuthenticity: "not-established-by-import",
  qualityScore: "not-defined",
  passRateThreshold: "not-defined",
  productRuling: "not-recorded",
  targetTestAssertions: "not-measured",
} as const;
const RISKS = [
  "Imported bytes and caller-pinned digests establish schema and declared bindings, not authentic execution or coldness.",
  "A process outcome does not count test assertions, prove quality improvement, or establish production deployability.",
  "Executable-stage coverage concerns only the observed plans; targets without a plan remain explicit unknown populations.",
  "Install-lifecycle receipts share the install process and do not add a second executed command or runner interval.",
  "UTC intervals depend on the observer clock; summed runner intervals can exceed elapsed wall time when targets overlap.",
  "Package-manager/runtime provisioning, image package caches, disabled target networking, and acquisition-network limits constrain this population.",
  "Historical installation policy does not grant readiness execution authority or repair conflicting package-manager evidence.",
  "No score, pass-rate threshold, or marketing ruling is supplied by this measurement.",
] as const;
interface AuditReadinessCorpusResultV1 {
  schemaVersion: 1;
  kind: "harvey-audit-readiness-corpus-result";
  manifest: CorpusBytesV1;
  observations: CorpusBytesV1;
  interpretation: typeof INTERPRETATION;
  falseInterpretationRisks: readonly string[];
  targets: TargetMeasurement[];
  summary: {
    attemptedTargets: number;
    planCoverage: { numerator: number; denominator: number };
    executableStageCoverage: { numerator: number; denominator: number; targetsWithoutPlans: string[] };
    targets: Distribution;
    workspaces: Distribution;
    stages: Distribution;
    processAttempts: number;
    installLifecycleReceipts: number;
    wallMs: number;
    targetWallSumMs: number;
    producerRunnerMs: number;
    readinessRunnerMs: number;
    readinessWallUnionMs: number;
  };
}

const SHA = /^[a-f0-9]{64}$/;
const REVISION = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const VERSION = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const EMPTY_SHA = createHash("sha256").digest("hex");
function invalid(part: string): never { throw new Error(`Invalid readiness corpus: ${part}.`); }
function object(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("object shape");
  const row = value as Record<string, unknown>;
  if (Object.keys(row).length !== keys.length || keys.some((key) => !Object.hasOwn(row, key))) invalid("object fields");
  return row;
}
function text(value: unknown): asserts value is string { if (typeof value !== "string" || !value.trim() || value.includes("\0")) invalid("text"); }
function sha(value: unknown): asserts value is string { if (typeof value !== "string" || !SHA.test(value)) invalid("sha256"); }
function integer(value: unknown, minimum = 0): asserts value is number { if (!Number.isSafeInteger(value) || (value as number) < minimum) invalid("integer"); }
function texts(value: unknown, nonempty = true): asserts value is string[] {
  if (!Array.isArray(value) || (nonempty && !value.length)) invalid("text population");
  value.forEach(text);
}
function timestamp(value: unknown): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) invalid("timestamp");
}
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, "en")).map(([key, nested]) => [key, canonical(nested)]));
  return value;
}
function equal(a: unknown, b: unknown): boolean { return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b)); }
function hash(value: string | Buffer): string { return createHash("sha256").update(value).digest("hex"); }
function freeze<T>(value: T): T {
  if (value && typeof value === "object") { Object.values(value).forEach(freeze); Object.freeze(value); }
  return value;
}
function json(value: string): unknown { try { return JSON.parse(value) as unknown; } catch { return invalid("JSON syntax"); } }
/** Use for retained files, not reconstructed JSON objects. */
export function retainCorpusBytesV1(bytes: Buffer): CorpusBytesV1 {
  return { encoding: "base64", data: bytes.toString("base64"), bytes: bytes.length, sha256: hash(bytes) };
}
function bytes(value: unknown): Buffer {
  const row = object(value, ["encoding", "data", "bytes", "sha256"]);
  integer(row.bytes); sha(row.sha256);
  if (row.encoding !== "base64" || typeof row.data !== "string") invalid("retained encoding");
  const decoded = Buffer.from(row.data, "base64");
  if (decoded.toString("base64") !== row.data || decoded.length !== row.bytes || hash(decoded) !== row.sha256) invalid("retained byte binding");
  return decoded;
}
function utf8(value: unknown): string {
  const decoded = bytes(value);
  const result = decoded.toString("utf8");
  if (!Buffer.from(result, "utf8").equals(decoded)) invalid("JSON UTF-8 encoding");
  return result;
}
function diagnostic(value: Record<string, unknown>): void {
  for (const key of ["reasonCode", "reason", "falsifier"]) text(value[key]);
  texts(value.provenance);
}
function interval(value: unknown): asserts value is Interval {
  const row = object(value, ["startedAt", "endedAt"]);
  timestamp(row.startedAt); timestamp(row.endedAt);
  if (Date.parse(row.endedAt) < Date.parse(row.startedAt)) invalid("interval ordering");
}
function milliseconds(value: Interval): number { return Date.parse(value.endedAt) - Date.parse(value.startedAt); }
function contains(outer: Interval, inner: Interval): void {
  if (Date.parse(inner.startedAt) < Date.parse(outer.startedAt) || Date.parse(inner.endedAt) > Date.parse(outer.endedAt)) invalid("interval outside independent observation");
}
function command(value: unknown): asserts value is CommandObservation {
  const row = object(value, ["argv", "cwd", "interval", "outcome", "stdout", "stderr"]);
  texts(row.argv); text(row.cwd); interval(row.interval); bytes(row.stdout); bytes(row.stderr);
  if (!isAbsolute(row.cwd)) invalid("command cwd");
  const outcome = row.outcome as Record<string, unknown> | null;
  if (outcome?.kind === "exited") { object(outcome, ["kind", "code"]); integer(outcome.code); if (outcome.code > 255) invalid("exit code"); }
  else if (outcome?.kind === "signalled") { object(outcome, ["kind", "signal"]); text(outcome.signal); if (!/^SIG[A-Z0-9]+$/.test(outcome.signal)) invalid("exit signal"); }
  else { object(outcome, ["kind", "reasonCode", "reason", "provenance", "falsifier"]); if (outcome?.kind !== "not-started") invalid("process outcome"); diagnostic(outcome); }
}
function controller(value: unknown): void {
  const row = object(value, ["node", "platform", "arch"]);
  text(row.node); text(row.platform); text(row.arch);
  if (!VERSION.test(row.node) || !["linux", "darwin", "win32", "freebsd", "openbsd", "aix", "sunos", "android"].includes(row.platform)
    || !["x64", "arm64", "arm", "ia32", "ppc64", "s390x", "riscv64", "loong64"].includes(row.arch)) invalid("unknown controller identity");
}
function tool(value: unknown): asserts value is ToolIdentity {
  const row = object(value, ["harveyRevision", "harveySourceSha256", "gitStatusSha256", "entrypointSha256", "controller"]);
  text(row.harveyRevision); sha(row.harveySourceSha256); sha(row.gitStatusSha256); sha(row.entrypointSha256); controller(row.controller);
  if (!REVISION.test(row.harveyRevision) || row.gitStatusSha256 !== EMPTY_SHA) invalid("moving or dirty Harvey tool identity");
}
function pinPopulation(): Omit<TargetPin, "admission">[] {
  return EXTERNAL_CORPUS.map((target) => ({
    slug: target.slug, repo: target.repo, revision: target.commit, requestedStageKinds: [...READINESS_STAGE_KINDS],
    priorInstallationPolicy: target.installationPolicy ? structuredClone(target.installationPolicy) : null,
  })).sort((a, b) => a.slug.localeCompare(b.slug, "en"));
}
function population(): AuditReadinessCorpusManifestV1["population"] {
  return { source: "src/scan/external-corpus.ts", sha256: hash(JSON.stringify(canonical(pinPopulation()))) };
}

/** Enumerate before execution. Unobserved constraints cannot qualify a measurement. */
export function createAuditReadinessCorpusPreparationV1(): AuditReadinessCorpusManifestV1 {
  return freeze({
    schemaVersion: 1, kind: "harvey-audit-readiness-corpus-manifest", state: "preparation", population: population(), tool: null,
    targets: pinPopulation().map((pin) => ({ ...pin, admission: {
      state: "unprepared" as const,
      constraints: Object.fromEntries(["source", "toolchain", "platform", "lockfiles", "scripts"].map((name) => [name, {
        reasonCode: `${name}-not-observed`, reason: `${name} constraints have not been observed for ${pin.repo}@${pin.revision} in an authorized cold preparation.`,
        provenance: ["src/scan/external-corpus.ts immutable target population; readiness preparation only"],
        falsifier: `Retain ${name} evidence for this exact target revision before admitting a cold attempt.`,
      }])) as UnpreparedAdmission["constraints"],
    } })),
  });
}
function source(value: unknown, target: TargetPin): SourceSentinelV1 {
  const row = object(json(utf8(value)), ["schemaVersion", "sourceRoot", "contentSha256", "entries", "bytes", "git"]);
  if (row.schemaVersion !== 1) invalid("source version");
  text(row.sourceRoot); sha(row.contentSha256); integer(row.entries, 1); integer(row.bytes);
  const git = object(row.git, ["status", "head", "statusSha256"]); sha(git.statusSha256);
  if (!isAbsolute(row.sourceRoot) || git.status !== "present" || git.head !== target.revision || git.statusSha256 !== EMPTY_SHA) invalid("moving target revision/source Git state");
  return row as unknown as SourceSentinelV1;
}
function prepared(target: TargetPin, expectedTool: ToolIdentity): { plan: ReadinessPlanV1; source: SourceSentinelV1 } {
  const row = object(target.admission, ["state", "admittedAt", "source", "plan", "cold", "toolchain", "command"]);
  timestamp(row.admittedAt);
  const retainedSource = source(row.source, target);
  const plan = validateReadinessPlanV1(json(utf8(row.plan)));
  if (!plan.workspaces.length || !plan.stages.length) invalid("zero plan denominator");
  const invocation = object(row.command, ["argv", "cwd"]); texts(invocation.argv); text(invocation.cwd);
  if (!isAbsolute(invocation.cwd) || !invocation.argv.some((arg) => /(?:^|\/)run-audit\.ts$/.test(arg)) || !invocation.argv.includes("--readiness-execute-out") || !invocation.argv.includes("--findings-out")
    || !invocation.argv.includes(retainedSource.sourceRoot)) invalid("requested readiness producer command");
  const cold = object(json(utf8(row.cold)), ["sourceRoot", "sourceContentSha256", "freshSource", "reusedReadinessOutputs", "reusedDependencyOutputs", "targetNetwork", "packageCache", "acquisitionNetwork", "limitations", "provenance"]);
  if (cold.sourceRoot !== retainedSource.sourceRoot || cold.sourceContentSha256 !== retainedSource.contentSha256 || cold.freshSource !== true
    || cold.reusedReadinessOutputs !== false || cold.reusedDependencyOutputs !== false || cold.targetNetwork !== "none"
    || !["empty", "preprovisioned-in-image"].includes(cold.packageCache as string) || !["enabled", "disabled", "not-assessed"].includes(cold.acquisitionNetwork as string)) invalid("cold source/output/cache/network observations");
  texts(cold.limitations); texts(cold.provenance);
  const chain = row.toolchain as Record<string, unknown> | null;
  if (chain?.status === "not-assessed") {
    object(chain, ["status", "evidence", "reasonCode", "reason", "provenance", "falsifier"]); diagnostic(chain); bytes(chain.evidence);
  } else {
    object(chain, ["status", "imageId", "runtimeVersion", "apiVersion", "nodeVersion", "searchPath", "executable", "version", "controller", "probe", "scopeEvidence"]);
    if (chain?.status !== "observed") invalid("unknown target tool identity");
    for (const key of ["imageId", "runtimeVersion", "apiVersion", "nodeVersion", "executable", "version"]) text(chain[key]);
    if (!/^sha256:[a-f0-9]{64}$/.test(chain.imageId as string) || !VERSION.test(chain.runtimeVersion as string) || !VERSION.test(chain.nodeVersion as string)
      || !VERSION.test(chain.version as string) || !/^\d+\.\d+$/.test(chain.apiVersion as string) || !["npm", "pnpm", "yarn"].includes(chain.executable as string)) invalid("moving or unknown target tool identity");
    texts(chain.searchPath); if (chain.searchPath.some((path) => !isAbsolute(path)) || new Set(chain.searchPath).size !== chain.searchPath.length) invalid("toolchain search path");
    controller(chain.controller); command(chain.probe);
    if (!equal(chain.controller, expectedTool.controller) || !equal(chain.probe.argv, [chain.executable, "--version"])
      || chain.probe.outcome.kind !== "exited" || chain.probe.outcome.code !== 0 || utf8(chain.probe.stdout).trim() !== chain.version
      || Date.parse(chain.probe.interval.endedAt) > Date.parse(row.admittedAt)) invalid("independent version probe binding");
    const scope = object(json(utf8(chain.scopeEvidence)), ["imageId", "runtimeVersion", "apiVersion", "nodeVersion", "searchPath", "executable", "controller", "probeStdoutSha256", "probeStderrSha256"]);
    for (const key of ["imageId", "runtimeVersion", "apiVersion", "nodeVersion", "searchPath", "executable", "controller"]) if (!equal(scope[key], chain[key])) invalid("independent tool scope observation");
    if (scope.probeStdoutSha256 !== chain.probe.stdout.sha256 || scope.probeStderrSha256 !== chain.probe.stderr.sha256) invalid("version probe byte binding");
    if (plan.packageManager.status !== "selected" || chain.executable !== plan.packageManager.manager
      || (plan.packageManager.requestedVersion !== undefined && chain.version !== plan.packageManager.requestedVersion)) invalid("plan/toolchain selection binding");
  }
  return { plan, source: retainedSource };
}

export function parseAuditReadinessCorpusManifestV1(manifestJson: string, expectedSha256: string): AuditReadinessCorpusManifestV1 {
  sha(expectedSha256);
  if (hash(manifestJson) !== expectedSha256) invalid("changed manifest bytes");
  const row = object(json(manifestJson), ["schemaVersion", "kind", "state", "population", "tool", "targets"]);
  if (row.schemaVersion !== 1 || row.kind !== "harvey-audit-readiness-corpus-manifest" || !["preparation", "frozen"].includes(row.state as string)) invalid("manifest version/state");
  if (!equal(row.population, population()) || !Array.isArray(row.targets) || !row.targets.length) invalid("complete pinned corpus population / zero denominator");
  if (row.state === "preparation") { if (row.tool !== null) invalid("preparation tool assertion"); }
  else tool(row.tool);
  const pins = pinPopulation();
  if (row.targets.length !== pins.length) invalid("omitted target population");
  for (const [index, item] of row.targets.entries()) {
    const target = object(item, ["slug", "repo", "revision", "requestedStageKinds", "priorInstallationPolicy", "admission"]);
    const { admission, ...pin } = target;
    if (!equal(pin, pins[index])) invalid("moving, duplicate, omitted, or unordered target pin");
    const state = (admission as Record<string, unknown> | null)?.state;
    if (row.state === "preparation") {
      const pending = object(admission, ["state", "constraints"]);
      if (state !== "unprepared") invalid("preparation admission");
      const constraints = object(pending.constraints, ["source", "toolchain", "platform", "lockfiles", "scripts"]);
      for (const value of Object.values(constraints)) diagnostic(object(value, ["reasonCode", "reason", "provenance", "falsifier"]));
    } else if (state === "prepared") prepared(item as TargetPin, row.tool as ToolIdentity);
    else {
      const unavailable = object(admission, ["state", "reasonCode", "reason", "provenance", "falsifier", "evidence"]);
      if (state !== "unavailable") invalid("unobserved constraints cannot qualify a frozen manifest");
      diagnostic(unavailable); if (!bytes(unavailable.evidence).length) invalid("unavailable admission evidence");
    }
  }
  return freeze(row as unknown as AuditReadinessCorpusManifestV1);
}

const distribution = (): Distribution => ({ passed: 0, failed: 0, "not-assessed": 0 });
function aggregate(statuses: readonly (keyof Distribution)[]): keyof Distribution {
  return statuses.includes("failed") ? "failed" : statuses.length && statuses.every((status) => status === "passed") ? "passed" : "not-assessed";
}
function deliveryFor(target: TargetPin, attempt: DeliveredAttempt, identity: ToolIdentity): ReadinessEvidenceDeliveryV1 {
  if (target.admission.state !== "prepared") invalid("unavailable target claims delivered execution");
  const admission = target.admission;
  const input = prepared(target, identity);
  const after = source(attempt.sourceAfter, target);
  if (!equal(after, input.source)) invalid("moving target source hash or sentinel");
  const descriptorJson = utf8(attempt.descriptor), executionJson = utf8(attempt.execution);
  const expected = {
    descriptorSha256: attempt.descriptor.sha256, executionSha256: attempt.execution.sha256,
    originalPlanSha256: hash(serializeReadinessPlanV1(input.plan)), sourceContentSha256: input.source.contentSha256, sourceGitHead: target.revision,
  };
  const pair = parseReadinessArtifactsV1({ descriptorJson, executionJson }, { ...expected, originalPlan: input.plan });
  if (!equal(pair.descriptor.source, input.source)) invalid("source sentinel/pair binding");
  const carrier = json(utf8(attempt.carrier));
  const valid = validateFindings(carrier);
  if (!valid.ok) invalid(`carrier schema: ${valid.errors.join("; ")}`);
  const carried = (carrier as { readiness?: unknown; meta: { commit: string } });
  if (carried.meta.commit !== target.revision) invalid("carrier target revision");
  const delivery = validateReadinessDeliveryV1(carried.readiness, expected);
  if (delivery.state !== "available" || delivery.artifacts.descriptorJson !== descriptorJson || delivery.artifacts.executionJson !== executionJson) invalid("full carrier/pair byte binding");
  if (delivery.rawPlanExport.status !== "ready") invalid("retained raw plan was not cleared by its producer for export");
  if (!equal(attempt.producer.argv, admission.command.argv) || attempt.producer.cwd !== admission.command.cwd
    || Date.parse(attempt.interval.startedAt) < Date.parse(admission.admittedAt)) invalid("pre-attempt command/admission binding");
  for (const receipt of delivery.execution.stages) {
    if (receipt.execution.kind === "not-run" || receipt.execution.kind === "unverified") {
      contains(attempt.producer.interval, { startedAt: receipt.execution.assessedAt, endedAt: receipt.execution.assessedAt });
    }
    if (receipt.execution.kind !== "process") continue;
    const chain = admission.toolchain;
    const process = receipt.execution.process;
    if (chain.status !== "observed" || !receipt.toolchain || process.containment.kind !== "docker-pid-namespace") invalid("unknown executed tool identity");
    if (!equal(receipt.toolchain.controller, identity.controller) || !equal(receipt.toolchain.searchPath, chain.searchPath)
      || receipt.toolchain.executable !== chain.executable || process.containment.imageId !== chain.imageId
      || process.containment.runtimeVersion !== chain.runtimeVersion || process.containment.apiVersion !== chain.apiVersion
      || (process.containment.observerNodeVersion !== null && process.containment.observerNodeVersion !== chain.nodeVersion)
      || (receipt.toolchain.observedVersion.status === "observed" && receipt.toolchain.observedVersion.version !== chain.version)) invalid("mixed executed tool identity");
    contains(attempt.producer.interval, { startedAt: process.startedAt, endedAt: process.endedAt });
  }
  if ("startedAt" in delivery.execution.cleanup) contains(attempt.producer.interval, delivery.execution.cleanup);
  return delivery;
}
function measureAttempt(target: TargetPin, input: unknown, identity: ToolIdentity): TargetMeasurement {
  const state = (input as Record<string, unknown> | null)?.state;
  const common = ["slug", "tool", "interval", "producer", "state"];
  const row = object(input, [...common, ...(state === "delivered" ? ["sourceAfter", "descriptor", "execution", "carrier"] : ["reasonCode", "reason", "provenance", "falsifier", "evidence", "retained"])]);
  if (row.slug !== target.slug) invalid("omitted, duplicate, unknown, or unordered attempt identity");
  tool(row.tool); interval(row.interval); command(row.producer);
  if (!equal(row.tool, identity)) invalid("mixed Harvey tool identity");
  contains(row.interval, row.producer.interval);
  const result: TargetMeasurement = {
    slug: target.slug, revision: target.revision, status: "not-assessed", diagnostic: null, planObserved: target.admission.state === "prepared",
    plannedPopulation: null, populations: null, workspaces: distribution(), stages: distribution(), plannedExecutableStages: 0, processAttempts: 0, executedStages: 0,
    installLifecycleReceipts: 0, wallMs: milliseconds(row.interval), producerRunnerMs: row.producer.outcome.kind === "not-started" ? 0 : milliseconds(row.producer.interval),
    readinessRunnerMs: 0, readinessIntervals: [],
  };
  if (target.admission.state === "prepared") {
    const { plan } = prepared(target, identity);
    if (!equal(row.producer.argv, target.admission.command.argv) || row.producer.cwd !== target.admission.command.cwd
      || Date.parse(row.interval.startedAt) < Date.parse(target.admission.admittedAt)) invalid("pre-attempt command/admission binding");
    result.plannedExecutableStages = plan.stages.filter((stage) => stage.assessment === "planned").length;
    result.plannedPopulation = {
      workspaceIds: plan.workspaces.map((workspace) => workspace.id), stageIds: plan.stages.map((stage) => stage.id),
      workspaceStageEdges: plan.workspaces.flatMap((workspace) => workspace.stageIds.map((stageId) => ({ workspaceId: workspace.id, stageId }))),
    };
  }
  if (state !== "delivered") {
    if (state !== "failed" && state !== "not-assessed") invalid("attempt state");
    diagnostic(row); if (!bytes(row.evidence).length) invalid("missing failed/not-assessed evidence");
    const retained = object(row.retained, ["sourceAfter", "descriptor", "execution", "carrier"]);
    for (const value of Object.values(retained)) if (value !== null) bytes(value);
    if (target.admission.state === "prepared" && retained.sourceAfter !== null
      && !equal(source(retained.sourceAfter, target), source(target.admission.source, target))) invalid("moving target source hash or sentinel");
    // Retaining a failed delivery is mandatory, but it is never counted as schema-valid receipts.
    if (target.admission.state === "unavailable" && !equal(row.evidence, target.admission.evidence)) invalid("unavailable admission/attempt evidence binding");
    const failedProducer = row.producer.outcome.kind === "signalled" || (row.producer.outcome.kind === "exited" && row.producer.outcome.code !== 0);
    result.status = failedProducer ? "failed" : state;
    result.diagnostic = { reasonCode: row.reasonCode as string, reason: row.reason as string, provenance: row.provenance as string[], falsifier: row.falsifier as string };
    if (target.admission.state === "prepared") {
      const { plan } = prepared(target, identity);
      result.workspaces["not-assessed"] = plan.workspaces.length;
      result.stages["not-assessed"] = plan.stages.length;
    }
    return result;
  }
  if (row.producer.outcome.kind === "not-started") invalid("unstarted producer claims delivered evidence");
  const delivery = deliveryFor(target, row as unknown as DeliveredAttempt, identity);
  const producerFailed = row.producer.outcome.kind !== "exited" || row.producer.outcome.code !== 0;
  result.status = producerFailed ? "failed" : delivery.status;
  if (producerFailed) result.diagnostic = { reasonCode: "producer-process-failed", reason: "The retained audit producer did not exit successfully; its readiness delivery is retained independently.", provenance: ["attempt.producer.outcome"], falsifier: "Repeat the exact admitted command and inspect its actual successful close outcome and complete outputs." };
  result.populations = delivery.populations;
  for (const receipt of delivery.execution.stages) {
    result.stages[receipt.status] += 1;
    if (receipt.execution.kind === "install-lifecycle") result.installLifecycleReceipts += 1;
    if (receipt.execution.kind !== "process") continue;
    const process = receipt.execution.process;
    result.processAttempts += 1;
    if (process.containment.kind === "docker-pid-namespace" && process.containment.targetWork === "begun") result.executedStages += 1;
    const timing = { stageId: receipt.stageId, startedAt: process.startedAt, endedAt: process.endedAt };
    result.readinessIntervals.push(timing);
    result.readinessRunnerMs += milliseconds(timing);
  }
  const statuses = new Map(delivery.execution.stages.map((receipt) => [receipt.stageId, receipt.status]));
  for (const workspace of delivery.descriptor.workspaces) result.workspaces[aggregate(workspace.stageIds.map((id) => statuses.get(id)!))] += 1;
  return result;
}

/** Validate one retained attempt before adding it to the complete population; never runs a target. */
export function validateAuditReadinessCorpusAttemptV1(manifest: AuditReadinessCorpusManifestV1, input: unknown): AuditReadinessCorpusAttemptV1 {
  const manifestJson = JSON.stringify(manifest);
  const checked = parseAuditReadinessCorpusManifestV1(manifestJson, hash(manifestJson));
  if (checked.state !== "frozen" || checked.tool === null) invalid("preparation is not a measurement admission");
  const slug = (input as Record<string, unknown> | null)?.slug;
  const target = checked.targets.find((candidate) => candidate.slug === slug);
  if (!target) invalid("attempt target not in manifest");
  measureAttempt(target, input, checked.tool);
  return freeze(structuredClone(input as AuditReadinessCorpusAttemptV1));
}
function unionMilliseconds(intervals: readonly Interval[]): number {
  const ordered = intervals.map((value) => [Date.parse(value.startedAt), Date.parse(value.endedAt)] as const).sort((a, b) => a[0] - b[0]);
  let total = 0, start = 0, end = 0;
  for (const [left, right] of ordered) {
    if (left > end) { total += end - start; start = left; end = right; }
    else end = Math.max(end, right);
  }
  return total + end - start;
}
/** All totals are recomputed from exact retained upstream artifacts and independent observer intervals. */
export function measureAuditReadinessCorpusV1(input: { manifestJson: string; manifestSha256: string; observationsJson: string; observationsSha256: string }): AuditReadinessCorpusResultV1 {
  object(input, ["manifestJson", "manifestSha256", "observationsJson", "observationsSha256"]);
  const manifest = parseAuditReadinessCorpusManifestV1(input.manifestJson, input.manifestSha256);
  if (manifest.state !== "frozen" || manifest.tool === null) invalid("preparation cannot qualify a cold measurement");
  sha(input.observationsSha256);
  if (hash(input.observationsJson) !== input.observationsSha256) invalid("changed observation bytes");
  const observed = object(json(input.observationsJson), ["schemaVersion", "kind", "manifestSha256", "interval", "attempts"]);
  if (observed.schemaVersion !== 1 || observed.kind !== "harvey-audit-readiness-corpus-observations" || observed.manifestSha256 !== input.manifestSha256) invalid("observations version/manifest binding");
  interval(observed.interval);
  if (!Array.isArray(observed.attempts) || observed.attempts.length !== manifest.targets.length) invalid("omitted failed/not-assessed attempts or zero denominator");
  const attempts = observed.attempts as AuditReadinessCorpusObservationsV1["attempts"];
  const targets = manifest.targets.map((target, index) => {
    const attempt = attempts[index]!;
    const result = measureAttempt(target, attempt, manifest.tool!);
    contains(observed.interval as Interval, attempt.interval);
    return result;
  });
  const summary: AuditReadinessCorpusResultV1["summary"] = {
    attemptedTargets: targets.length,
    planCoverage: { numerator: targets.filter((target) => target.planObserved).length, denominator: targets.length },
    executableStageCoverage: { numerator: 0, denominator: 0, targetsWithoutPlans: targets.filter((target) => !target.planObserved).map((target) => target.slug) },
    targets: distribution(), workspaces: distribution(), stages: distribution(), processAttempts: 0, installLifecycleReceipts: 0,
    wallMs: milliseconds(observed.interval), targetWallSumMs: 0, producerRunnerMs: 0, readinessRunnerMs: 0,
    readinessWallUnionMs: unionMilliseconds(targets.flatMap((target) => target.readinessIntervals)),
  };
  for (const target of targets) {
    summary.targets[target.status] += 1;
    for (const status of ["passed", "failed", "not-assessed"] as const) { summary.workspaces[status] += target.workspaces[status]; summary.stages[status] += target.stages[status]; }
    summary.executableStageCoverage.numerator += target.executedStages;
    summary.executableStageCoverage.denominator += target.plannedExecutableStages;
    summary.processAttempts += target.processAttempts;
    summary.installLifecycleReceipts += target.installLifecycleReceipts;
    summary.targetWallSumMs += target.wallMs;
    summary.producerRunnerMs += target.producerRunnerMs;
    summary.readinessRunnerMs += target.readinessRunnerMs;
  }
  if (!summary.planCoverage.numerator || !summary.executableStageCoverage.denominator) invalid("zero observed plan or executable-stage denominator; retain the raw attempts without an admissible measurement");
  return freeze({ schemaVersion: 1, kind: "harvey-audit-readiness-corpus-result", manifest: retainCorpusBytesV1(Buffer.from(input.manifestJson)), observations: retainCorpusBytesV1(Buffer.from(input.observationsJson)), interpretation: { ...INTERPRETATION }, falseInterpretationRisks: [...RISKS], targets, summary });
}

/** The caller's manifest/observation digests are required again; a self-supplied result hash is insufficient. */
export function parseAuditReadinessCorpusResultV1(resultJson: string, expected: { manifestSha256: string; observationsSha256: string }): AuditReadinessCorpusResultV1 {
  object(expected, ["manifestSha256", "observationsSha256"]);
  const row = object(json(resultJson), ["schemaVersion", "kind", "manifest", "observations", "interpretation", "falseInterpretationRisks", "targets", "summary"]);
  if (row.schemaVersion !== 1 || row.kind !== "harvey-audit-readiness-corpus-result") invalid("result version");
  const rebuilt = measureAuditReadinessCorpusV1({ manifestJson: utf8(row.manifest), observationsJson: utf8(row.observations), ...expected });
  if (!equal(row, rebuilt)) invalid("changed result populations, costs, statuses, or interpretation");
  return rebuilt;
}

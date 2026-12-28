import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { parse as parseYaml } from "yaml";
import { readRecursiveSafe } from "../fs-walk.js";
import { inspectCorpusCacheSeed, type CorpusCacheSeedReadiness } from "../corpus-cache-preflight.js";
import type { SemgrepOutput } from "./semgrep.js";
import { canonicalizeSemgrepTime, SEMGREP_TIMEOUT_POLICY, SemgrepTimeoutTelemetryError, type SemgrepFixpointTimeout } from "./semgrep-time.js";
import type { MechanicalCacheMode } from "./mechanical-phase-cache.js";

export interface SemgrepFamily {
  id: string;
  configPath: string;
  cacheIdentity?: string;
}

export interface SemgrepFamilyCacheOptions {
  dir: string;
  mode: MechanicalCacheMode;
  targetRevision: string;
  targetTree: string;
  implementation: string;
  externalInputs: Record<string, string>;
  pathRoot?: string;
  onEvent?: (message: string) => void;
}

export interface SemgrepFamilyRecord {
  family: string;
  output: SemgrepOutput;
  cache: "hit" | "miss" | "recomputed";
  key: string;
  unitsExamined: number;
  execution?: SemgrepFamilyOutcomeReceipt;
}

export interface SemgrepCommandSemanticReceipt {
  status: "succeeded";
  attempt: number;
  argv: string[];
  loadedRuleIds: string[];
  resultCount: number;
  resultsSha256: string;
  scanned: string[];
  skipped: NonNullable<NonNullable<SemgrepOutput["paths"]>["skipped"]>;
  skippedRules: unknown[];
  errors: NonNullable<SemgrepOutput["errors"]>;
  loadedTaintRuleIds: string[];
  taintCoverage: "not-assessed" | "no-timeout-observed";
  applicability: SemgrepApplicabilityReceipt;
  diagnosticCensus: SemgrepAttemptDiagnosticCensus;
  components?: SemgrepPartitionSemanticReceipt[];
  semanticSha256: string;
}

export interface SemgrepApplicabilityPopulationReceipt {
  policy: "owned-rule-language-extension-candidates-v1";
  configSha256: string;
  ownedRuleIds: string[];
  rules: Array<{ ruleId: string; languages: string[] }>;
  candidatePaths: string[];
  unresolvedLanguages: string[];
  resolution: "resolved" | "unresolved";
  sha256: string;
}

export type SemgrepApplicabilityReceipt =
  | { status: "examined"; evidence: "loaded-rules-and-scanned-paths"; population: SemgrepApplicabilityPopulationReceipt }
  | { status: "proven-no-applicable-targets"; evidence: "independent-target-population"; population: SemgrepApplicabilityPopulationReceipt }
  | {
      status: "not-assessed";
      evidence: "engine-empty-with-candidates" | "selection-semantics-unresolved" | "owned-rules-not-loaded";
      population: SemgrepApplicabilityPopulationReceipt;
      reason: string;
      provenance: string[];
      falsifier: string;
    };

export interface SemgrepAttemptDiagnosticCensus {
  errorRecords: NonNullable<SemgrepOutput["errors"]>;
  errorPaths: string[];
  skippedRecords: NonNullable<NonNullable<SemgrepOutput["paths"]>["skipped"]>;
  skippedPaths: string[];
  fixpointTimeoutRecords: SemgrepFixpointTimeout[];
  fixpointTimeoutPaths: string[];
  loadedRuleCandidates: string[];
  loadedTaintRuleCandidates: string[];
  ruleAttribution: "unavailable-family-candidates-only";
}

export interface SemgrepPartitionPlanReceipt {
  ordinal: number;
  id: string;
  component: "log-remainder" | "log-isolated-file" | "complement";
  target: "<SEMGREP_ROUTING_VIEW:remainder>" | "<SEMGREP_TARGET_ROOT>" | string;
  configSha256: string;
  ownedRuleIds: string[];
  ownedTaintRuleIds: string[];
  argv: string[];
  route?: SemgrepRoutingManifestEntry;
  capsule?: SemgrepRoutedCapsuleReceipt;
}

export interface SemgrepPartitionSemanticReceipt extends Omit<SemgrepCommandSemanticReceipt, "attempt" | "components" | "loadedTaintRuleIds" | "taintCoverage"> {
  ordinal: number;
  id: string;
  component: SemgrepPartitionPlanReceipt["component"];
  target: SemgrepPartitionPlanReceipt["target"];
  configSha256: string;
  ownedRuleIds: string[];
  ownedTaintRuleIds: string[];
  route?: SemgrepRoutingManifestEntry;
  capsule?: SemgrepRoutedCapsuleReceipt;
}

export interface SemgrepRoutedCapsuleReceipt {
  policy: "content-addressed-target-config-v1";
  identitySha256: string;
  config: "<SEMGREP_ROUTED_CAPSULE>/config.yml";
  target: string;
}

export function semgrepRoutedCapsuleIdentity(configSha256: string, route: SemgrepRoutingManifestEntry): string {
  return digest({
    policy: "content-addressed-target-config-v1",
    configSha256,
    route: { path: route.path, bytes: route.bytes, contentSha256: route.contentSha256 },
  });
}

export interface SemgrepRoutingSelectorReceipt {
  extensions: ["js", "jsx", "ts", "tsx"];
  lowerExclusiveBytes: 81920;
  upperExclusiveBytes: 1000000;
  excludedDirectories: [".git", "node_modules"];
  order: "posix-relative-path";
}

export interface SemgrepRoutingManifestEntry {
  ordinal: number;
  path: string;
  type: "js" | "jsx" | "ts" | "tsx";
  bytes: number;
  contentSha256: string;
  component: string;
}

export interface SemgrepRoutingManifestReceipt {
  entries: SemgrepRoutingManifestEntry[];
  sha256: string;
}

export function comparePosixRelativePaths(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8"));
}

export interface SemgrepFamilyExecutionReceipt {
  ordinal: number;
  id: string;
  familyId: string;
  sourceKind: "registry-pack" | "local-config";
  sourceId: string;
  configSha256: string;
  ruleIds: string[];
  ownedRuleIds: string[];
  ownedTaintRuleIds: string[];
  loadedRuleIds: string[];
  loadedTaintRuleIds: string[];
  taintCoverage: "not-assessed" | "no-timeout-observed";
  excludedRuleIds: string[];
  applicabilityPopulation: SemgrepApplicabilityPopulationReceipt;
  sourceConfigSha256: string;
  semanticObjectSha256?: string;
  selector?: SemgrepRoutingSelectorReceipt;
  routingManifest?: SemgrepRoutingManifestReceipt;
  argv: string[];
  topology: "single-command-v1" | "rule-and-size-routed-file-capsule-v2";
  mergeAlgorithm: "single-command-v1" | "canonical-routed-semgrep-family-output-v1";
  partitions: SemgrepPartitionPlanReceipt[];
  verification: "single" | "paired-cold-exact" | "paired-topology-exact";
  status: "succeeded";
  attempts: SemgrepCommandSemanticReceipt[];
}

export interface SemgrepFamilyAssessmentReceipt extends Omit<SemgrepFamilyExecutionReceipt, "status"> {
  status: "not-applicable" | "not-assessed";
  reusable: boolean;
  applicability: Exclude<SemgrepApplicabilityReceipt, { status: "examined" }>;
}

export type SemgrepFamilyOutcomeReceipt = SemgrepFamilyExecutionReceipt | SemgrepFamilyAssessmentReceipt;

export type SemgrepPlannedFamilyReceipt = Omit<SemgrepFamilyExecutionReceipt, "loadedRuleIds" | "loadedTaintRuleIds" | "taintCoverage" | "status" | "attempts">;

export interface SemgrepPlannedExecutionReceipt {
  schema: 10;
  timeoutPolicy: typeof SEMGREP_TIMEOUT_POLICY;
  strategy: "globally-owned-partitioned-families";
  ownershipSha256: string;
  families: SemgrepPlannedFamilyReceipt[];
}

export interface SemgrepExecutionPlanReceipt {
  schema: 10;
  timeoutPolicy: typeof SEMGREP_TIMEOUT_POLICY;
  status: "succeeded";
  strategy: "globally-owned-partitioned-families";
  ownershipSha256: string;
  families: SemgrepFamilyExecutionReceipt[];
}

export interface SemgrepPartialExecutionPlanReceipt {
  schema: 10;
  timeoutPolicy: typeof SEMGREP_TIMEOUT_POLICY;
  status: "partial";
  strategy: "globally-owned-partitioned-families";
  ownershipSha256: string;
  families: SemgrepFamilyOutcomeReceipt[];
}

export type SemgrepExecutionOutcomeReceipt = SemgrepExecutionPlanReceipt | SemgrepPartialExecutionPlanReceipt;

export function assertSuccessfulSemgrepExecutionReceipt(value: unknown): asserts value is SemgrepExecutionPlanReceipt {
  const receipt = value as Partial<SemgrepExecutionPlanReceipt>;
  if (!receipt || receipt.schema !== 10 || receipt.timeoutPolicy !== SEMGREP_TIMEOUT_POLICY || receipt.status !== "succeeded"
    || receipt.strategy !== "globally-owned-partitioned-families" || !/^[a-f0-9]{64}$/.test(receipt.ownershipSha256 ?? "")
    || !Array.isArray(receipt.families) || receipt.families.length === 0) {
    throw new Error("successful Semgrep semantic execution receipt is missing, failed, or malformed");
  }
  receipt.families.forEach((family, ordinal) => {
    if (family.ordinal !== ordinal) throw new Error("Semgrep semantic execution receipt family ordinal is malformed");
    assertSuccessfulSemgrepFamilyExecutionReceipt(family, family.id);
  });
  const owned = receipt.families.flatMap((family) => family.ownedRuleIds);
  const duplicates = owned.filter((id, index) => owned.indexOf(id) !== index);
  if (duplicates.length > 0) throw new Error(`Semgrep semantic execution receipt has duplicate global ownership: ${[...new Set(duplicates)].join(", ")}`);
  const ownership = receipt.families.map(({ ordinal, id, sourceKind, sourceId, sourceConfigSha256, configSha256, ownedRuleIds, ownedTaintRuleIds, excludedRuleIds, semanticObjectSha256, selector, routingManifest, topology, mergeAlgorithm, partitions, verification, applicabilityPopulation }) => ({ ordinal, id, sourceKind, sourceId, sourceConfigSha256, configSha256, ownedRuleIds, ownedTaintRuleIds, excludedRuleIds, semanticObjectSha256, selector, routingManifest, topology, mergeAlgorithm, partitions, verification, applicabilityPopulation }));
  if (receipt.ownershipSha256 !== digest(ownership)) throw new Error("Semgrep semantic execution receipt ownership digest is invalid");
}

export interface SemgrepDiagnosticEvidence {
  schema: 4;
  errors: NonNullable<SemgrepOutput["errors"]>;
  skipped: NonNullable<NonNullable<SemgrepOutput["paths"]>["skipped"]>;
  sha256: string;
}

interface FamilyIdentity {
  targetRevision: string;
  targetTree: string;
  implementation: string;
  rules: string;
  plannedExecution: string;
  externalInputs: Record<string, string>;
  timeoutPolicy: typeof SEMGREP_TIMEOUT_POLICY;
}

interface FamilyArtifact {
  schema: 10;
  family: string;
  key: string;
  identity: FamilyIdentity;
  payloadDigest: string;
  unitsExamined: number;
  output: SemgrepOutput;
  execution: SemgrepFamilyOutcomeReceipt;
}

export interface SemgrepFamilyExecutionFailure {
  schema: 10;
  status: "failed";
  reusable: false;
  family: string;
  reason: string;
  mismatchFields: string[];
  rawEvidence?: unknown;
  timeoutTelemetry?: SemgrepFamilyTimeoutTelemetry[];
  attempts: Array<{
    attempt: number;
    components: Array<{ plan: SemgrepPartitionPlanReceipt; output: SemgrepOutput; receipt: SemgrepPartitionSemanticReceipt }>;
    merged: { output: SemgrepOutput; receipt: SemgrepCommandSemanticReceipt };
  }>;
}

interface FamilyFailureArtifact {
  schema: 10;
  reusable: false;
  family: string;
  key: string;
  identity: FamilyIdentity;
  failure: SemgrepFamilyExecutionFailure;
  payloadDigest: string;
}

export interface SemgrepFamilyTimeoutTelemetry {
  attempt: number;
  components: Array<{ id: string; fixpointTimeouts: SemgrepFixpointTimeout[] }>;
}

interface FamilyTimeoutTelemetryArtifact {
  schema: 10;
  reusable: false;
  family: string;
  key: string;
  identity: FamilyIdentity;
  telemetry: SemgrepFamilyTimeoutTelemetry;
  payloadDigest: string;
}

const TARGET_ROOT_TOKEN = "<SEMGREP_TARGET_ROOT>";
const CACHE_ROOT_TOKEN = "<SEMGREP_CACHE_ROOT>";
const SEMGREP_YAML_EXTENSIONS = new Set([".yml", ".yaml"]);

/** The execution-side loader: all local YAML configs Semgrep accepts, including nested configs. */
export function discoverLocalSemgrepFamilies(root: string): SemgrepFamily[] {
  return readRecursiveSafe(root)
    .filter((relative) => SEMGREP_YAML_EXTENSIONS.has(extname(relative).toLowerCase()))
    .sort()
    .map((relative) => ({
      id: `local-${relative.replaceAll(/[^a-zA-Z0-9.-]/g, "-").replace(/\.(?:yml|yaml)$/i, "")}`,
      configPath: join(root, relative),
    }));
}

/** Independent source-like yardstick: never derive expected configs from the execution loader. */
export function localSemgrepConfigYardstick(root: string): string[] {
  return readRecursiveSafe(root)
    .filter((relative) => /(?:^|\/)[^/]+\.(?:yml|yaml)$/i.test(relative))
    .sort()
    .map((relative) => join(root, relative));
}

function mapStrings<T>(value: T, map: (text: string) => string): T {
  if (typeof value === "string") return map(value) as T;
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, map)) as T;
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, mapStrings(item, map)])) as T;
  return value;
}

function canonicalizeRoot<T>(value: T, pathRoot: string | undefined, token: string): T {
  if (!pathRoot) return value;
  let real: string | undefined;
  try { real = realpathSync.native(pathRoot); } catch { real = undefined; }
  const roots = [...new Set([pathRoot, ...(real ? [real] : [])])].sort((a, b) => b.length - a.length);
  return mapStrings(value, (text) => roots.reduce((current, root) => current.replaceAll(root, token), text));
}

function materializeRoot<T>(value: T, pathRoot: string | undefined, token: string): T {
  if (!pathRoot) return value;
  return mapStrings(value, (text) => text.replaceAll(token, () => pathRoot));
}

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}`;
  return JSON.stringify(value);
}

function digest(value: unknown): string {
  return createHash("sha256").update(stable(value)).digest("hex");
}

function configuredTaintRuleIds(configPath: string): string[] {
  const parsed = parseYaml(readFileSync(configPath, "utf8")) as { rules?: unknown };
  if (!Array.isArray(parsed.rules)) throw new Error("Semgrep config rules population is malformed");
  return parsed.rules.filter((rule) => rule && typeof rule === "object" && (rule as { mode?: unknown }).mode === "taint")
    .map((rule) => (rule as { id?: unknown }).id)
    .filter((id): id is string => typeof id === "string" && id.length > 0)
    .sort();
}

function familyDirectory(id: string): string {
  return id.replaceAll(/[^a-zA-Z0-9.-]/g, "_");
}

function validateOutput(output: unknown, input: "raw" | "canonical" = "raw"): asserts output is SemgrepOutput {
  if (!output || typeof output !== "object") throw new Error("artifact output is missing");
  const value = output as SemgrepOutput;
  if (value.results !== undefined && !Array.isArray(value.results)) throw new Error("artifact results are malformed");
  if (value.errors !== undefined && !Array.isArray(value.errors)) throw new Error("artifact errors are malformed");
  if (!value.paths || !Array.isArray(value.paths.scanned) || !Array.isArray(value.paths.skipped)) throw new Error("artifact examined-path scope is incomplete");
  const time = canonicalizeSemgrepTime(value.time, undefined, input);
  if (input === "canonical" && time.fixpoint_timeouts.length > 0) throw new Error("canonical Semgrep output contains raw timeout telemetry");
}

function semanticReceiptPayload(receipt: Omit<SemgrepCommandSemanticReceipt, "status" | "attempt" | "semanticSha256">): unknown {
  return {
    argv: receipt.argv,
    loadedRuleIds: receipt.loadedRuleIds,
    resultCount: receipt.resultCount,
    resultsSha256: receipt.resultsSha256,
    scanned: receipt.scanned,
    skipped: receipt.skipped,
    skippedRules: receipt.skippedRules,
    errors: receipt.errors,
    ...(receipt.loadedTaintRuleIds === undefined ? {} : { loadedTaintRuleIds: receipt.loadedTaintRuleIds }),
    ...(receipt.taintCoverage === undefined ? {} : { taintCoverage: receipt.taintCoverage }),
    applicability: receipt.applicability,
    diagnosticCensus: receipt.diagnosticCensus,
    ...(receipt.components === undefined ? {} : { components: receipt.components }),
  };
}

function assertDiagnosticCensus(receipt: Partial<SemgrepCommandSemanticReceipt>): void {
  const census = receipt.diagnosticCensus;
  if (!census || !Array.isArray(census.errorRecords) || !Array.isArray(census.errorPaths)
    || !Array.isArray(census.skippedRecords) || !Array.isArray(census.skippedPaths)
    || !Array.isArray(census.fixpointTimeoutRecords) || !Array.isArray(census.fixpointTimeoutPaths)
    || !Array.isArray(census.loadedRuleCandidates) || !Array.isArray(census.loadedTaintRuleCandidates)
    || census.ruleAttribution !== "unavailable-family-candidates-only") {
    throw new Error("artifact diagnostic census is missing or malformed");
  }
  // refs #1368: retained rows get the producer's strict raw timeout schema (exact keys, non-empty
  // type/severity/message, positive spans). A rebuilt receipt hash proves only that the hash matches
  // the bytes, so before this a malformed row with a recomputed hash reached cache reuse and replay.
  let validated: SemgrepFixpointTimeout[];
  try {
    validated = canonicalizeSemgrepTime({ rules: [], fixpoint_timeouts: census.fixpointTimeoutRecords }).fixpoint_timeouts;
  } catch (error) {
    throw new SemgrepTimeoutTelemetryError(`artifact diagnostic census timeout record is malformed: ${error instanceof Error ? error.message : String(error)}`, census.fixpointTimeoutRecords);
  }
  if (stable(validated) !== stable(census.fixpointTimeoutRecords)) {
    throw new SemgrepTimeoutTelemetryError("artifact diagnostic census timeout record differs from its schema-validated form", census.fixpointTimeoutRecords);
  }
  const errorPaths = [...new Set(census.errorRecords.flatMap((row) => row.path ? [row.path] : []))].sort();
  const skippedPaths = [...new Set(census.skippedRecords.flatMap((row) => row.path ? [row.path] : []))].sort();
  const timeoutPaths = [...new Set(census.fixpointTimeoutRecords.map((row) => row.location.path))].sort();
  if (stable(errorPaths) !== stable(census.errorPaths) || stable(skippedPaths) !== stable(census.skippedPaths)
    || stable(timeoutPaths) !== stable(census.fixpointTimeoutPaths)
    || stable(census.errorRecords) !== stable(receipt.errors)
    || stable(census.skippedRecords) !== stable(receipt.skipped)
    || stable(census.loadedRuleCandidates) !== stable(receipt.loadedRuleIds)
    || (receipt.loadedTaintRuleIds !== undefined && stable(census.loadedTaintRuleCandidates) !== stable(receipt.loadedTaintRuleIds))) {
    throw new Error("artifact diagnostic census differs from its semantic receipt");
  }
}

function assertApplicabilityPopulation(value: unknown): asserts value is SemgrepApplicabilityPopulationReceipt {
  const population = value as Partial<SemgrepApplicabilityPopulationReceipt>;
  if (!population || population.policy !== "owned-rule-language-extension-candidates-v1"
    || !/^[a-f0-9]{64}$/.test(population.configSha256 ?? "")
    || !Array.isArray(population.ownedRuleIds) || !Array.isArray(population.rules)
    || !Array.isArray(population.candidatePaths) || !Array.isArray(population.unresolvedLanguages)
    || (population.resolution !== "resolved" && population.resolution !== "unresolved")
    || !/^[a-f0-9]{64}$/.test(population.sha256 ?? "")
    || population.rules.some((rule) => !rule || typeof rule.ruleId !== "string" || !Array.isArray(rule.languages)
      || rule.languages.some((language) => typeof language !== "string" || language.length === 0))
    || population.candidatePaths.some((path) => typeof path !== "string" || path.length === 0 || path.startsWith("/") || path.split("/").includes(".."))
    || population.unresolvedLanguages.some((language) => typeof language !== "string" || language.length === 0)
    || stable([...population.ownedRuleIds].sort()) !== stable(population.ownedRuleIds)
    || stable([...population.candidatePaths].sort(comparePosixRelativePaths)) !== stable(population.candidatePaths)
    || stable([...population.unresolvedLanguages].sort()) !== stable(population.unresolvedLanguages)
    || population.resolution !== (population.unresolvedLanguages.length === 0 ? "resolved" : "unresolved")) {
    throw new Error("Semgrep applicability population is missing or malformed");
  }
  const { sha256, ...body } = population as SemgrepApplicabilityPopulationReceipt;
  if (sha256 !== digest(body)) throw new Error("Semgrep applicability population digest is invalid");
}

function assertSemanticReceipt(receipt: Partial<SemgrepCommandSemanticReceipt>, expectedAttempt?: number, partition = false): void {
  assertDiagnosticCensus(receipt);
  assertApplicabilityPopulation(receipt.applicability?.population);
  if (receipt.status !== "succeeded" || (expectedAttempt !== undefined && receipt.attempt !== expectedAttempt)
    || !Array.isArray(receipt.argv) || !Array.isArray(receipt.loadedRuleIds) || !Array.isArray(receipt.scanned)
    || !Array.isArray(receipt.skipped) || !Array.isArray(receipt.skippedRules) || !Array.isArray(receipt.errors)
    || (!partition && (!Array.isArray(receipt.loadedTaintRuleIds) || (receipt.taintCoverage !== "not-assessed" && receipt.taintCoverage !== "no-timeout-observed")))
    || !receipt.applicability || !(["examined", "proven-no-applicable-targets", "not-assessed"] as const).includes(receipt.applicability.status)
    || (receipt.applicability.status === "examined" && receipt.applicability.evidence !== "loaded-rules-and-scanned-paths")
    || (receipt.applicability.status === "proven-no-applicable-targets" && receipt.applicability.evidence !== "independent-target-population")
    || (receipt.applicability.status === "not-assessed" && !["engine-empty-with-candidates", "selection-semantics-unresolved", "owned-rules-not-loaded"].includes(receipt.applicability.evidence))
    || !Number.isInteger(receipt.resultCount) || receipt.resultCount! < 0 || !/^[a-f0-9]{64}$/.test(receipt.resultsSha256 ?? "")
    || !/^[a-f0-9]{64}$/.test(receipt.semanticSha256 ?? "")
    || receipt.semanticSha256 !== digest(semanticReceiptPayload(receipt as SemgrepCommandSemanticReceipt))) {
    throw new Error("artifact successful semantic execution receipt is missing, failed, or malformed");
  }
  // refs #1368: the builder's timeout/coverage binding, re-applied to retained receipts. Timeout rows
  // present <=> taint coverage "not-assessed" (never upgraded to complete), which needs a loaded taint
  // candidate; a routed parent carries exactly its components' rows.
  if (!partition) {
    const timeouts = receipt.diagnosticCensus!.fixpointTimeoutRecords.length;
    if ((timeouts > 0) !== (receipt.taintCoverage === "not-assessed")
      || (receipt.taintCoverage === "not-assessed" && receipt.loadedTaintRuleIds!.length === 0)) {
      throw new SemgrepTimeoutTelemetryError("artifact timeout census differs from its declared taint coverage assessment", receipt.diagnosticCensus!.fixpointTimeoutRecords);
    }
    if (receipt.components !== undefined
      && receipt.components.reduce((total, component) => total + (component.diagnosticCensus?.fixpointTimeoutRecords?.length ?? 0), 0) !== timeouts) {
      throw new SemgrepTimeoutTelemetryError("artifact routed timeout census differs from the sum of its components", receipt.diagnosticCensus!.fixpointTimeoutRecords);
    }
  }
  if (receipt.applicability.status === "examined" && (receipt.loadedRuleIds.length === 0 || receipt.scanned.length === 0)) {
    throw new Error("artifact examined applicability receipt lacks loaded rules or scanned paths");
  }
  if (receipt.applicability.status === "proven-no-applicable-targets"
    && (receipt.scanned.length > 0 || receipt.resultCount! > 0 || receipt.errors.length > 0 || receipt.skipped.length > 0 || receipt.skippedRules.length > 0)) {
    throw new Error("artifact proven-no-applicable receipt contains engine output");
  }
  if (receipt.applicability.status === "proven-no-applicable-targets"
    && (receipt.applicability.population.resolution !== "resolved" || receipt.applicability.population.candidatePaths.length > 0)) {
    throw new Error("artifact no-applicable receipt lacks an independently proven empty population");
  }
  if (receipt.applicability.status === "not-assessed"
    && (!receipt.applicability.reason || receipt.applicability.provenance.length === 0 || !receipt.applicability.falsifier)) {
    throw new Error("artifact not-assessed applicability disclosure is incomplete");
  }
}

function assertSemgrepFamilyReceiptBinding(value: unknown, family: string): asserts value is SemgrepFamilyOutcomeReceipt {
  const receipt = value as Partial<SemgrepFamilyOutcomeReceipt>;
  if (!receipt || (receipt.status !== "succeeded" && receipt.status !== "not-applicable" && receipt.status !== "not-assessed")
    || receipt.familyId !== family || receipt.id !== family
    || !Number.isInteger(receipt.ordinal) || receipt.ordinal! < 0
    || (receipt.sourceKind !== "registry-pack" && receipt.sourceKind !== "local-config")
    || typeof receipt.sourceId !== "string" || receipt.sourceId.length === 0
    || !/^[a-f0-9]{64}$/.test(receipt.configSha256 ?? "") || !/^[a-f0-9]{64}$/.test(receipt.sourceConfigSha256 ?? "")
    || (receipt.semanticObjectSha256 !== undefined && !/^[a-f0-9]{64}$/.test(receipt.semanticObjectSha256))
    || !Array.isArray(receipt.argv) || receipt.argv.length === 0
    || (receipt.topology !== "single-command-v1" && receipt.topology !== "rule-and-size-routed-file-capsule-v2")
    || (receipt.mergeAlgorithm !== "single-command-v1" && receipt.mergeAlgorithm !== "canonical-routed-semgrep-family-output-v1")
    || !Array.isArray(receipt.partitions)
    || (receipt.verification !== "single" && receipt.verification !== "paired-cold-exact" && receipt.verification !== "paired-topology-exact")
    || !Array.isArray(receipt.ruleIds) || !Array.isArray(receipt.ownedRuleIds) || !Array.isArray(receipt.ownedTaintRuleIds)
    || !Array.isArray(receipt.loadedRuleIds) || !Array.isArray(receipt.loadedTaintRuleIds) || !Array.isArray(receipt.excludedRuleIds)
    || (receipt.taintCoverage !== "not-assessed" && receipt.taintCoverage !== "no-timeout-observed")
    || [...receipt.ruleIds, ...receipt.ownedRuleIds, ...receipt.ownedTaintRuleIds, ...receipt.loadedRuleIds, ...receipt.loadedTaintRuleIds, ...receipt.excludedRuleIds].some((id) => typeof id !== "string" || id.length === 0)
    || new Set(receipt.ownedRuleIds).size !== receipt.ownedRuleIds.length || new Set(receipt.loadedRuleIds).size !== receipt.loadedRuleIds.length
    || receipt.loadedRuleIds.some((id) => !receipt.ownedRuleIds!.includes(id))
    || receipt.ownedTaintRuleIds.some((id) => !receipt.ownedRuleIds!.includes(id))
    || receipt.loadedTaintRuleIds.some((id) => !receipt.loadedRuleIds!.includes(id) || !receipt.ownedTaintRuleIds!.includes(id))
    || !Array.isArray(receipt.attempts) || receipt.attempts.length !== (receipt.verification === "single" ? 1 : 2)) {
    throw new Error("artifact semantic execution outcome receipt is missing or malformed");
  }
  assertApplicabilityPopulation(receipt.applicabilityPopulation);
  if (stable(receipt.applicabilityPopulation.ownedRuleIds) !== stable(receipt.ownedRuleIds)
    || stable(receipt.applicabilityPopulation.rules.map(({ ruleId }) => ruleId).sort()) !== stable(receipt.ownedRuleIds)
    || receipt.applicabilityPopulation.configSha256 !== receipt.configSha256) {
    throw new Error("artifact family receipt differs from its bound applicability population");
  }
  receipt.attempts.forEach((attempt, ordinal) => assertSemanticReceipt(attempt, ordinal + 1));
  if (receipt.topology === "single-command-v1") {
    if (receipt.mergeAlgorithm !== "single-command-v1" || receipt.partitions.length !== 0
      || receipt.selector !== undefined || receipt.routingManifest !== undefined
      || receipt.verification === "paired-topology-exact" || receipt.attempts.some((attempt) => attempt.components !== undefined)) {
      throw new Error("artifact single-command topology is malformed");
    }
  } else {
    if (receipt.familyId !== "local-injection" || receipt.verification !== "paired-topology-exact"
      || receipt.mergeAlgorithm !== "canonical-routed-semgrep-family-output-v1"
      || !receipt.selector || !receipt.routingManifest || receipt.partitions.length !== receipt.routingManifest.entries.length + 2) {
      throw new Error("artifact routed topology is malformed");
    }
    const selector = receipt.selector;
    if (stable(selector) !== stable({ extensions: ["js", "jsx", "ts", "tsx"], lowerExclusiveBytes: 81920, upperExclusiveBytes: 1000000, excludedDirectories: [".git", "node_modules"], order: "posix-relative-path" })) {
      throw new Error("artifact routed selector is malformed");
    }
    const entries = receipt.routingManifest.entries;
    if (receipt.routingManifest.sha256 !== digest({ selector, entries })
      || entries.some((entry, ordinal) => entry.ordinal !== ordinal || entry.component !== `log-file-${String(ordinal + 1).padStart(3, "0")}`
        || !selector.extensions.includes(entry.type) || entry.bytes <= selector.lowerExclusiveBytes || entry.bytes >= selector.upperExclusiveBytes
        || !/^[a-f0-9]{64}$/.test(entry.contentSha256) || entry.path.startsWith("/")
        || entry.path.split("/").some((part) => part.length === 0 || part === ".." || selector.excludedDirectories.includes(part as ".git" | "node_modules")))
      || new Set(entries.map((entry) => entry.path)).size !== entries.length
      || stable(entries.map((entry) => entry.path)) !== stable(entries.map((entry) => entry.path).sort(comparePosixRelativePaths))) {
      throw new Error("artifact routed manifest identity/order is malformed");
    }
    const [remainder, ...rest] = receipt.partitions;
    const complement = rest.pop();
    const isolated = rest;
    if (remainder?.ordinal !== 0 || remainder.id !== "log-remainder" || remainder.component !== "log-remainder"
      || remainder.target !== "<SEMGREP_ROUTING_VIEW:remainder>" || stable(remainder.ownedRuleIds) !== stable(["harvey-log-injection"])
      || complement?.ordinal !== receipt.partitions.length - 1 || complement.id !== "complement" || complement.component !== "complement"
      || complement.target !== "<SEMGREP_TARGET_ROOT>" || complement.ownedRuleIds.length !== 29 || complement.ownedRuleIds.includes("harvey-log-injection")
      || isolated.some((component, index) => component.ordinal !== index + 1 || component.id !== entries[index]!.component
        || component.component !== "log-isolated-file" || component.target !== `<SEMGREP_TARGET_ROOT>/${entries[index]!.path}`
        || stable(component.route) !== stable(entries[index]) || stable(component.ownedRuleIds) !== stable(["harvey-log-injection"])
        || component.capsule?.policy !== "content-addressed-target-config-v1"
        || component.capsule.identitySha256 !== semgrepRoutedCapsuleIdentity(component.configSha256, entries[index]!)
        || component.capsule.config !== "<SEMGREP_ROUTED_CAPSULE>/config.yml"
        || component.capsule.target !== `<SEMGREP_ROUTED_CAPSULE>/target/${entries[index]!.path}`
        || stable(component.argv) !== stable(["--x-ignore-semgrepignore-files", "--x-parmap", "-j", "1", "--config", component.capsule.config, "--disable-nosem", "--timeout", "0", "--json", "--verbose", "--time", component.capsule.target]))
      || remainder?.capsule !== undefined || complement?.capsule !== undefined
      || [...receipt.partitions].some((partition) => !/^[a-f0-9]{64}$/.test(partition.configSha256) || !Array.isArray(partition.argv) || !Array.isArray(partition.ownedTaintRuleIds)
        || partition.ownedTaintRuleIds.some((id) => !partition.ownedRuleIds.includes(id))
        || partition.argv.includes("--exclude") || partition.argv.slice(0, 4).join(" ") !== "--x-ignore-semgrepignore-files --x-parmap -j 1")) {
      throw new Error("artifact routed ownership/topology is incomplete or malformed");
    }
    const routedRuleOwnership = [...remainder.ownedRuleIds, ...complement.ownedRuleIds];
    const routedTaintOwnership = [...remainder.ownedTaintRuleIds, ...complement.ownedTaintRuleIds];
    if (new Set(routedRuleOwnership).size !== routedRuleOwnership.length
      || stable([...routedRuleOwnership].sort()) !== stable([...receipt.ownedRuleIds].sort())
      || new Set(routedTaintOwnership).size !== routedTaintOwnership.length
      || stable([...routedTaintOwnership].sort()) !== stable([...receipt.ownedTaintRuleIds].sort())) {
      throw new Error("artifact partition ownership is incomplete or non-disjoint");
    }
    for (const attempt of receipt.attempts) {
      if (!Array.isArray(attempt.components) || attempt.components.length !== receipt.partitions.length) throw new Error("artifact routed component receipts are incomplete");
      for (const [ordinal, component] of attempt.components.entries()) {
        const plan = receipt.partitions[ordinal]!;
        assertSemanticReceipt({ ...component, attempt: attempt.attempt }, undefined, true);
        if (component.ordinal !== ordinal || component.id !== plan.id || component.component !== plan.component || component.target !== plan.target
          || component.configSha256 !== plan.configSha256 || stable(component.route) !== stable(plan.route) || stable(component.capsule) !== stable(plan.capsule)
        || stable(component.ownedRuleIds) !== stable(plan.ownedRuleIds) || stable(component.ownedTaintRuleIds) !== stable(plan.ownedTaintRuleIds)
        || stable(component.argv) !== stable(plan.argv)) {
          throw new Error("artifact routed component receipt differs from its bound topology");
        }
      }
      const componentLoaded = [...new Set(attempt.components.flatMap((component) => component.loadedRuleIds))].sort();
      if (stable(componentLoaded) !== stable(attempt.loadedRuleIds)) throw new Error("artifact merged loaded-rule population differs from its components");
    }
  }
  if (stable(receipt.ruleIds) !== stable(receipt.ownedRuleIds)
    || stable(receipt.loadedRuleIds) !== stable(receipt.attempts[0]!.loadedRuleIds)
    || stable(receipt.loadedTaintRuleIds) !== stable(receipt.attempts[0]!.loadedTaintRuleIds)
    || receipt.taintCoverage !== receipt.attempts[0]!.taintCoverage
    || stable(receipt.argv) !== stable(receipt.attempts[0]!.argv)
    || receipt.attempts.some((attempt) => stable(attempt.loadedRuleIds) !== stable(receipt.loadedRuleIds)
      || stable(attempt.loadedTaintRuleIds) !== stable(receipt.loadedTaintRuleIds)
      || attempt.taintCoverage !== receipt.taintCoverage
      || stable(attempt.argv) !== stable(receipt.argv))) {
    throw new Error("artifact semantic execution receipt population differs from its actual attempts");
  }
  if (receipt.verification !== "single") {
    const comparable = receipt.attempts.map(comparableSemanticReceipt);
    if (stable(comparable[0]) !== stable(comparable[1])) throw new Error("artifact paired-cold semantic execution attempts differ");
  }
}

function assertSuccessfulSemgrepFamilyExecutionReceipt(value: unknown, family: string): asserts value is SemgrepFamilyExecutionReceipt {
  assertSemgrepFamilyReceiptBinding(value, family);
  const receipt = value as SemgrepFamilyOutcomeReceipt;
  if (receipt.status !== "succeeded" || receipt.applicabilityPopulation.resolution !== "resolved"
    || receipt.attempts.some((attempt) => attempt.applicability.status !== "examined"
    || stable(attempt.applicability.population) !== stable(receipt.applicabilityPopulation))) {
    throw new Error("artifact successful family receipt lacks an examined bound applicability population");
  }
}

function assertSemgrepFamilyOutcomeReceipt(value: unknown, family: string): asserts value is SemgrepFamilyOutcomeReceipt {
  const receipt = value as Partial<SemgrepFamilyOutcomeReceipt>;
  if (receipt.status === "succeeded") return assertSuccessfulSemgrepFamilyExecutionReceipt(value, family);
  if (receipt.status !== "not-applicable" && receipt.status !== "not-assessed") {
    throw new Error("Semgrep family outcome status is malformed");
  }
  assertSemgrepFamilyReceiptBinding(value, family);
  const assessment = receipt as Partial<SemgrepFamilyAssessmentReceipt>;
  if (assessment.familyId !== family || assessment.id !== family || typeof assessment.reusable !== "boolean"
    || !Array.isArray(assessment.attempts) || assessment.attempts.length === 0
    || !assessment.applicability) {
    throw new Error("Semgrep family assessment outcome is malformed");
  }
  assertApplicabilityPopulation(assessment.applicabilityPopulation);
  assessment.attempts.forEach((attempt, ordinal) => assertSemanticReceipt(attempt, ordinal + 1));
  if (stable(assessment.applicability.population) !== stable(assessment.applicabilityPopulation)
    || assessment.attempts.some((attempt) => stable(attempt.applicability) !== stable(assessment.applicability))
    || assessment.status !== (assessment.applicability.status === "proven-no-applicable-targets" ? "not-applicable" : "not-assessed")
    || assessment.reusable !== (assessment.status === "not-applicable")) {
    throw new Error("Semgrep family assessment differs from its applicability outcome");
  }
}

export function assertSemgrepExecutionOutcomeReceipt(value: unknown): asserts value is SemgrepExecutionOutcomeReceipt {
  const receipt = value as Partial<SemgrepExecutionOutcomeReceipt>;
  if (!receipt || receipt.schema !== 10 || receipt.timeoutPolicy !== SEMGREP_TIMEOUT_POLICY
    || (receipt.status !== "succeeded" && receipt.status !== "partial")
    || receipt.strategy !== "globally-owned-partitioned-families" || !/^[a-f0-9]{64}$/.test(receipt.ownershipSha256 ?? "")
    || !Array.isArray(receipt.families) || receipt.families.length === 0) {
    throw new Error("Semgrep execution outcome receipt is missing or malformed");
  }
  if (receipt.status === "succeeded") return assertSuccessfulSemgrepExecutionReceipt(value);
  receipt.families.forEach((family, ordinal) => {
    if (family.ordinal !== ordinal) throw new Error("Semgrep execution outcome family ordinal is malformed");
    assertSemgrepFamilyOutcomeReceipt(family, family.id);
  });
  if (receipt.families.every((family) => family.status === "succeeded")) {
    throw new Error("Semgrep execution outcome status differs from its family outcomes");
  }
  const owned = receipt.families.flatMap((family) => family.ownedRuleIds);
  const duplicates = owned.filter((id, index) => owned.indexOf(id) !== index);
  if (duplicates.length > 0) throw new Error(`Semgrep execution outcome has duplicate global ownership: ${[...new Set(duplicates)].join(", ")}`);
  const ownership = receipt.families.map(({ ordinal, id, sourceKind, sourceId, sourceConfigSha256, configSha256, ownedRuleIds, ownedTaintRuleIds, excludedRuleIds, semanticObjectSha256, selector, routingManifest, topology, mergeAlgorithm, partitions, verification, applicabilityPopulation }) => ({ ordinal, id, sourceKind, sourceId, sourceConfigSha256, configSha256, ownedRuleIds, ownedTaintRuleIds, excludedRuleIds, semanticObjectSha256, selector, routingManifest, topology, mergeAlgorithm, partitions, verification, applicabilityPopulation }));
  if (receipt.ownershipSha256 !== digest(ownership)) throw new Error("Semgrep execution outcome ownership digest is invalid");
}

/** Timeout row details are retained exactly but only presence participates in paired replay identity. */
export function comparableSemanticReceipt(receipt: SemgrepCommandSemanticReceipt | SemgrepPartitionSemanticReceipt): unknown {
  const value = Object.fromEntries(Object.entries(receipt).filter(([key]) => key !== "attempt")) as Record<string, unknown>;
  delete value.semanticSha256;
  const census = receipt.diagnosticCensus;
  value.diagnosticCensus = {
    ...census,
    fixpointTimeoutRecords: census.fixpointTimeoutRecords.length > 0 ? ["present"] : [],
    fixpointTimeoutPaths: census.fixpointTimeoutRecords.length > 0 ? ["present"] : [],
  };
  if ("components" in receipt && receipt.components) value.components = receipt.components.map(comparableSemanticReceipt);
  return value;
}

function assertExecutionMatchesOutput(execution: SemgrepFamilyOutcomeReceipt, output: SemgrepOutput, canonicalStorage = true): void {
  const canonical = canonicalStorage ? canonicalizeSemgrepOutput(output, "canonical") : output;
  const mappedLoaded = canonicalizeSemgrepTime(canonical.time, execution.ownedRuleIds, canonicalStorage ? "canonical" : "raw").rules.map((checkId) => {
    const matches = execution.ownedRuleIds.filter((ruleId) => checkId === ruleId || checkId.endsWith(`.${ruleId}`));
    if (matches.length !== 1) throw new Error(`artifact executed rule ${checkId} has ${matches.length} owners in its bound receipt`);
    return matches[0]!;
  });
  const expected = {
    loadedRuleIds: [...new Set(mappedLoaded)].sort(),
    resultCount: canonical.results?.length ?? 0,
    resultsSha256: digest([...(canonical.results ?? [])].map((result) => ({ ...result, check_id: stableRuleId(result.check_id) })).sort((left, right) => stable(left).localeCompare(stable(right)))),
    scanned: canonical.paths?.scanned ?? [],
    skipped: canonical.paths?.skipped ?? [],
    skippedRules: canonical.skipped_rules ?? [],
    errors: canonical.errors ?? [],
    loadedTaintRuleIds: execution.loadedTaintRuleIds,
    taintCoverage: execution.taintCoverage,
    applicability: execution.attempts[0]!.applicability,
  };
  for (const attempt of execution.attempts) {
    const actual = {
      loadedRuleIds: attempt.loadedRuleIds,
      resultCount: attempt.resultCount,
      resultsSha256: attempt.resultsSha256,
      scanned: attempt.scanned,
      skipped: attempt.skipped,
      skippedRules: attempt.skippedRules,
      errors: attempt.errors,
      loadedTaintRuleIds: attempt.loadedTaintRuleIds,
      taintCoverage: attempt.taintCoverage,
      applicability: attempt.applicability,
    };
    if (stable(actual) !== stable(expected)) {
      const fields = (Object.keys(expected) as Array<keyof typeof expected>).filter((field) => stable(actual[field]) !== stable(expected[field]));
      throw new Error(`artifact semantic execution receipt differs from its stored output: ${fields.join(", ")}`);
    }
  }
}

function rehashExecutionReceipt<T extends SemgrepFamilyOutcomeReceipt>(receipt: T, output?: SemgrepOutput): T {
  const canonical = output ? canonicalizeSemgrepOutput(output, "canonical") : undefined;
  return {
    ...receipt,
    attempts: receipt.attempts.map((attempt) => {
      const semantic = {
        argv: attempt.argv,
        loadedRuleIds: attempt.loadedRuleIds,
        resultCount: canonical ? canonical.results?.length ?? 0 : attempt.resultCount,
        resultsSha256: canonical ? digest(canonical.results ?? []) : attempt.resultsSha256,
        scanned: canonical?.paths?.scanned ?? attempt.scanned,
        skipped: canonical?.paths?.skipped ?? attempt.skipped,
        skippedRules: canonical?.skipped_rules ?? attempt.skippedRules,
        errors: canonical?.errors ?? attempt.errors,
        loadedTaintRuleIds: attempt.loadedTaintRuleIds,
        taintCoverage: attempt.taintCoverage,
        applicability: attempt.applicability,
        diagnosticCensus: {
          ...attempt.diagnosticCensus,
          errorRecords: canonical?.errors ?? attempt.diagnosticCensus.errorRecords,
          errorPaths: [...new Set((canonical?.errors ?? attempt.diagnosticCensus.errorRecords).flatMap((row) => row.path ? [row.path] : []))].sort(),
          skippedRecords: canonical?.paths?.skipped ?? attempt.diagnosticCensus.skippedRecords,
          skippedPaths: [...new Set((canonical?.paths?.skipped ?? attempt.diagnosticCensus.skippedRecords).flatMap((row) => row.path ? [row.path] : []))].sort(),
        },
        ...(attempt.components === undefined ? {} : { components: attempt.components }),
      };
      return { ...attempt, ...semantic, semanticSha256: digest(semantic) };
    }),
  } as T;
}

function plannedReceipt(execution: SemgrepFamilyOutcomeReceipt): SemgrepPlannedFamilyReceipt {
  const planned = { ...execution } as SemgrepPlannedFamilyReceipt & Partial<SemgrepFamilyAssessmentReceipt>;
  delete planned.loadedRuleIds;
  delete planned.loadedTaintRuleIds;
  delete planned.taintCoverage;
  delete planned.status;
  delete planned.attempts;
  delete planned.reusable;
  delete planned.applicability;
  return planned;
}

function parseArtifact(value: unknown, expected: Pick<FamilyArtifact, "family" | "key" | "identity"> & { configSha256: string; ownedTaintRuleIds: string[]; planned?: SemgrepPlannedFamilyReceipt }): FamilyArtifact {
  const artifact = value as Partial<FamilyArtifact>;
  if (artifact.schema !== 10 || artifact.family !== expected.family || artifact.key !== expected.key || stable(artifact.identity) !== stable(expected.identity)) {
    throw new Error("artifact identity/schema mismatch");
  }
  validateOutput(artifact.output, "canonical");
  assertSemgrepFamilyOutcomeReceipt(artifact.execution, expected.family);
  if (artifact.execution!.status === "not-assessed" || (artifact.execution!.status === "not-applicable" && !artifact.execution!.reusable)) {
    throw new Error("artifact contains a non-reusable family assessment");
  }
  if (artifact.execution!.configSha256 !== expected.configSha256) throw new Error("artifact semantic execution config hash differs from its cache identity");
  if (stable(artifact.execution!.ownedTaintRuleIds) !== stable(expected.ownedTaintRuleIds)) throw new Error("artifact taint-mode ownership differs from its bound config bytes");
  if (expected.planned && stable(plannedReceipt(artifact.execution!)) !== stable(expected.planned)) throw new Error("artifact semantic execution differs from its fresh planned family receipt");
  assertExecutionMatchesOutput(artifact.execution!, artifact.output!);
  if (!Number.isInteger(artifact.unitsExamined) || artifact.unitsExamined! < 0) throw new Error("artifact examined scope is malformed");
  const applicability = artifact.execution!.attempts[0]!.applicability.status;
  if ((applicability === "examined") !== (artifact.unitsExamined! > 0)
    || (applicability === "proven-no-applicable-targets") !== (artifact.unitsExamined === 0)) {
    throw new Error("artifact examined units differ from applicability receipt");
  }
  if (artifact.payloadDigest !== digest({ output: artifact.output, unitsExamined: artifact.unitsExamined, execution: artifact.execution })) throw new Error("artifact payload checksum mismatch");
  return artifact as FamilyArtifact;
}

export function assertSemgrepFamilyPlan(families: readonly SemgrepFamily[], expectedConfigs: readonly string[]): void {
  const ids = families.map((family) => family.id);
  const configs = families.map((family) => family.configPath);
  const duplicateIds = ids.filter((id, index) => ids.indexOf(id) !== index);
  const duplicateConfigs = configs.filter((config, index) => configs.indexOf(config) !== index);
  const omitted = expectedConfigs.filter((config) => !configs.includes(config));
  const unregistered = configs.filter((config) => !expectedConfigs.includes(config));
  if (duplicateIds.length > 0 || duplicateConfigs.length > 0 || omitted.length > 0 || unregistered.length > 0) {
    throw new Error(`Semgrep family registry is not exhaustive/disjoint: duplicate ids [${duplicateIds.join(", ")}], duplicate configs [${duplicateConfigs.join(", ")}], omitted [${omitted.join(", ")}], unregistered [${unregistered.join(", ")}]`);
  }
}

export function rejectUnregisteredSemgrepFamilyArtifacts(options: SemgrepFamilyCacheOptions, registered: ReadonlySet<string>): void {
  const root = join(options.dir, "semgrep-families");
  if (!existsSync(root)) return;
  for (const relative of readRecursiveSafe(root).filter((path) => path.endsWith(".json"))) {
    const path = join(root, relative);
    try {
      const family = (JSON.parse(readFileSync(path, "utf8")) as Partial<FamilyArtifact>).family;
      if (typeof family !== "string" || !registered.has(family)) {
        options.onEvent?.(`CACHE REJECT semgrep family ${family ?? "(missing)"}: artifact is unregistered; removing before recompute`);
        rmSync(path, { force: true });
      }
    } catch (error) {
      options.onEvent?.(`CACHE REJECT semgrep family artifact ${relative}: ${error instanceof Error ? error.message : String(error)}; removing before recompute`);
      rmSync(path, { force: true });
    }
  }
}

function writeTimeoutTelemetry(family: string, key: string, identity: FamilyIdentity, rows: readonly SemgrepFamilyTimeoutTelemetry[], options: SemgrepFamilyCacheOptions): void {
  for (const row of rows) {
    const telemetry = canonicalizeRoot(canonicalizeRoot(row, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN);
    const payloadDigest = digest(telemetry);
    const artifact: FamilyTimeoutTelemetryArtifact = { schema: 10, reusable: false, family, key, identity, telemetry, payloadDigest };
    const path = join(options.dir, "semgrep-family-timeout-telemetry", familyDirectory(family), key, `${payloadDigest}.json`);
    mkdirSync(dirname(path), { recursive: true });
    const temp = `${path}.${process.pid}.tmp`;
    writeFileSync(temp, `${JSON.stringify(artifact, null, 2)}\n`);
    renameSync(temp, path);
    options.onEvent?.(`SEMGREP TIMEOUT TELEMETRY ${family} attempt ${telemetry.attempt} ${payloadDigest.slice(0, 12)} reusable:false`);
  }
}

function planSemgrepFamilyArtifact(
  family: SemgrepFamily,
  options: SemgrepFamilyCacheOptions,
  planned?: SemgrepPlannedFamilyReceipt,
) {
  const identity: FamilyIdentity = {
    targetRevision: digest(options.targetRevision),
    targetTree: digest(options.targetTree),
    implementation: digest(options.implementation),
    rules: digest({ config: readFileSync(family.configPath, "utf8"), cacheIdentity: family.cacheIdentity ?? null }),
    plannedExecution: digest(planned ?? { direct: "unplanned-family-cache-v1" }),
    externalInputs: Object.fromEntries(Object.entries(options.externalInputs).sort(([a], [b]) => a.localeCompare(b)).map(([name, value]) => [name, digest(value)])),
    timeoutPolicy: SEMGREP_TIMEOUT_POLICY,
  };
  const key = digest({ family: family.id, identity });
  const path = join(options.dir, "semgrep-families", familyDirectory(family.id), `${key}.json`);
  const configSha256 = createHash("sha256").update(readFileSync(family.configPath)).digest("hex");
  const expected = { family: family.id, key, identity, configSha256, ownedTaintRuleIds: configuredTaintRuleIds(family.configPath), ...(planned ? { planned } : {}) };
  return { identity, key, path, configSha256, expected };
}

export function inspectSemgrepFamilySeed(family: SemgrepFamily, options: SemgrepFamilyCacheOptions, planned: SemgrepPlannedFamilyReceipt): CorpusCacheSeedReadiness {
  const { key, path, identity, expected } = planSemgrepFamilyArtifact(family, options, planned);
  return inspectCorpusCacheSeed({
    component: `semgrep-family:${family.id}`, key, path, identity,
    acceptsCandidate: (value) => value.schema === 10 && value.family === family.id,
    validate: (text) => parseArtifact(JSON.parse(text), expected),
  });
}

export async function executeSemgrepFamily(
  family: SemgrepFamily,
  options: SemgrepFamilyCacheOptions,
  execute: () => ({ output: SemgrepOutput; execution: SemgrepFamilyOutcomeReceipt; telemetry?: SemgrepFamilyTimeoutTelemetry[]; outputMode?: "raw" | "canonical" } | { failure: SemgrepFamilyExecutionFailure }) | Promise<{ output: SemgrepOutput; execution: SemgrepFamilyOutcomeReceipt; telemetry?: SemgrepFamilyTimeoutTelemetry[]; outputMode?: "raw" | "canonical" } | { failure: SemgrepFamilyExecutionFailure }>,
  planned?: SemgrepPlannedFamilyReceipt,
): Promise<SemgrepFamilyRecord> {
  mkdirSync(options.dir, { recursive: true });
  const { identity, key, path, configSha256, expected } = planSemgrepFamilyArtifact(family, options, planned);
  let hit: FamilyArtifact | undefined;
  if (existsSync(path)) {
    try {
      hit = parseArtifact(JSON.parse(readFileSync(path, "utf8")), expected);
    } catch (error) {
      options.onEvent?.(`CACHE REJECT semgrep family ${family.id} ${key.slice(0, 12)}: ${error instanceof Error ? error.message : String(error)}; recomputing`);
      rmSync(path, { force: true });
    }
  }
  if (hit && options.mode === "read-write") {
    options.onEvent?.(`CACHE HIT semgrep family ${family.id} ${key.slice(0, 12)} (${hit.output.results?.length ?? 0} result(s), ${hit.unitsExamined} unit(s))`);
    const output = materializeRoot(materializeRoot(hit.output, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN);
    return { family: family.id, output, cache: "hit", key, unitsExamined: hit.unitsExamined, execution: hit.execution };
  }
  const executed = await execute();
  if ("failure" in executed) {
    const failure = canonicalizeRoot(canonicalizeRoot(executed.failure, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN);
    const payloadDigest = digest(failure);
    const artifact: FamilyFailureArtifact = { schema: 10, reusable: false, family: family.id, key, identity, failure, payloadDigest };
    const failurePath = join(options.dir, "semgrep-family-failures", familyDirectory(family.id), key, `${payloadDigest}.json`);
    mkdirSync(dirname(failurePath), { recursive: true });
    const temp = `${failurePath}.${process.pid}.tmp`;
    writeFileSync(temp, `${JSON.stringify(artifact, null, 2)}\n`);
    renameSync(temp, failurePath);
    options.onEvent?.(`SEMGREP FAMILY FAILURE EVIDENCE ${family.id} ${key.slice(0, 12)} ${payloadDigest.slice(0, 12)} reusable:false`);
    throw new Error(executed.failure.reason);
  }
  const { output, execution, telemetry = [], outputMode = "raw" } = executed;
  writeTimeoutTelemetry(family.id, key, identity, telemetry, options);
  validateOutput(output, outputMode);
  assertSemgrepFamilyOutcomeReceipt(execution, family.id);
  if (outputMode === "raw") {
    const observed = canonicalizeSemgrepTime(output.time).fixpoint_timeouts.length > 0;
    if (observed !== (execution.taintCoverage === "not-assessed")) throw new Error("raw Semgrep timeout presence differs from its family assessment receipt");
  }
  const portableOutput = canonicalizeRoot(canonicalizeRoot(output, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN);
  const receiptOutput = canonicalizeSemgrepOutput(portableOutput, outputMode);
  const receiptExecution = canonicalizeRoot(canonicalizeRoot(execution, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN);
  try {
    assertExecutionMatchesOutput(receiptExecution, receiptOutput);
  } catch (canonicalError) {
    // Test doubles and older direct callers may already share one materialized root. Accept that
    // representation only before storage; every stored receipt below is rebound to portable bytes.
    if (outputMode === "canonical") throw canonicalError;
    try { assertExecutionMatchesOutput(execution, output, false); } catch { throw canonicalError; }
  }
  const canonicalOutput = canonicalizeSemgrepOutput(portableOutput, outputMode);
  const unitsExamined = execution.status === "succeeded" ? new Set(output.paths!.scanned).size : 0;
  if (hit && stable(hit.output) !== stable(canonicalOutput)) throw new Error(`Semgrep family ${family.id}: forced-cold output differs from cached artifact ${key}`);
  const canonicalExecution = rehashExecutionReceipt(
    canonicalizeRoot(canonicalizeRoot(execution, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN),
    canonicalOutput,
  );
  assertSemgrepFamilyOutcomeReceipt(canonicalExecution, family.id);
  if (canonicalExecution.configSha256 !== configSha256) throw new Error(`Semgrep family ${family.id}: execution config hash differs from the content-addressed config`);
  assertExecutionMatchesOutput(canonicalExecution, canonicalOutput);
  if (canonicalExecution.status === "not-assessed") {
    const evidence = { schema: 10, reusable: false, family: family.id, key, identity, unitsExamined, output: canonicalOutput, execution: canonicalExecution };
    const payloadDigest = digest(evidence);
    const evidencePath = join(options.dir, "semgrep-family-assessments", familyDirectory(family.id), key, `${payloadDigest}.json`);
    mkdirSync(dirname(evidencePath), { recursive: true });
    const temp = `${evidencePath}.${process.pid}.tmp`;
    writeFileSync(temp, `${JSON.stringify({ ...evidence, payloadDigest }, null, 2)}\n`);
    renameSync(temp, evidencePath);
    options.onEvent?.(`SEMGREP FAMILY NOT ASSESSED ${family.id} ${key.slice(0, 12)} ${payloadDigest.slice(0, 12)} reusable:false`);
    return { family: family.id, output: materializeRoot(materializeRoot(canonicalOutput, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN), cache: options.mode === "verify" ? "recomputed" : "miss", key, unitsExamined, execution: canonicalExecution };
  }
  const artifact: FamilyArtifact = { schema: 10, family: family.id, key, identity, payloadDigest: digest({ output: canonicalOutput, unitsExamined, execution: canonicalExecution }), unitsExamined, output: canonicalOutput, execution: canonicalExecution };
  mkdirSync(dirname(path), { recursive: true });
  const temp = `${path}.${process.pid}.tmp`;
  writeFileSync(temp, `${JSON.stringify(artifact, null, 2)}\n`);
  renameSync(temp, path);
  parseArtifact(JSON.parse(readFileSync(path, "utf8")), expected);
  options.onEvent?.(`CACHE ${hit ? "VERIFY" : "MISS"} semgrep family ${family.id} ${key.slice(0, 12)}: ${hit ? "cold output matches" : "stored and reread"}`);
  return {
    family: family.id,
    output: materializeRoot(materializeRoot(canonicalOutput, options.pathRoot, TARGET_ROOT_TOKEN), options.dir, CACHE_ROOT_TOKEN),
    cache: hit ? "recomputed" : "miss",
    key,
    unitsExamined,
    execution: canonicalExecution,
  };
}

export function assertSemgrepFamilyVerification(records: readonly SemgrepFamilyRecord[], families: readonly SemgrepFamily[], mode: MechanicalCacheMode): void {
  const recorded = records.map((record) => record.family);
  const missing = families.map((family) => family.id).filter((id) => !recorded.includes(id));
  const duplicates = recorded.filter((id, index) => recorded.indexOf(id) !== index);
  if (missing.length > 0 || duplicates.length > 0) throw new Error(`Semgrep family execution incomplete: missing [${missing.join(", ")}], duplicated [${duplicates.join(", ")}]`);
  if (mode === "verify") {
    const unverified = records.filter((record) => record.cache !== "recomputed").map((record) => `${record.family}=${record.cache}`);
    if (unverified.length > 0) throw new Error(`forced-cold Semgrep family verification incomplete: ${unverified.join(", ")}`);
  }
}

function uniqueAcrossFamilies<T>(records: readonly SemgrepFamilyRecord[], select: (record: SemgrepFamilyRecord) => readonly T[]): T[] {
  const seenInPriorFamilies = new Set<string>();
  const kept: T[] = [];
  for (const record of records) {
    const items = select(record);
    for (const item of items) if (!seenInPriorFamilies.has(stable(item))) kept.push(item);
    for (const item of items) seenInPriorFamilies.add(stable(item));
  }
  return kept;
}

function stableRuleId(checkId: string): string {
  const owned = checkId.replace(/^.*?\.semgrep-owned-configs\./, "");
  if (owned !== checkId) return owned.startsWith("harvey-") ? `src.scan.rules.semgrep.${owned}` : owned;
  const registry = checkId.replace(/^.*?\.registry-packs\.[^.]+\./, "");
  if (registry !== checkId) return registry;
  const local = checkId.replace(/^.*?src\.scan\.rules\.semgrep\./, "");
  // A monolithic load of CUSTOM_RULES namespaces Harvey's local ids by the config directory.
  // Single-file family loads return the same ids bare. Rebuild the established monolithic
  // namespace for stable client taxonomy and corpus pairing.
  return local.startsWith("harvey-") ? `src.scan.rules.semgrep.${local}` : local;
}

function stableOwnedRuleReferences<T>(value: T): T {
  return mapStrings(value, (text) => text.replace(
    /(?:[A-Za-z0-9_-]+\.)+semgrep-owned-configs\.(harvey-[A-Za-z0-9_.-]+)/g,
    (_match, ruleId: string) => `src.scan.rules.semgrep.${ruleId}`,
  ));
}

export function mergeSemgrepFamilyOutputs(records: readonly SemgrepFamilyRecord[], pathRoot?: string): SemgrepOutput {
  // A path is not an error identity. Semgrep can emit several structurally distinct diagnostics
  // for one file (including multiple PartialParsing records). Preserve the deterministic family
  // traversal order and remove only content-identical cross-family duplicates. The old path-keyed
  // Map silently discarded inbox-zero's second line-42 diagnostic while keeping the count-bearing
  // cache artifact internally valid.
  const errors = uniqueAcrossFamilies(records, (record) => record.output.errors ?? []);
  const skipped = uniqueAcrossFamilies(records, (record) => record.output.paths?.skipped ?? []);
  const scanned = new Set(records.flatMap((record) => record.output.paths?.scanned ?? []));
  for (const error of errors) if (error.path) scanned.add(error.path);
  const canonical = canonicalizeSemgrepOutput({
    results: uniqueAcrossFamilies(records, (record) => (record.output.results ?? []).map((result) => ({ ...result, check_id: stableRuleId(result.check_id) }))),
    skipped_rules: uniqueAcrossFamilies(records, (record) => record.output.skipped_rules ?? []),
    errors: [],
    paths: {
      scanned: [...scanned].sort(),
      skipped: [],
    },
    time: {
      rules: records.flatMap((record) => canonicalizeSemgrepTime(record.output.time, record.execution?.ownedRuleIds, "canonical").rules),
    },
  }, "canonical");
  const families = records.map((record) => {
    const attempt = record.execution?.attempts[0];
    // Shared-command output has physical paths; execution censuses already use portable paths.
    // Bind both to one identity before counting unique files, retaining every raw record.
    const familyErrors = canonicalizeRoot(attempt?.diagnosticCensus.errorRecords ?? record.output.errors ?? [], pathRoot, TARGET_ROOT_TOKEN);
    const familySkipped = canonicalizeRoot(attempt?.diagnosticCensus.skippedRecords ?? record.output.paths?.skipped ?? [], pathRoot, TARGET_ROOT_TOKEN);
    const timeouts = canonicalizeRoot(attempt?.diagnosticCensus.fixpointTimeoutRecords ?? [], pathRoot, TARGET_ROOT_TOKEN);
    return {
      family: record.family,
      errorRecords: familyErrors.length,
      errorPaths: [...new Set(familyErrors.flatMap((row) => row.path ? [row.path] : []))].sort(),
      errors: familyErrors,
      skippedRecords: familySkipped.length,
      skippedPaths: [...new Set(familySkipped.flatMap((row) => row.path ? [row.path] : []))].sort(),
      skipped: familySkipped,
      fixpointTimeoutRecords: timeouts.length,
      fixpointTimeoutPaths: [...new Set(timeouts.map((row) => row.location.path))].sort(),
      fixpointTimeouts: timeouts,
      loadedRuleCandidates: attempt?.diagnosticCensus.loadedRuleCandidates ?? record.execution?.loadedRuleIds ?? [],
      loadedTaintRuleCandidates: attempt?.diagnosticCensus.loadedTaintRuleCandidates ?? record.execution?.loadedTaintRuleIds ?? [],
      ruleAttribution: "unavailable-family-candidates-only" as const,
      timeoutAssessment: record.execution?.taintCoverage ?? "no-timeout-observed",
    };
  });
  const family_census = {
    errorRecords: families.reduce((total, row) => total + row.errorRecords, 0),
    errorPaths: [...new Set(families.flatMap((row) => row.errorPaths))].sort(),
    skippedRecords: families.reduce((total, row) => total + row.skippedRecords, 0),
    skippedPaths: [...new Set(families.flatMap((row) => row.skippedPaths))].sort(),
    fixpointTimeoutRecords: families.reduce((total, row) => total + row.fixpointTimeoutRecords, 0),
    fixpointTimeoutPaths: [...new Set(families.flatMap((row) => row.fixpointTimeoutPaths))].sort(),
    families,
  };
  return { ...canonical, errors, paths: { ...canonical.paths, skipped }, family_census };
}

/** Checkout-independent, content-bearing diagnostic evidence. Array order remains load-bearing. */
export function semgrepDiagnosticEvidence(output: SemgrepOutput, pathRoot: string): SemgrepDiagnosticEvidence {
  const errors = canonicalizeRoot(output.errors ?? [], pathRoot, TARGET_ROOT_TOKEN);
  const skipped = canonicalizeRoot(output.paths?.skipped ?? [], pathRoot, TARGET_ROOT_TOKEN);
  return { schema: 4, errors, skipped, sha256: digest({ errors, skipped }) };
}

export function canonicalizeSemgrepOutput(output: SemgrepOutput, input: "raw" | "canonical" = "raw", ownedRuleIds?: readonly string[]): SemgrepOutput {
  const sortedWithMultiplicity = <T>(items: readonly T[]): T[] => [...items].sort((a, b) => stable(a).localeCompare(stable(b)));
  const time = stableOwnedRuleReferences(canonicalizeSemgrepTime(output.time, ownedRuleIds, input));
  const { fixpoint_timeouts: rawTimeoutTelemetry, ...stableTime } = time;
  void rawTimeoutTelemetry;
  return {
    // Registry packs overlap. Separate invocations give the same logical rule a different
    // config-path namespace, while a monolithic invocation loads it once. Remove only Harvey's
    // generated materialization/local-directory prefix so the family merge deduplicates the same
    // logical match the same way as Semgrep's monolithic loader.
    results: sortedWithMultiplicity((output.results ?? []).map((result) => ({ ...result, check_id: stableRuleId(result.check_id) }))),
    skipped_rules: sortedWithMultiplicity(stableOwnedRuleReferences(output.skipped_rules ?? [])),
    errors: sortedWithMultiplicity(stableOwnedRuleReferences(output.errors ?? [])),
    paths: {
      scanned: [...new Set(output.paths?.scanned ?? [])].sort(),
      skipped: sortedWithMultiplicity(output.paths?.skipped ?? []),
    },
    time: {
      ...stableTime,
      rules: time.rules.map(stableRuleId).sort(),
      // Raw timeout rows live in the schema-10 execution census and non-reusable telemetry
      // sidecars. The reusable Semgrep output stays free of engine profiling fields.
    },
    ...(output.family_census === undefined ? {} : { family_census: output.family_census }),
  };
}

/** Remove Semgrep's config-path namespace only when it resolves to one bound owned rule. */
export function canonicalizeOwnedSemgrepOutput(output: SemgrepOutput, ownedRuleIds: readonly string[]): SemgrepOutput {
  const mappings = canonicalizeSemgrepTime(output.time, ownedRuleIds, "raw").rules.flatMap((checkId) => {
    const matches = ownedRuleIds.filter((ruleId) => checkId === ruleId || checkId.endsWith(`.${ruleId}`));
    return matches.length === 1 ? [{ checkId, stableId: stableRuleId(matches[0]!) }] : [];
  }).sort((left, right) => right.checkId.length - left.checkId.length);
  const normalized = mapStrings(output, (text) => mappings.reduce(
    (current, { checkId, stableId }) => current.replaceAll(checkId, stableId),
    text,
  ));
  return canonicalizeSemgrepOutput(normalized, "raw", ownedRuleIds);
}

/** Build the schema-10 semantic receipt from the same canonical value stored in family artifacts. */
export function buildSemgrepCommandSemanticReceipt(
  output: SemgrepOutput,
  pathRoot: string,
  argv: string[],
  attempt: number,
  loadedRuleIds?: string[],
  components?: SemgrepPartitionSemanticReceipt[],
  input: "raw" | "canonical" = "raw",
  ownedTaintRuleIds: readonly string[] = [],
  taintCoverageOverride?: "not-assessed" | "no-timeout-observed",
  fixpointTimeoutsOverride?: readonly SemgrepFixpointTimeout[],
  applicabilityPopulation?: SemgrepApplicabilityPopulationReceipt,
): SemgrepCommandSemanticReceipt {
  const rawTimeouts = [...(fixpointTimeoutsOverride ?? canonicalizeSemgrepTime(output.time, loadedRuleIds, input).fixpoint_timeouts)];
  const semanticOutput = input === "canonical"
    ? canonicalizeSemgrepOutput(output, "canonical")
    : loadedRuleIds
    ? canonicalizeOwnedSemgrepOutput(output, loadedRuleIds)
    : canonicalizeSemgrepOutput(output, "raw");
  const canonical = canonicalizeRoot({
    results: semanticOutput.results ?? [],
    scanned: semanticOutput.paths?.scanned ?? [],
    skipped: semanticOutput.paths?.skipped ?? [],
    skippedRules: semanticOutput.skipped_rules ?? [],
    errors: semanticOutput.errors ?? [],
  }, pathRoot, TARGET_ROOT_TOKEN);
  const resolvedLoadedRuleIds = loadedRuleIds ?? canonicalizeSemgrepTime(semanticOutput.time, undefined, "canonical").rules;
  if (!applicabilityPopulation) throw new Error("Semgrep command receipt lacks an independent applicability population");
  assertApplicabilityPopulation(applicabilityPopulation);
  const loadedTaintRuleIds = [...ownedTaintRuleIds].filter((id) => resolvedLoadedRuleIds.includes(id)).sort();
  const taintCoverage = taintCoverageOverride ?? (rawTimeouts.length > 0 ? "not-assessed" : "no-timeout-observed");
  if (taintCoverage === "not-assessed" && loadedTaintRuleIds.length === 0) {
    throw new SemgrepTimeoutTelemetryError("Semgrep reported fixpoint timeout telemetry without any bound loaded taint-mode rule", rawTimeouts);
  }
  if ((rawTimeouts.length > 0) !== (taintCoverage === "not-assessed")) {
    throw new SemgrepTimeoutTelemetryError("Semgrep fixpoint timeout census differs from its taint coverage assessment", rawTimeouts);
  }
  const hasExaminedOutput = canonical.scanned.length > 0 || canonical.results.length > 0
    || canonical.errors.length > 0 || canonical.skipped.length > 0 || canonical.skippedRules.length > 0;
  // GitLab#3769: a command whose whole output is files Semgrep passed over for their size examined nothing. That is not a
  // contradiction to refuse: with candidates the family reads not assessed below, and the rows still name the files.
  const onlySizeSkips = canonical.skipped.length > 0 && canonical.scanned.length === 0 && canonical.results.length === 0
    && canonical.errors.length === 0 && canonical.skippedRules.length === 0
    && canonical.skipped.every((row) => (row as { reason?: unknown }).reason === "exceeded_size_limit");
  if (hasExaminedOutput && canonical.scanned.length === 0 && !onlySizeSkips) {
    throw new Error("Semgrep reported examined output without scanned-path evidence");
  }
  const applicability: SemgrepApplicabilityReceipt = applicabilityPopulation.resolution === "unresolved"
    ? {
        status: "not-assessed",
        evidence: "selection-semantics-unresolved",
        population: applicabilityPopulation,
        reason: `Rule language selection is unresolved for: ${applicabilityPopulation.unresolvedLanguages.join(", ")}.`,
        provenance: ["owned Semgrep config", "independent target candidate enumeration", "Semgrep JSON execution envelope"],
        falsifier: "Re-run with a pinned engine that reports loaded owned rules and scanned paths for the bound candidate population, or extend the selection policy for every unresolved language.",
      }
    : hasExaminedOutput && !onlySizeSkips && resolvedLoadedRuleIds.length > 0
    ? { status: "examined", evidence: "loaded-rules-and-scanned-paths", population: applicabilityPopulation }
    : applicabilityPopulation.candidatePaths.length === 0
    ? { status: "proven-no-applicable-targets", evidence: "independent-target-population", population: applicabilityPopulation }
    : {
        status: "not-assessed",
        evidence: resolvedLoadedRuleIds.length === 0 ? "owned-rules-not-loaded" : "engine-empty-with-candidates",
        population: applicabilityPopulation,
        reason: resolvedLoadedRuleIds.length === 0
          ? "Semgrep returned no loaded owned-rule population for independently enumerated target candidates."
          : "Semgrep returned an empty examined-path envelope despite independently enumerated target candidates.",
        provenance: ["owned Semgrep config", "independent target candidate enumeration", "Semgrep JSON execution envelope"],
        falsifier: "Re-run with a pinned engine that reports loaded owned rules and scanned paths for the bound candidate population, or extend the selection policy for every unresolved language.",
      };
  const timeoutRecords = stableOwnedRuleReferences(canonicalizeRoot(rawTimeouts, pathRoot, TARGET_ROOT_TOKEN));
  const diagnosticCensus: SemgrepAttemptDiagnosticCensus = {
    errorRecords: canonical.errors,
    errorPaths: [...new Set(canonical.errors.flatMap((row) => row.path ? [row.path] : []))].sort(),
    skippedRecords: canonical.skipped,
    skippedPaths: [...new Set(canonical.skipped.flatMap((row) => row.path ? [row.path] : []))].sort(),
    fixpointTimeoutRecords: timeoutRecords,
    fixpointTimeoutPaths: [...new Set(timeoutRecords.map((row) => row.location.path))].sort(),
    loadedRuleCandidates: [...resolvedLoadedRuleIds],
    loadedTaintRuleCandidates: [...loadedTaintRuleIds],
    ruleAttribution: "unavailable-family-candidates-only",
  };
  const receipt = {
    argv,
    loadedRuleIds: resolvedLoadedRuleIds,
    resultCount: canonical.results.length,
    resultsSha256: digest(canonical.results),
    scanned: canonical.scanned,
    skipped: canonical.skipped,
    skippedRules: canonical.skippedRules,
    errors: canonical.errors,
    loadedTaintRuleIds,
    taintCoverage,
    applicability,
    diagnosticCensus,
    ...(components === undefined ? {} : { components }),
  };
  return { status: "succeeded", attempt, ...receipt, semanticSha256: digest(receipt) };
}

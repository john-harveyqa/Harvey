import { createHash } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import type { Finding } from "../findings.js";
import { NON_PRODUCT } from "../detectors/load-sources.js";
import { supabaseSessionReads } from "../detectors/unverified-session.js";
import { discoverAuthGuards } from "./auth-guard-discovery.js";
import { checkHostingConfigHeaders } from "./hosting-headers.js";
import { annotateSemgrepResults, listedCredentialResult } from "./semgrep-evidence.js";
import { canonicalizeSemgrepOutput, semgrepDiagnosticEvidence, type SemgrepDiagnosticEvidence } from "./semgrep-family-cache.js";
import type { MechanicalScanContext } from "./mechanical-context.js";
import type { MechanicalPhaseCacheOptions } from "./mechanical-phase-cache.js";
import {
  type MechanicalExaminedUnitIdentity,
  type MechanicalProducerRecord,
} from "./mechanical-phase-cache.js";
import {
  checkMissingCsp,
  checkPublicDirSensitive,
  declareSemgrepIntake,
  parseSemgrepFindings,
  crossFileGuardListUnreadFinding,
  crossFilePathBuilderUncheckedFinding,
  runCrossFileGuardListPass,
  runCrossFilePathBuilderPass,
  runNextDevDockerfilePass,
  runViteConfigExplicitPass,
  withExplicitPassResults,
  partitionGuardTokenSuppressed,
  partitionMarkerSuppressed,
  runSemgrep,
  runSemgrepPartitioned,
  type SemgrepOutput,
  type SemgrepExecutionOutcomeReceipt,
  semgrepApplicabilityFindings,
  semgrepErrorFinding,
  semgrepPinnedRuleExclusionFindings,
  semgrepUndecodableNameFinding,
  semgrepScopeFinding,
  semgrepSuppressionFinding,
  semgrepTaintNotAssessedFindings,
  semgrepUnavailableFinding,
} from "./semgrep.js";
import { producerAssurance, type MechanicalEngineEvidence } from "./mechanical-registry-assurance.js";
import { assertProducerTaxonomyOwnership } from "./mechanical-registry-contract.js";
import { LEGACY_ROOT_PREPARATIONS, LEGACY_ROOT_PRODUCERS } from "./mechanical-root-grants.js";
import { encodedTargetPath, targetPathIdentityProblem } from "./target-path-identity.js";
import { assertSemgrepRegistryExecution, bindSemgrepRegistryInput, materializeSemgrepRegistryExecution, type ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";

interface SemgrepInput {
  context: MechanicalScanContext;
  phaseCache?: MechanicalPhaseCacheOptions;
  semgrepRegistry?: ValidatedSemgrepRegistryInput;
  authGuards?: string[];
  /** GitLab#3921: the values the secrets phase listed; a credential match on one is marked as a repeat. */
  listedCredentials?: ReadonlyMap<string, ReadonlySet<string>>;
  /** GitLab#4003: the values review-tier gitleaks rows count. */
  countedCredentials?: ReadonlyMap<string, ReadonlySet<string>>;
  unitsExamined: number;
}

interface SemgrepEngineDefinition {
  id: string;
  order: number;
  module: "M1";
  phase: "semgrep";
  implementations: readonly { file: string; exportName: string }[];
  taxonomies: readonly string[];
  applicableFiles: string;
  examinedUnits: string;
  prerequisites: readonly string[];
  fallback: string;
  positiveFixture: MechanicalEngineEvidence;
  benignTwin: MechanicalEngineEvidence;
  conservation: MechanicalEngineEvidence;
  corpus: MechanicalEngineEvidence;
  cadence: MechanicalEngineEvidence;
  invoke: (input: SemgrepInput) => Promise<{ findings: Finding[]; diagnostics: SemgrepDiagnosticEvidence; executionPlan?: SemgrepExecutionOutcomeReceipt }>;
  select: (input: SemgrepInput) => readonly unknown[];
  countExaminedUnits: (input: SemgrepInput, selected: readonly unknown[]) => number;
}

export const SEMGREP_ENGINES: readonly SemgrepEngineDefinition[] = Object.freeze([Object.freeze({
  id: "semgrep-and-companion-config", order: 10, module: "M1", phase: "semgrep",
  implementations: Object.freeze([
    { file: "src/semgrep-registry-input.ts", exportName: "assertSemgrepRegistryExecution" },
    { file: "src/semgrep-registry-input.ts", exportName: "bindSemgrepRegistryInput" },
    { file: "src/semgrep-registry-input.ts", exportName: "materializeSemgrepRegistryExecution" },
    { file: "src/scan/semgrep.ts", exportName: "runSemgrep" },
    { file: "src/scan/semgrep.ts", exportName: "runSemgrepPartitioned" },
    { file: "src/scan/semgrep.ts", exportName: "runViteConfigExplicitPass" },
    { file: "src/scan/semgrep.ts", exportName: "runNextDevDockerfilePass" },
    { file: "src/scan/semgrep.ts", exportName: "runCrossFileGuardListPass" },
    { file: "src/scan/semgrep.ts", exportName: "runCrossFilePathBuilderPass" },
    { file: "src/scan/semgrep.ts", exportName: "crossFileGuardListUnreadFinding" },
    { file: "src/scan/semgrep.ts", exportName: "crossFilePathBuilderUncheckedFinding" },
    { file: "src/scan/semgrep-evidence.ts", exportName: "annotateSemgrepResults" },
    { file: "src/scan/semgrep-evidence.ts", exportName: "listedCredentialResult" },
    { file: "src/scan/semgrep.ts", exportName: "withExplicitPassResults" },
    { file: "src/scan/semgrep-family-cache.ts", exportName: "canonicalizeSemgrepOutput" },
    { file: "src/scan/semgrep-family-cache.ts", exportName: "semgrepDiagnosticEvidence" },
    { file: "src/scan/auth-guard-discovery.ts", exportName: "discoverAuthGuards" },
    { file: "src/detectors/unverified-session.ts", exportName: "supabaseSessionReads" },
    { file: "src/scan/semgrep.ts", exportName: "parseSemgrepFindings" },
    { file: "src/scan/semgrep.ts", exportName: "partitionGuardTokenSuppressed" },
    { file: "src/scan/semgrep.ts", exportName: "partitionMarkerSuppressed" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepSuppressionFinding" },
    { file: "src/scan/semgrep.ts", exportName: "declareSemgrepIntake" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepScopeFinding" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepErrorFinding" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepApplicabilityFindings" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepTaintNotAssessedFindings" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepPinnedRuleExclusionFindings" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepUndecodableNameFinding" },
    { file: "src/scan/semgrep.ts", exportName: "semgrepUnavailableFinding" },
    { file: "src/scan/semgrep.ts", exportName: "checkMissingCsp" },
    { file: "src/scan/hosting-headers.ts", exportName: "checkHostingConfigHeaders" },
    { file: "src/scan/semgrep.ts", exportName: "checkPublicDirSensitive" },
  ]),
  taxonomies: Object.freeze(["Semgrep rule check_id/harveyTaxonomy from the resolved rule inputs", "Missing security headers", "Sensitive file in public/ directory", "Coverage — findings suppressed by an in-repo marker", "Coverage — source files semgrep did not scan", "Coverage — files semgrep errored on or skipped", "Next.js/web footgun — coverage not assessed"]),
  applicableFiles: "all Semgrep-supported tracked source plus hosting/public configuration surfaces",
  select: ({ context }: SemgrepInput) => context.paths.filter((path) => /\.(?:[cm]?[jt]sx?|json|ya?ml|html|css)$/.test(path) || path.startsWith("public/")),
  countExaminedUnits: (_input: SemgrepInput, selected: readonly unknown[]) => selected.length,
  examinedUnits: "The phase records the immutable context's complete tracked-file population; Semgrep scope rows count skipped/error paths.",
  prerequisites: Object.freeze(["Semgrep binary or explicit SEM-00 disclosure", "resolved registry/local rule inputs"]),
  fallback: "Binary, parse, suppression, and skipped-path failures emit named disclosure rows rather than an empty result.",
  ...producerAssurance("semgrep-and-companion-config", { file: "src/scan/semgrep.ts", exportName: "runSemgrep" }, "src/scan/semgrep.test.ts"),
  invoke: runSemgrepEngine,
})]);

function canonicalFindingRows(scanDir: string, rows: Finding[]): Finding[] {
  const canonicalRoot = realpathSync.native(scanDir);
  const scanRoots = [...new Set([scanDir, canonicalRoot])].sort((a, b) => b.length - a.length);
  return JSON.parse(scanRoots.reduce((text, root) => text.replaceAll(root, "<SEMGREP_SCAN_ROOT>"), JSON.stringify(rows))) as Finding[];
}

function diagnosticParityValue(scanDir: string, output: SemgrepOutput): unknown {
  const evidence = semgrepDiagnosticEvidence(output, scanDir);
  const deduplicated = <T>(rows: readonly T[]): T[] => [...new Map(rows.map((row) => [JSON.stringify(row), row])).values()]
    .sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
  const errors = deduplicated(evidence.errors);
  const skipped = deduplicated(evidence.skipped);
  const errorPaths = [...new Set(errors.flatMap((row) => row.path ? [row.path] : []))].sort();
  const skippedPaths = [...new Set(skipped.flatMap((row) => row.path ? [row.path] : []))].sort();
  return { errors, skipped, errorPaths, skippedPaths };
}

/** Compare semantic findings plus exact deduplicated diagnostics, excluding topology-only census prose. */
export function assertSemgrepMonolithicParity(
  scanDir: string,
  monolithicOutput: SemgrepOutput,
  partitionedOutput: SemgrepOutput,
  monolithicFindings: Finding[],
  partitionedFindings: Finding[],
): void {
  const canonicalMonolithic = canonicalFindingRows(scanDir, monolithicFindings.filter((finding) => finding.id !== "SEM-ERR-00"));
  const canonicalPartitioned = canonicalFindingRows(scanDir, partitionedFindings.filter((finding) => finding.id !== "SEM-ERR-00"));
  const monolithicDiagnostics = diagnosticParityValue(scanDir, monolithicOutput);
  const partitionedDiagnostics = diagnosticParityValue(scanDir, partitionedOutput);
  if (JSON.stringify(canonicalMonolithic) === JSON.stringify(canonicalPartitioned)
    && JSON.stringify(monolithicDiagnostics) === JSON.stringify(partitionedDiagnostics)) return;
  const monolithicRows = new Set(canonicalMonolithic.map((finding) => JSON.stringify(finding)));
  const partitionedRows = new Set(canonicalPartitioned.map((finding) => JSON.stringify(finding)));
  const added = canonicalPartitioned.filter((finding) => !monolithicRows.has(JSON.stringify(finding))).map((finding) => `${finding.id}@${finding.location}`).slice(0, 10);
  const missing = canonicalMonolithic.filter((finding) => !partitionedRows.has(JSON.stringify(finding))).map((finding) => `${finding.id}@${finding.location}`).slice(0, 10);
  const diagnosticMismatch = JSON.stringify(monolithicDiagnostics) === JSON.stringify(partitionedDiagnostics) ? "" : "; deduplicated errors/skips/path census differs";
  throw new Error(`partitioned Semgrep result differs from the monolithic cold control: partitioned=${partitionedFindings.length}, monolithic=${monolithicFindings.length}; partition-only [${added.join(", ")}]; monolithic-only [${missing.join(", ")}]${diagnosticMismatch}`);
}

async function runSemgrepEngine({ context, phaseCache, authGuards, semgrepRegistry, listedCredentials, countedCredentials }: SemgrepInput): Promise<{ findings: Finding[]; diagnostics: SemgrepDiagnosticEvidence; executionPlan?: SemgrepExecutionOutcomeReceipt }> {
  const scanDir = context.legacyAdapterRoot();
  const findings: Finding[] = [];
  if (semgrepRegistry) phaseCache = bindSemgrepRegistryInput(semgrepRegistry, phaseCache);
  const owned = semgrepRegistry ? materializeSemgrepRegistryExecution(semgrepRegistry) : undefined;
  const registryConfigs = owned?.files ?? phaseCache?.materializedInputs?.semgrep;
  // GitLab #1866: with no snapshot, runSemgrep materialized the packs into a directory it deleted before the
  // results were annotated, so a registry taint rule could not be re-run for its trace. It now materializes
  // them into this engine-owned directory, kept until the scan ends.
  const unpinnedRoot = registryConfigs ? undefined : mkdtempSync(join(tmpdir(), "harvey-semgrep-unpinned-registry-"));
  try {
    const semgrep = phaseCache?.semgrepFamilies && registryConfigs
      ? await runSemgrepPartitioned(scanDir, registryConfigs, phaseCache.semgrepFamilies)
      : runSemgrep(scanDir, registryConfigs, unpinnedRoot);
    const monolithicConfigs = registryConfigs ?? ("registryFiles" in semgrep ? semgrep.registryFiles : undefined);
    if (semgrepRegistry && semgrep.executionPlan) assertSemgrepRegistryExecution(semgrepRegistry, semgrep.executionPlan);
    if (semgrep.failure) {
      findings.push(semgrepUnavailableFinding(semgrep.failure));
    } else {
      const projectGuards = [
        ...discoverAuthGuards(context.loadedSources.filter((file) => !NON_PRODUCT.test(file.path)), supabaseSessionReads(context.sourceFiles, context.pathAliases)),
        ...(authGuards ?? []),
      ];
      // GitLab #1628: Semgrep's directory walk skips .mts/.cts, so a Vite config in either is read here.
      const viteExplicit = runViteConfigExplicitPass(scanDir);
      // GitLab #1678: a guard list one file exports and another widens is not fixed, which no one-file run can see.
      const crossFileGuardLists = runCrossFileGuardListPass(scanDir);
      // GitLab #1889: the Dockerfile spelling of harvey-next-dev-production-command is decided by build stage, in code.
      const nextDevDockerfiles = runNextDevDockerfilePass(scanDir, context.paths, (path) => context.readAdmittedText(path));
      // GitLab #1708: the snippet and taint trace are read from the target once per distinct result, so the
      // verify-mode second pass does not re-run Semgrep for the same matches.
      const annotated = new Map<string, ReturnType<typeof annotateSemgrepResults>[number]>();
      const resultKey = (result: { check_id: string; path: string; start?: { line?: number; col?: number }; end?: { line?: number; col?: number } }): string => [result.check_id, result.path, result.start?.line, result.start?.col, result.end?.line, result.end?.col].join("\0");
      const annotate = (results: Parameters<typeof annotateSemgrepResults>[1]): ReturnType<typeof annotateSemgrepResults> => {
        const missing = results.filter((result) => !annotated.has(resultKey(result)));
        annotateSemgrepResults(scanDir, missing, monolithicConfigs).forEach((result, index) => annotated.set(resultKey(missing[index]!), result));
        return results.map((result) => annotated.get(resultKey(result))!);
      };
      // GitLab #1746: the path-builder pass re-reads only files the scan reported an open redirect in, so it
      // runs per envelope; the verify-mode controls hand it the same envelope again, which it answers once.
      const pathBuilderPasses = new Map<string, ReturnType<typeof runCrossFilePathBuilderPass>>();
      const pathBuilderPass = (output: typeof semgrep.result): ReturnType<typeof runCrossFilePathBuilderPass> => {
        const key = JSON.stringify((output.results ?? []).map((result) => [result.check_id, result.path, result.start?.line, result.start?.col]).sort());
        if (!pathBuilderPasses.has(key)) pathBuilderPasses.set(key, runCrossFilePathBuilderPass(scanDir, output, context.pathAliases));
        return pathBuilderPasses.get(key)!;
      };
      // GitLab #1844: a path-traversal row in a test- or tooling-named file keeps its severity when a shipping
      // module imports the file; the shared import graph decides, built only when such a row asks.
      const shippingGraph = { scanDir, sources: context.envSourceFiles, importGraph: () => context.importGraph };
      const repeatsListed = listedCredentials && listedCredentialResult(listedCredentials, scanDir);
      const repeatsCounted = countedCredentials && listedCredentialResult(countedCredentials, scanDir);
      const findingsFor = (rawDirectoryScan: typeof semgrep.result): Finding[] => {
        const merged = withExplicitPassResults(withExplicitPassResults(withExplicitPassResults(rawDirectoryScan, viteExplicit), crossFileGuardLists), nextDevDockerfiles);
        const pathBuilders = pathBuilderPass(merged);
        const raw = withExplicitPassResults(merged, pathBuilders);
        // runSemgrep/runSemgrepPartitioned already crossed the strict raw binary boundary and
        // intentionally removed raw timeout telemetry. Treat their returned value as canonical;
        // parsing it as raw again rejects the deliberately absent fixpoint_timeouts field.
        const output = canonicalizeSemgrepOutput(raw, "canonical");
        // GitLab #1551: the guard partition is EXEMPT from the conservation ledger (it is the rule's
        // own predicate; src/conservation-ledger.ts says why). The marker partition and the fold
        // inside parseSemgrepFindings declare what they drop on a finding they emit, and
        // declareSemgrepIntake fails the probe if any other result goes missing between here and there.
        const { reported: guardCleared } = partitionGuardTokenSuppressed(output, projectGuards);
        const { reported, suppressed } = partitionMarkerSuppressed({ results: guardCleared });
        return [
          ...declareSemgrepIntake(guardCleared, scanDir, parseSemgrepFindings({ results: annotate(reported) }, shippingGraph, repeatsListed, repeatsCounted), semgrepSuppressionFinding(suppressed, scanDir)),
          ...semgrepScopeFinding(scanDir, output, viteExplicit.scanned),
          ...crossFileGuardListUnreadFinding(crossFileGuardLists.unread ?? []),
          ...crossFilePathBuilderUncheckedFinding(pathBuilders.unchecked),
          ...semgrepErrorFinding(scanDir, output),
        ];
      };
      const partitionedFindings = [
        ...findingsFor(semgrep.result),
        ...(semgrep.executionPlan ? semgrepApplicabilityFindings(semgrep.executionPlan, "monolithicScanned" in semgrep ? semgrep.monolithicScanned : undefined) : []),
        ...(semgrep.executionPlan ? semgrepTaintNotAssessedFindings(semgrep.executionPlan) : []),
        ...semgrepPinnedRuleExclusionFindings(semgrep.pinnedExclusions ?? []),
        ...semgrepUndecodableNameFinding(scanDir),
      ];
      findings.push(...partitionedFindings);
      if (phaseCache?.semgrepFamilies?.mode === "verify") {
        const monolithic = runSemgrep(scanDir, monolithicConfigs);
        if (semgrepRegistry && monolithic.executionPlan) assertSemgrepRegistryExecution(semgrepRegistry, monolithic.executionPlan);
        if (monolithic.failure) throw new Error(`Semgrep monolithic parity control did not complete: ${monolithic.failure}`);
        // Family-level timeout assessment is topology-specific one-way telemetry. The strict parity
        // control compares finding/error/scope semantics; the partitioned production plan alone
        // supplies its conservatively attributed NotAssessed rows.
        const monolithicFindings = findingsFor(monolithic.result);
        const strictPartitionedFindings = findingsFor(semgrep.result);
        assertSemgrepMonolithicParity(scanDir, monolithic.result, semgrep.result, monolithicFindings, strictPartitionedFindings);
        phaseCache.onEvent?.(`SEMGREP MONOLITHIC PARITY PASS: ${strictPartitionedFindings.length} normalized finding(s) from ${(semgrep as { records?: unknown[] }).records?.length ?? 0} exhaustive family artifact(s)`);
      }
    }
    findings.push(...checkMissingCsp(scanDir));
    findings.push(...checkHostingConfigHeaders(scanDir));
    findings.push(...checkPublicDirSensitive(scanDir));
    const diagnostics = semgrepDiagnosticEvidence(semgrep.failure
      ? { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } }
      : semgrep.result, scanDir);
    const executionPlan = "executionPlan" in semgrep ? semgrep.executionPlan as SemgrepExecutionOutcomeReceipt | undefined : undefined;
    if (phaseCache?.semgrepFamilies && registryConfigs && !semgrep.failure && !executionPlan) {
      throw new Error("partitioned Semgrep completed without an actual runtime family execution-plan receipt");
    }
    if (!semgrep.failure && !executionPlan) {
      findings.push(semgrepUnavailableFinding("Semgrep completed without a schema-10 family applicability outcome receipt"));
    }
    context.recordToolResult("semgrep", { failure: semgrep.failure, findings: findings.length, diagnostics, executionPlan });
    return { findings, diagnostics, ...(executionPlan ? { executionPlan } : {}) };
  } finally {
    owned?.cleanup();
    if (unpinnedRoot) rmSync(unpinnedRoot, { recursive: true, force: true });
  }
}

// Semgrep walks the scan directory itself, so it can report a file admission declined under the
// target-path identity contract (#1373). It did examine that file: keep the unit, percent-encoded
// in its own kind, rather than refusing the phase or dropping the count.
function targetPathExaminedUnits(producer: string, paths: readonly string[]): MechanicalExaminedUnitIdentity[] {
  return paths.map((identity) => targetPathIdentityProblem(identity)
    ? { producer, kind: "encoded-target-path", identity: encodedTargetPath(identity) }
    : { producer, kind: "target-path", identity });
}

function receiptRecord(input: Omit<MechanicalProducerRecord, "unitsExamined">): MechanicalProducerRecord {
  return { ...input, unitsExamined: input.examinedUnitIdentities.length };
}

function companionPaths(paths: readonly string[]): string[] {
  const names = new Set(["next.config.js", "next.config.mjs", "next.config.ts", "middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js", "vercel.json", "_headers", "netlify.toml", "public/_headers"]);
  return paths.filter((path) => names.has(path) || path.startsWith("public/")).sort();
}

function examinedSemgrepPaths(scanDir: string, execution: SemgrepExecutionOutcomeReceipt | undefined): string[] {
  if (!execution) return [];
  return [...new Set(execution.families
    .filter((family) => family.status === "succeeded")
    .flatMap((family) => family.attempts[0]?.scanned ?? [])
    .map((path) => path.startsWith("<SEMGREP_TARGET_ROOT>/")
      ? path.slice("<SEMGREP_TARGET_ROOT>/".length)
      : path.startsWith("/") ? relative(scanDir, path) : path))].sort();
}

function pathSetDigest(paths: readonly string[]): string {
  return createHash("sha256").update(JSON.stringify([...paths].sort())).digest("hex");
}

export async function runRegisteredSemgrepEngines(input: SemgrepInput): Promise<{ findings: Finding[]; records: MechanicalProducerRecord[]; diagnostics: SemgrepDiagnosticEvidence; executionPlan?: SemgrepExecutionOutcomeReceipt }> {
  const findings: Finding[] = [];
  const records: MechanicalProducerRecord[] = [];
  let diagnostics: SemgrepDiagnosticEvidence | undefined;
  let executionPlan: SemgrepExecutionOutcomeReceipt | undefined;
  for (const engine of SEMGREP_ENGINES) {
    const started = performance.now();
    const emitted = await input.context.asProducer(engine.id, LEGACY_ROOT_PRODUCERS.has(engine.id), () => engine.invoke(input));
    assertProducerTaxonomyOwnership(engine, emitted.findings);
    findings.push(...emitted.findings);
    diagnostics = emitted.diagnostics;
    executionPlan = emitted.executionPlan;
    const companions = companionPaths(input.context.paths);
    // The scope holds the root grant alone: the execution plan is passed to examinedSemgrepPaths directly, as on main, so
    // the walk of src/evidence-source-text.test.ts follows it as before (GitLab #2117).
    const examinedPaths = [...new Set([...examinedSemgrepPaths(input.context.asPreparation("fn:runRegisteredSemgrepEngines", LEGACY_ROOT_PREPARATIONS.has("fn:runRegisteredSemgrepEngines"), () => input.context.legacyAdapterRoot()), executionPlan), ...companions])].sort();
    const examinedUnitIdentities = targetPathExaminedUnits(engine.id, examinedPaths);
    const unresolved = !executionPlan || executionPlan.families.some((family) => family.status === "not-assessed");
    const noApplicable = !!executionPlan && executionPlan.families.every((family) => family.status === "not-applicable");
    const broadPaths = [...new Set(executionPlan
      ? executionPlan.families.flatMap((family) => family.applicabilityPopulation.resolution === "unresolved"
        ? input.context.paths
        : family.applicabilityPopulation.candidatePaths)
      : input.context.paths)].sort();
    const status: MechanicalProducerRecord["status"] = unresolved
      ? examinedPaths.length > 0 ? "partial" : "not-assessed"
      : noApplicable && companions.length === 0 ? "not-applicable" : "ran";
    const notAssessed = unresolved ? {
      reason: "One or more Semgrep families lacked an examined or independently proven no-applicable runtime outcome.",
      provenance: "Schema-10 Semgrep family applicability outcomes and companion configuration path selection.",
      falsifier: "Rerun until every planned Semgrep family is examined or independently proves an empty applicable target population.",
      inventory: {
        broadUnits: broadPaths.length,
        selectedUnits: examinedPaths.length,
        pathSetDigest: pathSetDigest(broadPaths),
        scope: "Schema-10 resolved rule candidates plus the complete tracked target inventory for unresolved language selectors.",
      },
    } : undefined;
    records.push(receiptRecord({ detector: engine.id, phase: engine.phase, order: engine.order, module: engine.module, examinedUnitIdentities, findings: emitted.findings.length, durationMs: performance.now() - started, status, ...(notAssessed ? { notAssessed } : {}) }));
  }
  if (!diagnostics) throw new Error("Semgrep registry produced no diagnostic evidence");
  return { findings, records, diagnostics, ...(executionPlan ? { executionPlan } : {}) };
}

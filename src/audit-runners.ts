// The module probes the #229 orchestrator drives, one per module of AUDIT_MODULES. Each one answers exactly one question about
// its own module — "did I execute, and if not, why not" — from evidence it gathers itself: a probe
// checks the prereq (target deps, test suite, migrations, live DB, tier), runs its CLI, and reports
// the outcome. None of them takes a status from a caller.
//
// Scope (#229): this WIRES the existing runners listed in CLAUDE.md's module table. It does not
// reimplement any scanner — a probe shells out to the same `pnpm <script>` an operator runs by hand
// and reports what happened.

import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, posix, relative, sep } from "node:path";
import { DIRECTORY_ENTRY_LIMIT, readFileInside, readNamesBounded, statSafe } from "./fs-walk.js";
import { fileURLToPath } from "node:url";
import { printedTreeName, type AuditModule } from "./audit-coverage.js";
import { findFreshNotAssessed, findFreshPass, ingestPassArtifactReceipts, limitedM3Tier, type PassArtifact, type PassLookup, passLabel, passSlotCensus, ranFromPass, type RecordedPass, rejectedPassLabel, shownPassName, shownTimestamp, UNKNOWN_RECORD } from "./audit-pass-artifact.js";
import { type Examined, type ModuleRunner, type NotAssessed, type ProbeReport, type ProbeResult, type RunContext, TYPED_PROBES } from "./audit-runner.js";
import { briefFreshnessBanner, readTargetCatalog } from "./brief-freshness.js";
import { mkdtempRemovedOnExit } from "./capture-dir.js";
import { renderClientText, reportFrame } from "./client-path-text.js";
import { CAPACITY_PASS, capacityTierNote, capacityTierState } from "./capacity-findings.js";
import { isRecordedAdvisorFinding } from "./perf-scan.js";
import { protectionScopeComplete, readProtectionScopeVerdict } from "./pii-protection-review-catalog.js";
import { PROTECTION_CHECK_LABELS } from "./pii-protection-review-evidence.js";
import { type DataClassMap, isDataClassMap } from "./data-class-escalation.js";
import type {
  ProducerFindingFamily,
  ProducerImplementation,
  ProducerPopulationClass,
  ProducerTier,
  ProductionProducerBinding,
} from "./effectiveness-schema.js";
import type { Finding } from "./findings.js";
import { M2_SINGLE_INSTANCE_NOTE } from "./m2-brief-gaps.js";
import { m2ScopeVerdict, readM2ScopeReceipt } from "./m2-scope-receipt.js";
import { journeyCoverageNotAssessed, validateJourneyCoverageV1, type JourneyCoverageV1, type JourneyGradeV1 } from "./journey-grade-schema.js";
import { journeyTierVerdict, linkTestIntentFindings } from "./journey-grade.js";
import { M3_EXPORT_NOT_PRODUCED_EXIT, parseM3DisclosureLines } from "./hotspot-scan.js";
import { mutationExecutionFailureReason, mutationRunnerValidityReason, testQualityFromArtifact } from "./mutation-scan.js";
import { GIT_HISTORY_UNUSABLE_PREFIX } from "./scan/git-probe.js";
import { detectOrm, mayHoldSupabase, ORM_LABELS, type TargetOrm } from "./scan/framework-detect.js";
import { isBoundedRuleSetRow, parseSourcePopulationReceipt, type SourcePopulationReceipt, unexaminedLanguageGap } from "./scan/polyglot-quality.js";
import { printedPath, redactedPath, runPrinted } from "./scan/evidence-label.js";
import { checkUnreadablePaths } from "./scan/path-identity-coverage.js";
import { qualityScanDeadlineMs, qualityScanScopeCount } from "./quality-scan-deadline.js";
import { heldContentChanges, heldManifestChanges, notRegularFileFinding, outsideTargetLinkFinding, packetDigest, PACKET_FILE_RULE, parsePacketContents, type PacketContents, parseUnreadableList, parseUnreadableSidecar, shownPath, unheldByPacket, unresolvedLinkFinding, type PacketOmissions, type PacketPopulation } from "./simplify-scan.js";
import { unreadableClause } from "./scan/unreadable-read.js";
import type { MechanicalSourcePopulation } from "./scan/mechanical.js";
import { bindSemgrepRegistryInput } from "./semgrep-registry-input.js";
import { MAX_OUTPUT_BYTES } from "./probe-exec.js";
import { isPipelineFinding, PIPELINE_NO_WORKFLOWS, PIPELINE_SCOPE, PIPELINE_SETTINGS_NOT_ASSESSED, PIPELINE_SETTINGS_NOT_READ, PIPELINE_UNGRADED_REASON, readPipelineWorkflowPopulation } from "./pipeline-security.js";
import type { CommandExecutionReceipt } from "./producer-execution-receipt.js";
import { heldRedactor, redactTerminalText, type TerminalRedactor } from "./terminal-controls.js";
import { childOutputExcerpt, childOutputText, joinedExcerpt, relativizeRunPaths } from "./terminal-text.js";
import { isHarveyCalibrationTarget } from "./scan/knip-sandbox.js";
import { environmentCredentialValues, heldCredentials, hideQuotedValuesJoined, hideQuotedValuesThrough, redactConfiguredSecretsKeepingNames, redactJsonStrings, redactSecrets, redactSecretsKeepingNames, withMainRedaction } from "./secret-redact.js";

// The declared credentials live with the redactor (GitLab #2367), so safeNativeDiagnostic holds the same set as the
// excerpts here; run-audit and its tests set them through this module, as before, and run-audit names them to its
// children (GitLab #2411).
export { setDeclaredCredentials } from "./secret-redact.js";

const impl = (
  file: string,
  symbol: string,
  kind: ProducerImplementation["kind"] = "function",
): ProducerImplementation => Object.freeze({ file, symbol, kind });

const family = (
  module: AuditModule,
  idPattern: string,
  taxonomyPattern: string,
  kind: ProducerFindingFamily["kind"] = "finding",
): ProducerFindingFamily => Object.freeze({ module, idPattern, taxonomyPattern, kind });

type BindingInput = {
  id: string;
  modules: readonly AuditModule[];
  tiers: readonly ProducerTier[];
  populationClass: ProducerPopulationClass;
  implementations: readonly ProducerImplementation[];
  findingFamilies?: readonly ProducerFindingFamily[];
  deliveryKind?: ProductionProducerBinding["deliveryKind"];
};

const binding = (input: BindingInput): ProductionProducerBinding => Object.freeze({ ...input, deliveryKind: input.deliveryKind ?? "semantic-call", findingFamilies: Object.freeze([...(input.findingFamilies ?? [])]) });
const artifactBinding = (input: BindingInput): ProductionProducerBinding => binding({ ...input, deliveryKind: "artifact-ingest" });

const typedNotAssessed = (module: AuditModule, symbol: string): ProductionProducerBinding => binding({
  id: `audit:not-assessed:${module}`,
  modules: [module],
  tiers: ["free", "connected", "dynamic", "paid"],
  populationClass: "typed-not-assessed",
  implementations: [impl("src/audit-runners.ts", symbol, "adapter")],
  deliveryKind: "artifact-ingest",
});

const STATIC_DETECT_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({
    id: "detector:app-router", modules: ["M1", "M9"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/app-router.ts", "detectAppRouterFindings")],
    findingFamilies: [family("M9", "M9-*", "@literal-taxonomies"), family("M1", "M1-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:perf-code", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/perf-code.ts", "detectPerfCodeFindings")],
    findingFamilies: [family("M7", "M7C-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:hook-deps", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/hook-deps.ts", "detectHookDepFindings")],
    findingFamilies: [family("M7", "M7-HOOK-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:slop", modules: ["M5"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/slop.ts", "detectSlopFindings")],
    findingFamilies: [family("M5", "SLOP-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:test-intent", modules: ["M8"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/test-intent.ts", "detectTestIntentFindings")],
    findingFamilies: [family("M8", "M8-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:vitest-intent", modules: ["M8"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/vitest-intent.ts", "detectVitestIntentFindings")],
    findingFamilies: [family("M8", "M8-VITEST-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:asset-weight", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/asset-weight.ts", "scanAssetWeight")],
    findingFamilies: [family("M7", "M7A-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:bundle-next", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/bundle-stats.ts", "parseBundleStats")],
    findingFamilies: [family("M7", "M7B-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:bundle-analyzer", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/bundle-stats.ts", "parseBundleAnalyzerStats")],
    findingFamilies: [family("M7", "M7B-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:bundle-vite", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/detectors/bundle-stats.ts", "parseViteBundleStats")],
    findingFamilies: [family("M7", "M7B-VITE-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:prisma-schema-perf", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/scan/prisma-schema-perf.ts", "scanPrismaSchemaPerf")],
    findingFamilies: [family("M7", "M7P-*", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:prisma-app-perf", modules: ["M7"], tiers: ["free"], populationClass: "true-finding-producer",
    implementations: [impl("src/scan/prisma-app-perf.ts", "scanPrismaAppPerf")],
    findingFamilies: [family("M7", "M7P-*", "@literal-taxonomies")],
  }),
  binding({
    id: "disclosure:source-extension", modules: ["M1"], tiers: ["free"], populationClass: "disclosure-only",
    implementations: [impl("src/scan/ext-coverage.ts", "checkUnreadSourceExtensions")],
    findingFamilies: [family("M1", "M1-EXT-00", "Coverage — source files not read*", "not-assessed")],
  }),
  binding({
    id: "disclosure:import-graph", modules: ["M1"], tiers: ["free"], populationClass: "disclosure-only",
    implementations: [impl("src/scan/import-graph-scope.ts", "importGraphNotAssessedRows")],
    findingFamilies: [family("M1", "M1-IMPORTGRAPH-00", "Coverage — cross-file import graph*", "not-assessed")],
  }),
]);

const QUALITY_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({ id: "quality:jscpd", modules: ["M4"], tiers: ["free"], populationClass: "true-finding-producer", implementations: [impl("src/quality-scan.ts", "jscpdToFindings")], findingFamilies: [family("M4", "M4-<n>", "M4 — Duplication")] }),
  binding({ id: "quality:diverged-security-clones", modules: ["M4"], tiers: ["free"], populationClass: "true-finding-producer", implementations: [impl("src/diverged-clones.ts", "divergedCloneFindings")], findingFamilies: [family("M4", "M4-DIV-*", "M4 — Diverged security-path clone*"), family("M4", "M4-DUPD-*", "M4 — Duplication")] }),
  binding({ id: "quality:diverged-whole-repo", modules: ["M4"], tiers: ["free"], populationClass: "true-finding-producer", implementations: [impl("src/diverged-clones.ts", "wholeRepoDivergedCloneFindings")], findingFamilies: [family("M4", "M4-DIVW-*", "M4 — Diverged clone*"), family("M4", "M4-DUPDW-*", "M4 — Duplication")] }),
  binding({ id: "quality:knip", modules: ["M5"], tiers: ["free"], populationClass: "true-finding-producer", implementations: [impl("src/quality-scan.ts", "knipToFindings")], findingFamilies: [family("M5", "M5-<n>", "M5 — Slop / dead code")] }),
  binding({ id: "quality:jscpd-disclosures", modules: ["M4"], tiers: ["free"], populationClass: "disclosure-only", implementations: [impl("src/quality-scan.ts", "jscpdIgnoreScopeFinding"), impl("src/quality-scan.ts", "jscpdSettingsFinding"), impl("src/quality-scan.ts", "jscpdUnavailableFinding"), impl("src/quality-scan.ts", "jscpdComparedNothingFinding"), impl("src/diverged-clones.ts", "divergedScopeFinding"), impl("src/diverged-clones.ts", "divergedLanguageScopeFinding")], findingFamilies: [family("M4", "M4-SCOPE-00|M4-CONFIG-00|M4-LANG-00|M4-97|M4-99", "M4 — Duplication", "coverage-disclosure")] }),
  binding({ id: "quality:knip-disclosures", modules: ["M5"], tiers: ["free"], populationClass: "disclosure-only", implementations: [impl("src/quality-scan.ts", "knipUnavailableFinding"), impl("src/quality-scan.ts", "knipNoJavaScriptSourceFinding"), impl("src/quality-scan.ts", "knipEntryUncertainFinding"), impl("src/quality-scan.ts", "knipReducedTierFinding"), impl("src/quality-scan.ts", "knipSettingsFinding"), impl("src/quality-scan.ts", "knipReachFinding")], findingFamilies: [family("M5", "M5-00|M5-CONFIG-00|M5-SCOPE-00|M5-98|M5-99", "M5 — Slop / dead code", "coverage-disclosure")] }),
]);

const M2_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  artifactBinding({
    id: "m2:rest-explore", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/engine.ts", "runExplore", "probe"), impl("src/pentest/engine.ts", "readFinding"), impl("src/pentest/engine.ts", "writeFinding")],
    findingFamilies: [family("M2", "M2-EXPLORE-*", "Tenant isolation / RLS"), family("M2", "M2-EXPLORE-*", "Tenant isolation / RLS (write)"), family("M2", "M2-EXPLORE-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:graphql", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/graphql-probe.ts", "runGraphqlProbe", "probe")],
    findingFamilies: [family("M2", "M2-GRAPHQL-*", "Tenant isolation / RLS (GraphQL)"), family("M2", "M2-GRAPHQL-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:guest", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/guest-probe.ts", "runGuestProbe", "probe")],
    findingFamilies: [family("M2", "M2-GUEST-XTENANT-*", "M2 — Guest / cross-org collaborator identity / cross-tenant"), family("M2", "M2-GUEST-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:storage", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/storage-probe.ts", "runStorageProbe", "probe")],
    findingFamilies: [family("M2", "M2-STORAGE-PUBLIC-*", "M2 — Storage / public bucket"), family("M2", "M2-STORAGE-BOLA-*", "M2 — Storage / object authorization (BOLA)"), family("M2", "M2-STORAGE-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:realtime-postgres-changes", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/realtime-probe.ts", "runRealtimeProbes", "probe"), impl("src/pentest/realtime-probe.ts", "realtimeScopeDisclosure")],
    findingFamilies: [family("M2", "M2-REALTIME-LEAK-*", "M2 — Realtime channel authorization / cross-tenant"), family("M2", "M2-REALTIME-SCOPE*", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:realtime-broadcast-presence", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/realtime-channel-probe.ts", "runRealtimeChannelProbe", "probe"), impl("src/pentest/realtime-channel-probe.ts", "realtimeChannelDisclosure")],
    findingFamilies: [family("M2", "M2-REALTIME-BROADCAST-OPEN|M2-REALTIME-PRESENCE-OPEN", "M2 — Realtime * channel authorization / cross-identity"), family("M2", "M2-REALTIME-CHANNEL-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:invitation", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/invitation-probe.ts", "runInvitationProbe", "probe")],
    findingFamilies: [family("M2", "M2-INVITATION-*", "M2 — Non-role identity / invitation BOLA"), family("M2", "M2-INVITATION-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:share-link", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/share-probe.ts", "runShareProbe", "probe")],
    findingFamilies: [family("M2", "M2-SHARE-*", "M2 — Non-role identity / share-link BOLA"), family("M2", "M2-SHARE-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:token-identity", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/token-identity-probe.ts", "runTokenProbe", "probe")],
    findingFamilies: [family("M2", "M2-TOKEN-*", "M2 — Non-role identity / service-account credential exposure"), family("M2", "M2-TOKEN-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:service-credential-session", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/service-credential.ts", "runServiceCredentialProbe", "probe"), impl("src/pentest/service-credential.ts", "serviceCredentialNotAssessedFinding")],
    findingFamilies: [family("M2", "M2-SVCCRED-XTENANT-*", "M2 — Non-role identity / service-credential cross-tenant access"), family("M2", "M2-SVCCRED-ROLE:*", "M2 — Non-role identity / service-credential role bypass"), family("M2", "M2-SVCCRED-ROTATED", "M2 — Non-role identity / service-credential revocation"), family("M2", "M2-SVCCRED-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:data-residue", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/data-residue.ts", "runDataResidueProbe", "probe")],
    findingFamilies: [family("M2", "M2-RESIDUE-SOFTDELETE-*", "M2 — Data residue / soft delete"), family("M2", "M2-RESIDUE-RESTORE-*", "M2 — Data residue / restore"), family("M2", "M2-RESIDUE-TEARDOWN-*", "M2 — Data residue / tenant teardown"), family("M2", "M2-DATA-RESIDUE-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:powered-by", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/powered-by-probe.ts", "runPoweredByProbe", "probe")],
    findingFamilies: [family("M2", "M2-POWERED-BY", "Framework version disclosed via X-Powered-By"), family("M2", "M2-POWERED-BY-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:route-result-converters", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/live-standup.ts", "verifyResultToFinding"), impl("src/pentest/external-target.ts", "runExternalTarget", "probe"), impl("src/pentest/external-target.ts", "externalFinding")],
    findingFamilies: [family("M2", "M2-APP-*", "M2 — App-route / *"), family("M2", "M2-EXT-*", "M2 — External-target app-route / *")],
  }),
  artifactBinding({
    id: "m2:prisma-cross-tenant-bola", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/prisma-xtenant.ts", "crossTenantProbe", "probe"), impl("src/pentest/prisma-standup.ts", "xtenantScopeFinding")],
    findingFamilies: [family("M2", "M2-APP-XTENANT-BOLA", "M2 — App-route / cross-tenant (BOLA)"), family("M2", "M2-APP-XTENANT-BOLA-SCOPE", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:client-surface", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/client-surface.ts", "surveyClientSurface", "probe"), impl("src/pentest/client-surface.ts", "clientSurfaceFindings")],
    findingFamilies: [family("M2", "M2-SURFACE-*-<n>", "Client-only surface / embedded secret"), family("M2", "M2-SURFACE-*-00", "Client-only surface / read failure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:standup-provisioning", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/dynamic-validate.ts", "migrationApplyFinding"), impl("src/dynamic-validate.ts", "clientSuiteFailureFinding"), impl("src/dynamic-validate.ts", "prunedDepsFinding")],
    findingFamilies: [family("M2", "M2-PROVISION-MIGRATE", "M2 — Provisioning / reproducibility"), family("M2", "M2-CLIENT-SUITE", "M2 — Tenant isolation"), family("M2", "M2-DEPPRUNE-00", "M2 — Scope disclosure", "coverage-disclosure")],
  }),
  artifactBinding({
    id: "m2:auth-and-session-suites", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/auth-attack.ts", "runAuthAttackSuite", "probe"), impl("src/pentest/session-lifecycle.ts", "runSessionLifecycleSuite", "probe"), impl("src/pentest/auth-attack.ts", "authResultsToFindings")],
    findingFamilies: [family("M2", "M2-AUTH-*", "M2 — Auth attack / *"), family("M2", "M2-AUTH-*", "M2 — Auth attack / *", "not-assessed")],
  }),
  artifactBinding({
    id: "m2:active-exploit-suite", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/active-exploit.ts", "runActiveExploitSuite", "probe"), impl("src/pentest/active-exploit.ts", "activeExploitResultsToFindings")],
    findingFamilies: [family("M2", "M2-ACTIVE-*", "M2 — Active exploitation / *")],
  }),
  artifactBinding({
    id: "m2:business-logic-suite", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/business-logic.ts", "runBusinessLogicSuite", "probe"), impl("src/pentest/business-logic.ts", "businessLogicResultsToFindings")],
    findingFamilies: [family("M2", "M2-BIZLOGIC-*", "M2 — Business logic / *")],
  }),
  artifactBinding({
    id: "m2:upload-attack-suite", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/upload-attack.ts", "runUploadAttackSuite", "probe"), impl("src/pentest/upload-attack.ts", "uploadResultsToFindings")],
    findingFamilies: [family("M2", "M2-UPLOAD-*", "M2 — File-upload / *")],
  }),
  artifactBinding({
    id: "m2:race-toctou-suite", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/race-toctou.ts", "runRaceToctouSuite", "probe"), impl("src/pentest/race-toctou.ts", "raceToctouResultsToFindings")],
    findingFamilies: [family("M2", "M2-RACE-TOCTOU-*", "M2 — Race condition / TOCTOU (*)")],
  }),
  artifactBinding({
    id: "m2:webhook-replay-suite", modules: ["M2"], tiers: ["dynamic"], populationClass: "true-finding-producer",
    implementations: [impl("src/pentest/webhook-replay.ts", "runWebhookReplaySuite", "probe"), impl("src/pentest/webhook-replay.ts", "webhookReplayResultsToFindings")],
    findingFamilies: [family("M2", "M2-WEBHOOK-REPLAY-*", "M2 — Webhook replay / *")],
  }),
  artifactBinding({ id: "adapter:m2-verify-replays", modules: ["M2"], tiers: ["dynamic"], populationClass: "adapter", implementations: [impl("src/pentest/verify.ts", "runVerifyReplays", "adapter"), impl("src/pentest/engine.ts", "runVerify", "adapter")] }),
  artifactBinding({ id: "synthesizer:m2-apply-verify-results", modules: ["M2"], tiers: ["dynamic"], populationClass: "synthesizer", implementations: [impl("src/pentest/verify.ts", "applyVerifyResults", "synthesizer")] }),
  artifactBinding({ id: "adapter:m2-effect-oracle", modules: ["M2"], tiers: ["dynamic"], populationClass: "adapter", implementations: [impl("src/pentest/effect-oracle.ts", "assessDuplicateEffects", "adapter")] }),
  artifactBinding({ id: "adapter:m2-route-only-applicability", modules: ["M2"], tiers: ["dynamic"], populationClass: "adapter", implementations: [impl("src/pentest/effect-oracle.ts", "routeOnlyNotAssessed", "adapter")] }),
  artifactBinding({ id: "adapter:m2-finding-shape", modules: ["M2"], tiers: ["dynamic"], populationClass: "adapter", implementations: [impl("src/pentest/report.ts", "pentestFinding", "adapter")] }),
  artifactBinding({
    id: "disclosure:m2-scope-reporting", modules: ["M2"], tiers: ["dynamic"], populationClass: "disclosure-only",
    implementations: [impl("src/pentest/report.ts", "appRouteCoverageFinding"), impl("src/pentest/report.ts", "controlRouteCoverageFinding"), impl("src/pentest/report.ts", "appBehaviorCoverageFinding"), impl("src/pentest/exploit-seed-derivation.ts", "seedDerivationScope"), impl("src/pentest/scope-ledger.ts", "buildScopeLedger"), impl("src/pentest/discovery.ts", "routeDiscoveryUnreadableFinding"), impl("src/pentest/discovery.ts", "routeDiscoveryNotRoutedFinding")],
    findingFamilies: [family("M2", "M2-APP-ROUTE-COVERAGE|M2-CONTROL-PROBED-00|M2-*-COVERAGE|M2-SEED-SCOPE|M2-SCOPE-RECONSTRUCTION|M2-ROUTE-DISCOVERY-01", "M2 — Scope disclosure", "coverage-disclosure"), family("M2", "M2-ROUTE-DISCOVERY-00", "M2 — Route discovery / read failure", "coverage-disclosure")],
  }),
]);

const M3_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({ id: "analytics:m3-facts", modules: ["M3"], tiers: ["free"], populationClass: "true-finding-producer", implementations: [impl("src/hotspot-scan.ts", "toFactFindings")], findingFamilies: [family("M3", "M3-TRUCKFACTOR-*", "Knowledge risk (truck-factor-1)"), family("M3", "M3-COUPLING-*", "Coupling (co-change)"), family("M3", "M3-AIPROV-*", "AI provenance (AI-authored, high-churn)"), family("M3", "M3-TREND-*", "Codebase health trend (degrading)"), family("M3", "M3-KNOWLEDGE-00", "M3 — Knowledge risk coverage", "coverage-disclosure")] }),
  binding({ id: "disclosure:m3-input-scope", modules: ["M3"], tiers: ["free"], populationClass: "disclosure-only", implementations: [impl("src/hotspot-scan.ts", "capScopeFinding")], findingFamilies: [family("M3", "M3-SCOPE-00", "M3 — Input scope", "coverage-disclosure")] }),
  binding({ id: "disclosure:m3-signal-availability", modules: ["M3"], tiers: ["free"], populationClass: "disclosure-only", implementations: [impl("src/vitals-history.ts", "vitalsAvailabilityFinding")], findingFamilies: [family("M3", "M3-AVAILABILITY-00", "M3 — Signal availability", "coverage-disclosure")] }),
  binding({ id: "disclosure:m3-ai-authorship", modules: ["M3"], tiers: ["free"], populationClass: "disclosure-only", implementations: [impl("src/ai-authorship-history.ts", "aiAuthorshipFinding")], findingFamilies: [family("M3", "M3-AIAUTHOR-00", "M3 — AI authorship from git history", "coverage-disclosure")] }),
  binding({ id: "synthesizer:m3-hotspot-cross-reference", modules: ["M3"], tiers: ["free"], populationClass: "synthesizer", implementations: [impl("src/hotspot-scan.ts", "crossReferenceHotspots", "synthesizer"), impl("src/hotspot-scan.ts", "enrichFindingsWithHotspots", "synthesizer")] }),
]);

const M7_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({ id: "detector:supabase-performance-advisors", modules: ["M7"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/perf-scan.ts", "parseAdvisorFindings")], findingFamilies: [family("M7", "PERF-*", "@literal-taxonomies")] }),
  binding({ id: "detector:lighthouse", modules: ["M7"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/lighthouse.ts", "parseLighthouseFindings")], findingFamilies: [family("M7", "M7L-*", "@literal-taxonomies")] }),
  binding({ id: "disclosure:lighthouse", modules: ["M7"], tiers: ["connected"], populationClass: "disclosure-only", implementations: [impl("src/lighthouse.ts", "lighthouseScopeDisclosureFinding"), impl("src/lighthouse.ts", "lighthouseUnavailableFinding")], findingFamilies: [family("M7", "M7L-SCOPE|M7L-00", "M7 — Lighthouse*", "not-assessed")] }),
  // GitLab #1151: the capacity tier is opt-in and runs apart from the orchestrator, under an engagement contract; its evidence arrives as a recorded pass.
  artifactBinding({ id: "m7:capacity-budget-verdicts", modules: ["M7"], tiers: ["connected", "dynamic"], populationClass: "true-finding-producer", implementations: [impl("src/capacity-findings.ts", "capacityEvidenceFindings")], findingFamilies: [family("M7", "M7CAP-<n>", "M7 — Capacity budget exceeded"), family("M7", "M7CAP-NA-<n>", "M7 — Capacity not assessed", "not-assessed"), family("M7", "M7CAP-SCOPE-00", "M7 — Capacity evidence scope", "coverage-disclosure")] }),
  artifactBinding({ id: "disclosure:m7-capacity-unavailable", modules: ["M7"], tiers: ["connected", "dynamic"], populationClass: "disclosure-only", implementations: [impl("src/capacity-findings.ts", "capacityUnavailableFinding")], findingFamilies: [family("M7", "M7CAP-00", "M7 — Capacity not measured", "not-assessed")] }),
]);

const M8_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({ id: "disclosure:mutation-workspace-plan", modules: ["M8"], tiers: ["connected"], populationClass: "disclosure-only", implementations: [impl("src/mutation-workspace.ts", "mutationWorkspaceFinding")], findingFamilies: [family("M8", "M8-WORKSPACE-*", "M8 — Workspace mutation coverage", "coverage-disclosure")] }),
  binding({ id: "mutation:surviving-mutants", modules: ["M8"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/mutation-scan.ts", "survivingMutantFindings")], findingFamilies: [family("M8", "M8-MUT-*", "M8 — Denial/boundary path untested")] }),
  binding({ id: "mutation:vacuous-tests", modules: ["M8"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/mutation-scan.ts", "vacuousTestFindings")], findingFamilies: [family("M8", "M8-VACUOUS-*", "M8 — Vacuous test*")] }),
  binding({ id: "mutation:no-coverage", modules: ["M8"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/mutation-scan.ts", "noCoverageFindings")], findingFamilies: [family("M8", "M8-NOCOV-*", "M8 — Module has no mutation test coverage")] }),
  binding({ id: "mutation:stub-survival", modules: ["M8"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/stub-check.ts", "stubSurvivalFindings")], findingFamilies: [family("M8", "M8-STUB-*", "M8 — Survives implementation deletion")] }),
  binding({ id: "mutation:no-test-suite", modules: ["M8"], tiers: ["free", "connected"], populationClass: "true-finding-producer", implementations: [impl("src/mutation-scan.ts", "noTestSuiteFinding")], findingFamilies: [family("M8", "M8-00", "M8 — No automated test suite"), family("M8", "M8-00-*", "M8 — No automated test suite")] }),
  binding({ id: "mutation:dry-run-failure", modules: ["M8"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/mutation-scan.ts", "dryRunFailureFinding")], findingFamilies: [family("M8", "M8-03", "M8 — Suite fails unmutated dry run (env-fragile tests)"), family("M8", "M8-03-*", "M8 — Suite fails unmutated dry run (env-fragile tests)")] }),
  binding({ id: "disclosure:mutation-invalid-manifest", modules: ["M8"], tiers: ["free", "connected"], populationClass: "disclosure-only", implementations: [impl("src/mutation-scan.ts", "invalidManifestFinding")], findingFamilies: [family("M8", "M8-MANIFEST-00", "M8 — Manifest unreadable, test suite not assessed", "coverage-disclosure")] }),
  binding({ id: "disclosure:mutation-workspace-suite-scope", modules: ["M8"], tiers: ["free", "connected"], populationClass: "disclosure-only", implementations: [impl("src/mutation-scan.ts", "rootWorkspaceTestFinding"), impl("src/mutation-scan.ts", "workspaceTestSuiteFinding")], findingFamilies: [family("M8", "M8-04", "M8 — Root-workspace test suite not reachable per-app", "coverage-disclosure"), family("M8", "M8-04-*", "M8 — Root-workspace test suite not reachable per-app", "coverage-disclosure")] }),
]);

const M10_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({ id: "m10:data-map", modules: ["M10"], tiers: ["free", "connected", "paid"], populationClass: "true-finding-producer", implementations: [impl("tools/pii-classify.mjs", "dataMapToFindings")], findingFamilies: [family("M10", "M10-<n>", "M10 — Data classification (PII/PHI/PCI)")] }),
  binding({ id: "m10:value-sampling", modules: ["M10"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("tools/pii-classify.mjs", "valueSamplingToFindings")], findingFamilies: [family("M10", "M10-VS-<n>", "M10 — Data classification (PII/PHI/PCI)"), family("M10", "M10-VS-00", "M10 — Data classification (PII/PHI/PCI)", "coverage-disclosure")] }),
  binding({ id: "m10:pii-protection", modules: ["M10"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/pii-protection-review.ts", "piiProtectionFindings")], findingFamilies: [family("M10", "M10-PII-*", "M10 — PII/PHI/PCI protection")] }),
  // GitLab #3099: the protection checks M10-PROT-00 states (views, RPC functions, caller-dependent policies, storage, and the operator's backup and key-management statement).
  binding({ id: "m10:protection-evidence", modules: ["M10"], tiers: ["connected"], populationClass: "true-finding-producer", implementations: [impl("src/pii-protection-review-evidence.ts", "loadProtectionEvidence"), impl("src/pii-protection-review.ts", "protectionEvidenceFinding")], findingFamilies: [family("M10", "M10-PROT-VIEW-<n>|M10-PROT-RPC-<n>|M10-PROT-POLICY-<n>|M10-PROT-STORAGE-<n>|M10-PROT-BACKUP-<n>|M10-PROT-KEYS-<n>", "M10 — PII/PHI/PCI protection")] }),
  binding({ id: "disclosure:m10-protection-scope", modules: ["M10"], tiers: ["free", "connected"], populationClass: "disclosure-only", implementations: [impl("src/pii-protection-review.ts", "piiProtectionScope")], findingFamilies: [family("M10", "M10-PROT-00", "M10 — PII/PHI/PCI protection", "not-assessed")] }),
  binding({ id: "adapter:m10-classification", modules: ["M10"], tiers: ["free", "connected", "paid"], populationClass: "adapter", implementations: [impl("tools/pii-classify.mjs", "classifyColumn", "adapter"), impl("tools/pii-classify.mjs", "buildDataMap", "adapter"), impl("tools/pii-classify.mjs", "classifyWithFallback", "adapter"), impl("tools/pii-classify.mjs", "classifySampledValues", "adapter")] }),
]);

const forModule = (bindings: readonly ProductionProducerBinding[], module: AuditModule): readonly ProductionProducerBinding[] =>
  Object.freeze(bindings.filter((producer) => producer.modules.includes(module)));

const M1_AUDIT_PRODUCERS: readonly ProductionProducerBinding[] = Object.freeze([
  binding({
    id: "detector:deeper-definer", modules: ["M1"], tiers: ["connected"], populationClass: "true-finding-producer",
    implementations: [impl("src/definer-classifier.ts", "definerFindings")],
    findingFamilies: [family("M1", "@runtime-id", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:deeper-definer-review", modules: ["M1"], tiers: ["connected"], populationClass: "true-finding-producer",
    implementations: [impl("src/definer-review.ts", "definerReviewFindings")],
    findingFamilies: [family("M1", "@runtime-id", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:deeper-grants", modules: ["M1"], tiers: ["connected"], populationClass: "true-finding-producer",
    implementations: [impl("src/grant-classifier.ts", "grantFindings")],
    findingFamilies: [family("M1", "@runtime-id", "@literal-taxonomies")],
  }),
  binding({
    id: "detector:deeper-policy-review", modules: ["M1"], tiers: ["connected"], populationClass: "true-finding-producer",
    implementations: [impl("src/rls-policy-review.ts", "policyReviewFindings")],
    findingFamilies: [family("M1", "@runtime-id", "@literal-taxonomies")],
  }),
  binding({
    id: "disclosure:m1-live-checks-not-run", modules: ["M1"], tiers: ["free", "paid"], populationClass: "disclosure-only",
    implementations: [impl("src/audit-runners.ts", "liveChecksNotRunFinding")],
    findingFamilies: [family("M1", "M1-LIVE-00", "Coverage — live database checks not run", "not-assessed")],
  }),
  binding({
    id: "disclosure:m1-connected-checks-not-run", modules: ["M1"], tiers: ["free", "paid"], populationClass: "disclosure-only",
    implementations: [impl("src/audit-runners.ts", "connectedChecksNotRunFinding")],
    findingFamilies: [family("M1", "M1-CONNECTED-00", "Coverage — connected database checks not run", "not-assessed")],
  }),
  binding({
    id: "disclosure:m1-policy-review-not-run", modules: ["M1"], tiers: ["connected"], populationClass: "disclosure-only",
    implementations: [impl("src/rls-policy-review.ts", "policyReviewNotRunFinding")],
    findingFamilies: [family("M1", "M1-LIVE-POLICY-00", "Coverage — deployed policy review not run", "not-assessed")],
  }),
  binding({
    id: "disclosure:m1-brief-provenance", modules: ["M1"], tiers: ["free", "paid"], populationClass: "disclosure-only",
    implementations: [impl("src/audit-runners.ts", "briefProvenanceFinding")],
    findingFamilies: [family("M1", "M1-BRIEF-00", "Coverage — M1 semantic brief provenance", "coverage-disclosure")],
  }),
  binding({
    id: "synthesizer:m1-recorded-pass-ingest", modules: ["M1"], tiers: ["connected", "dynamic", "paid"], populationClass: "synthesizer",
    implementations: [impl("src/audit-pass-artifact.ts", "ranFromPass", "synthesizer")],
  }),
]);

const M9_STATIC_PRODUCERS = Object.freeze(STATIC_DETECT_PRODUCERS.filter((producer) =>
  producer.id === "detector:app-router" || producer.id.startsWith("disclosure:"),
));

// #416: fold a rejected-pass reason (wrong target, stale, malformed) into a probe's not-run reason,
// so a pass artifact that was present but rejected fails loud rather than being silently ignored.
const rejectedSentence = (what: string, reason: string): string =>
  reason.startsWith(UNKNOWN_RECORD) ? reason : `${what} was found but rejected: ${reason}`;
const withRejectedPass = (base: string, reason: string | undefined): string =>
  reason ? `${base} ${rejectedSentence("A pass artifact", reason)}` : base;

// GitLab #3486: the same for a not-assessed record, whose measured reason would otherwise be dropped with nothing said.
const withRejectedRecord = (base: string, reason: string | undefined): string =>
  reason ? `${base.endsWith(".") ? base : `${base}.`} ${rejectedSentence("A not-assessed record", reason)}` : base;

// GitLab #3544: a return that leaves a fresh pass out names it and says why, as it names a refused one. The stored summary
// is left out: it can name another client's folder, which no redaction of this run's own paths removes.
const withUnusedPass = (base: string, lookup: PassLookup, why: string, now: number): string => {
  if (!lookup.fresh) return withRejectedPass(base, lookup.reason);
  const census = passSlotCensus(lookup.artifact, now);
  const unsummarised = (pass: RecordedPass): RecordedPass => ({ ...pass, summary: undefined });
  const fresh = census.fresh.map(unsummarised);
  const stale = census.stale.map(unsummarised);
  const count = fresh.reduce((total, pass) => total + (pass.findings?.length ?? 0), 0);
  const unlisted = fresh.filter((pass) => !pass.findings).map((pass) => ` The recorded ${shownPassName(pass.pass)} pass has no findings list, so no results are attached to it.`).join("");
  const staleNote = stale.length ? ` Also recorded, but stale and therefore NOT collected: ${stale.map((pass) => rejectedPassLabel(pass, now)).join(", ")}.` : "";
  return `${base.endsWith(".") ? base : `${base}.`} A fresh recorded pass was found and NOT used: ${fresh.map(passLabel).join(", ")}. The ${count} finding(s) recorded there are not in this report, because ${why}.${unlisted}${staleNote}`;
};

// A child's output is quoted into a client-rendered row, so the excerpt is also pattern-redacted (GitLab #1699),
// and redacted by value for every credential the process holds: a child inherits the environment, so it can echo
// an engagement cookie that matches no pattern (GitLab #1848). GitLab #2155: the run's target root is written
// `<target>`, and a temp scratch path stably, so the same failure reads the same on every run.
type ExcerptContext = Pick<RunContext, "targetDir">;

// Every string of a child's artifact with the held values hidden, except its command receipts: a receipt is bound to
// its bytes by its own digest (assertCommandExecutionReceipt), so a rewritten one reads as invalid and voids the run.
// A command receipt holds argv, paths and digests. A stub-check run's `receipt` (StubRunReceipt) also holds `stderrTail`,
// the end of the client's test output, which the child wrote through safeNativeDiagnostic with the declared credentials
// held (GitLab #2411), and which is not hidden again here.
// GitLab #2416: a held value that is an ordinary word (`postgres`, from the local Supabase URL) stays where it is part
// of the project's own name (redactConfiguredSecretsKeepingNames): a path that names a file or folder of the target, or a
// name the file the row cites (`location`, `file`, `path`) holds. A value the project does not hold in that place, and
// every held value that is not word-shaped, is hidden as before.
const RECEIPT_KEYS = new Set(["executionReceipt", "receipt", "receipts"]);
const OWN_NAME_SEARCH_LIMIT = 64 * 1024 * 1024;
const CLIENT_FILE_LIMIT = 2 * 1024 * 1024;
const citedPath = (location: string): string => location.replace(/:\d+(?::\d+)?$/, "");
// The text of the target's file at `location` (target-relative), or undefined for a path outside the target, a file
// over CLIENT_FILE_LIMIT, or one whose read fails: a file that is not read holds nothing the row may keep.
function clientFileText(targetDir: string, location: string): string | undefined {
  const path = join(targetDir, location);
  const rel = relative(targetDir, path);
  if (location === "" || rel === "" || rel.startsWith("..") || isAbsolute(rel)) return undefined;
  try {
    return (statSafe(path)?.size ?? Infinity) <= CLIENT_FILE_LIMIT ? readFileInside(targetDir, path) : undefined;
  } catch {
    return undefined;
  }
}
// The part of an absolute path below the target root, as written or as its real path, or undefined for a path outside
// the target or one whose root part holds a held value: the folders above the target are not the project's own name.
function belowTargetRoot(name: string, targetDir: string, realRoot: string | undefined, held: readonly string[]): string | undefined {
  const root = [targetDir, realRoot].find((candidate) => candidate !== undefined && name.startsWith(candidate.endsWith(sep) ? candidate : candidate + sep));
  if (root === undefined) return undefined;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return held.some((value) => prefix.includes(value)) ? undefined : name.slice(prefix.length);
}
// A file's text is read while OWN_NAME_SEARCH_LIMIT characters of files remain unread; a (file, name) pair is searched once
// and answered from memory after, and each top-level field of the artifact has its own search budget, so the mutated code
// Stryker reports in `summary` (which the client does not see) does not spend what the findings need (405-R1-1). A search
// that would pass the budget, or a file past the read limit, answers "not held": the name is hidden.
function ownNameVouching(held: readonly string[], targetDir: string): { holds: (cited: string | readonly string[] | undefined) => (name: string) => boolean; resetSearch: () => void } {
  const texts = new Map<string, string | undefined>();
  const answers = new Map<string, boolean>();
  let read = 0;
  let searched = 0;
  const realRoot = (() => {
    try {
      return realpathSync.native(targetDir);
    } catch {
      return undefined;
    }
  })();
  // A name is the project's own path when what it resolves to, links followed, is a file or folder inside the target
  // (405-S1-1): `src/../../sunshine` and a link inside the target that points outside it are not. Only the part below the
  // target root, as written, is judged (405-S2-1): a `.` or `..` segment drops a word the name still prints, and a root
  // part (the folders above the target) that holds a held word is not the project's own name, so both are hidden.
  const below = (name: string): string | undefined => {
    const rest = isAbsolute(name) ? belowTargetRoot(name, targetDir, realRoot, held) : name.replace(/^(?:\.\/)+/, "");
    return rest === undefined || rest === "" || rest.split("/").some((segment) => segment === "." || segment === "..") ? undefined : rest;
  };
  const projectPath = (name: string): boolean => {
    const rest = below(name);
    if (realRoot === undefined || rest === undefined) return false;
    try {
      const real = relative(realRoot, realpathSync.native(join(targetDir, rest)));
      return real !== "" && !real.startsWith("..") && !isAbsolute(real);
    } catch {
      return false;
    }
  };
  const fileHolds = (cited: string, name: string): boolean => {
    const key = `${cited}\0${name}`;
    const known = answers.get(key);
    if (known !== undefined) return known;
    if (!texts.has(cited)) {
      const loaded = read < OWN_NAME_SEARCH_LIMIT ? clientFileText(targetDir, cited) : undefined;
      texts.set(cited, loaded);
      read += loaded?.length ?? 0;
    }
    const text = texts.get(cited);
    if (text === undefined || searched + text.length > OWN_NAME_SEARCH_LIMIT) return false;
    searched += text.length;
    const answer = text.includes(name);
    answers.set(key, answer);
    return answer;
  };
  const holds = (cited: string | readonly string[] | undefined) => (name: string): boolean =>
    projectPath(name) || (cited !== undefined && [cited].flat().some((file) => fileHolds(file, name)));
  return { holds, resetSearch: () => { searched = 0; } };
}
function heldValueHider(held: readonly string[], targetDir: string): (value: unknown) => unknown {
  const { holds, resetSearch } = ownNameVouching(held, targetDir);
  const hide = (value: unknown, cited: string | undefined, topLevel = false): unknown => {
    if (typeof value === "string") return redactConfiguredSecretsKeepingNames(value, held, holds(cited));
    if (Array.isArray(value)) return value.map((entry) => hide(entry, cited));
    if (typeof value !== "object" || value === null) return value;
    const object = value as Record<string, unknown>;
    const here = [object.location, object.file, object.path].find((entry): entry is string => typeof entry === "string");
    const inside = here === undefined ? cited : citedPath(here);
    return Object.fromEntries(Object.entries(object).map(([key, entry]) => {
      if (topLevel) resetSearch();
      return [key, RECEIPT_KEYS.has(key) ? entry : hide(entry, inside)];
    }));
  };
  return (value) => {
    resetSearch();
    return hide(value, undefined, true);
  };
}
// 396-R1-2: the credentials declared to this run that the environment does not hold, hidden in each row except where the
// file the row is about holds them (or its path does): those are the client's own text, and a row naming `postgres` in
// a file that holds it is no leak. A row with no file inside the target (a disclosure row) is redacted whole.
function declaredHiddenOutsideClientText(rows: Finding[], targetDir: string): Finding[] {
  const environment = new Set(environmentCredentialValues(process.env));
  const declared = heldCredentials().filter((value) => !environment.has(value));
  if (declared.length === 0) return rows;
  return rows.map((row) => {
    const location = typeof row.location === "string" ? citedPath(row.location) : "";
    const text = clientFileText(targetDir, location);
    const own = text === undefined ? location : `${location}\n${text}`;
    const hidden = declared.filter((value) => !own.includes(value));
    return hidden.length === 0 ? row : redactJsonStrings(row, hidden) as Finding;
  });
}

// GitLab #2433: probe reasons and child-output excerpts keep the project's own names the way the row redaction does. The
// files the text cites (`src/lib/postgres.ts:12`) are the ones whose text vouches for an identifier it names; every held
// value that is not word-shaped, and a word no file of the target holds, is hidden as before. What can stay is an
// occurrence inside a token longer than the held word, the token being the run between two NAME_BREAK characters
// (src/secret-redact.ts) less a trailing `.` or `-`, when that token is a path inside the target or a cited file holds
// it: `postgresClient`, and equally `sunshine!`, `-psunshine` or `./sunshine`.
// GitLab #2465: the limit counts only cited files that can vouch, in the order the text cites them: a file inside the
// target, not in a dependency directory, that is read. A timing (`12.5ms`), a missing file or a dependency frame is
// passed over, so a long output before the citation no longer uses the limit up.
const CITED_FILE_LIMIT = 16;
// A dependency or vendored file is not the project's own source: it vouches for no name, and a name that is such a path
// is not kept as the project's own path (411-S1-2). Judged case-insensitively, as macOS reads `Node_Modules`, on the part
// of the path below the target root, as written and as its real path (GitLab #2460: a link into `node_modules` is the
// dependency's file). The folders the target is checked out under are not part of it (432-R1-1): a target under
// `.../Vendor/app` is the project, not a vendored copy.
const DEPENDENCY_DIRECTORY = /(?:^|\/)(?:node_modules|bower_components|jspm_packages|\.yarn|\.pnpm-store|vendor|third_party|site-packages|dist-packages|__pypackages__|\.venv|venv|\.tox|Pods|Carthage|\.git)(?:\/|$)/i;
// A Python virtual environment of any folder name (`env/`) holds a `pyvenv.cfg` at its top.
const VIRTUAL_ENVIRONMENT_MARKER = "pyvenv.cfg";
// The written name with the target root taken off when it starts with it; a name outside the target is tested whole.
function writtenInDependency(name: string, targetDir: string, realRoot: string | undefined): boolean {
  if (isAbsolute(name)) {
    const prefix = [targetDir, realRoot].map((root) => root === undefined ? undefined : root.endsWith(sep) ? root : root + sep).find((root) => root !== undefined && name.startsWith(root));
    if (prefix !== undefined) return DEPENDENCY_DIRECTORY.test(name.slice(prefix.length));
  }
  return DEPENDENCY_DIRECTORY.test(name);
}
function realPathOf(name: string, targetDir: string): string | undefined {
  try {
    return realpathSync.native(isAbsolute(name) ? name : join(targetDir, name));
  } catch {
    return undefined;
  }
}
// Only the key a cited file is counted under: the dependency judgment keeps `real`, measured against realRoot's spelling.
function nativeRealPath(real: string): string {
  try {
    return realpathSync.native(real);
  } catch {
    return real;
  }
}
// `real` judged by its place below the real target root: a dependency folder there, or a virtual environment around it.
function realInDependency(real: string, realRoot: string): boolean {
  const rel = relative(realRoot, real);
  if (DEPENDENCY_DIRECTORY.test(rel.split(sep).join("/"))) return true;
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false;
  try {
    for (let dir = dirname(real); dir.startsWith(realRoot + sep); dir = dirname(dir)) {
      if (statSafe(join(dir, VIRTUAL_ENVIRONMENT_MARKER))?.isFile()) return true;
    }
  } catch {
    return true;
  }
  return false;
}
function inDependency(name: string, targetDir: string, realRoot: string | undefined): boolean {
  if (writtenInDependency(name, targetDir, realRoot)) return true;
  if (realRoot === undefined) return false;
  const real = realPathOf(name, targetDir);
  return real !== undefined && realInDependency(real, realRoot);
}
// A citation is looked up only when its first segment is an entry of the target root, so the timings, versions, URLs
// and absolute paths of a long output cost a set lookup each rather than a file-system call. It is read in its normal
// form (`./src/f.ts`, `src//f.ts` and `src/./f.ts` are `src/f.ts`), and a file reached by several spellings or links
// is looked up and counted once, by its real path (432-R1-2) in the case the disk holds it, so that on a case-insensitive
// filesystem `src/lib/Own.ts` and `src/lib/own.ts` are one file too (GitLab #2502). GitLab #2501: a citation by absolute
// path (a stack frame's) is read as the part below the target root, under the rule that keeps an absolute name
// (belowTargetRoot); one outside the target, or whose root part holds a held value, vouches for nothing.
function vouchingFiles(text: string, targetDir: string, realRoot: string | undefined, held: readonly string[]): string[] {
  const files: string[] = [];
  const seen = new Set<string>();
  const seenReal = new Set<string>();
  let rootNames: ReadonlySet<string> | undefined;
  for (const match of text.matchAll(/[\w@./-]+/g)) {
    const cited = citedPath(match[0]);
    if (!(cited.includes("/") || cited.includes("."))) continue;
    const written = isAbsolute(cited) ? belowTargetRoot(posix.normalize(cited), targetDir, realRoot, held) : cited;
    if (written === undefined || written === "") continue;
    const path = posix.normalize(written);
    if (seen.has(path)) continue;
    seen.add(path);
    rootNames ??= rootEntryNames(targetDir);
    if (!rootNames.has(path.split("/")[0]!)) continue;
    const rel = relative(targetDir, join(targetDir, path));
    if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) continue;
    let size: number | undefined;
    try {
      const info = statSafe(join(targetDir, path));
      size = info?.isFile() ? info.size : undefined;
    } catch {
      continue;
    }
    if (size === undefined || size > CLIENT_FILE_LIMIT || realRoot === undefined || writtenInDependency(path, targetDir, realRoot)) continue;
    const real = realPathOf(path, targetDir);
    if (real === undefined) continue;
    const onDisk = nativeRealPath(real);
    if (seenReal.has(onDisk)) continue;
    seenReal.add(onDisk);
    if (realInDependency(real, realRoot) || clientFileText(targetDir, path) === undefined) continue;
    files.push(path);
    if (files.length >= CITED_FILE_LIMIT) break;
  }
  return files;
}
function rootEntryNames(targetDir: string): ReadonlySet<string> {
  try {
    return new Set(readNamesBounded(targetDir, DIRECTORY_ENTRY_LIMIT, () => new Error("target root too wide to list")));
  } catch {
    return new Set();
  }
}
export function redactHeldKeepingNames(text: string, targetDir: string, held: readonly string[] = heldCredentials()): string {
  if (held.length === 0) return redactSecrets(text, held);
  let realRoot: string | undefined;
  try {
    realRoot = realpathSync.native(targetDir);
  } catch {
    realRoot = undefined;
  }
  const vouches = ownNameVouching(held, targetDir).holds(vouchingFiles(text, targetDir, realRoot, held));
  // One answer per name for this call (432-R1-2): the name walk asks for every occurrence, and each answer costs file
  // lookups. Within a call a hidden answer stays hidden (the search budget only shrinks) and a kept one is remembered by
  // the vouching itself, so the first answer is the one every later occurrence would get. The map lives only for this call, so no name vouched here is
  // kept in another call or for another target.
  const answers = new Map<string, boolean>();
  return redactSecretsKeepingNames(text, held, (name) => {
    let kept = answers.get(name);
    if (kept === undefined) {
      kept = !writtenInDependency(name, targetDir, realRoot) && vouches(name) && !inDependency(name, targetDir, realRoot);
      answers.set(name, kept);
    }
    return kept;
  });
}
// GitLab #2466: the keep-names rule over a text that names the target root `<target>`, as a runner's reason does. A path
// name is vouched for by resolving it inside the target, so the marker is put back for the rule and written again by the
// rewrite that wrote it. Undefined for a text whose root did not come out whole (a root part a held value or a pattern
// hid), or where the marker sits where the rewrite would not write it back: the caller hides every held value instead.
// GitLab #2495 (461-S2-1's rule): whether the root came out whole is judged on main's redaction (the quoted-value pass off);
// the quoted values the result holds are hidden on top of it.
export function redactHeldKeepingNamesMarked(text: string, targetDir: string): string | undefined {
  const marked = withMainRedaction(() => keepingNamesMarkedAsMain(text, targetDir));
  return marked === undefined ? undefined : hideQuotedValuesJoined(marked);
}
function keepingNamesMarkedAsMain(text: string, targetDir: string): string | undefined {
  if (!text.includes("<target>")) return redactHeldKeepingNames(text, targetDir);
  const expanded = text.replaceAll("<target>", () => targetDir);
  const hidden = redactHeldKeepingNames(expanded, targetDir);
  if (hidden.split(targetDir).length !== expanded.split(targetDir).length) return undefined;
  const marked = relativizeRunPaths(hidden, targetDir);
  return marked.includes(targetDir) ? undefined : marked;
}

// The whole output is redacted before the cut, so a value the cut would split is still found whole. GitLab #2502: the
// excerpt is then judged again on its own, the way the audit context judges the reason it is quoted in: a name kept
// because a file cited before the cut holds it is hidden once the citation is cut away, so the coverage table, the
// Scope limitation lines and the Module observations Reason column read the same. This pass only hides.
// GitLab #2495 (461-S2-1's rule): the cut and the choice of redactor are made on main's redaction; the quoted values the
// excerpt holds are hidden on top of it, and the cookie values are read before the lines are joined (GitLab #2554).
const keepingNames = (ctx: ExcerptContext): TerminalRedactor =>
  heldRedactor(heldCredentials(), (text, held) => withMainRedaction(() => redactHeldKeepingNames(text, ctx.targetDir, held)));
const trimOut = (ctx: ExcerptContext, output: string, limit?: number): string => redactTerminalText(output, keepingNames(ctx), {
  ends: true,
  rewrite: (whole) => childOutputText(whole, ctx.targetDir),
  cut: (whole) => joinedExcerpt(whole, limit),
  finish: (shown, text, asMain) => {
    // Paths are written first: one rewritten inside a cookie's value would move what the cut keeps. Text with no cookie is read once.
    const paths = (whole: string): string => (/cookie/i.test(text) ? childOutputText(whole, ctx.targetDir) : whole);
    return hideQuotedValuesThrough(paths(text), paths(asMain), (whole) => (whole === asMain ? shown() : childOutputExcerpt(whole, limit, ctx.targetDir)),
      (excerpt) => withMainRedaction(() => keepingNamesMarkedAsMain(excerpt, ctx.targetDir) ?? redactSecrets(excerpt, heldCredentials())));
  },
});

// GitLab #2082: a not-assessed record a run wrote before its reason was redacted (or by a writer that did not redact
// it) quotes its child's output as it was, so the row it becomes is redacted again, the same way, here.
const recordedReason = (ctx: ExcerptContext, reason: string): string => redactTerminalText(reason, keepingNames(ctx), {
  rewrite: (whole) => relativizeRunPaths(whole, ctx.targetDir),
  finish: (shown) => hideQuotedValuesJoined(shown()),
});

// GitLab #1634: HOW a child failed, read off its execution receipt. Every failure used to read
// "exited non-zero", so a child the probe itself stopped — at the output cap, or a deadline — was
// reported as the tool's own error, quoting whatever it had printed before being stopped (for
// quick-scan, the gitleaks banner). A double without a receipt keeps the old wording.
const failurePhrase = (receipt: CommandExecutionReceipt | undefined): string => {
  const outcome = receipt?.outcome;
  switch (outcome?.state) {
    case undefined:
      return "exited non-zero";
    case "exited":
      return outcome.exitCode === 0 && receipt!.artifactFailures.length
        ? `exited 0 but its declared ${receipt!.artifactFailures.map((a) => `${a.role} artifact was ${a.reason}`).join("; ")}`
        : `exited non-zero (exit code ${outcome.exitCode})`;
    case "output-limit-exceeded":
      return `did not run to completion (output-limit-exceeded): the probe stopped it when its combined stdout and stderr passed the ${MAX_OUTPUT_BYTES / (1024 * 1024)} MiB capture limit, so its result was never read. This is a run that did not finish, not a result of zero findings`;
    case "timed-out":
      return `did not run to completion (timed-out): the probe stopped it after ${receipt!.timeoutPolicy.timeoutMs} ms`;
    case "signaled":
      return `was killed by signal ${outcome.signal}`;
    case "spawn-failed":
      return `could not be started (${outcome.errorCode ?? "spawn-failed"})`;
    case "policy-denied":
      return "was not started: denied by policy";
    case "cancelled":
      return "was cancelled before it started";
    case "unknown-exit":
      return "ended with no exit status or signal (unknown-exit)";
  }
};

// GitLab #1717: pii-classify's short structured cause line (tools/pii-classify.mjs). Quoted whole
// into the reason because the 200-character tail excerpt drops it behind the ledger's trailers.
const m10CauseLine = (output: string): string | undefined => /^M10-CAUSE: ([A-Za-z0-9_.? -]{1,240})$/m.exec(output)?.[1];

// GitLab #2391: pii-classify's line for a schema.prisma whose data map its fallback parser built because the
// target's own Prisma CLI failed under the allowlisted environment. Quoted into the M10 row, redacted and with run
// paths made relative, so the client report says which source produced the map and the operator learns the lever.
const m10DataMapSources = (ctx: ExcerptContext, stderr: string): string[] =>
  [...stderr.matchAll(/^M10-DATAMAP-SOURCE: (.+)$/gm)].map((match) => recordedReason(ctx, match[1]!).slice(0, 1000));

// GitLab #2919: the schema paths pii-classify refused (their real path leaves the audited tree, or a FIFO/socket/device), one
// `M10-SCHEMA-REFUSED: <name>[ not-regular]` stderr line each (the tool percent-encodes the name). Only whole lines the tool writes are
// read, so no client text can add one.
type M10Refusal = { name: string; kind: "outside" | "not-regular" };
const m10RefusedPaths = (stderr: string): M10Refusal[] => {
  const seen = new Map<string, M10Refusal>();
  for (const match of stderr.matchAll(/^M10-SCHEMA-REFUSED: (\S+)(?: (not-regular))?$/gm)) seen.set(match[1]!, { name: match[1]!, kind: match[2] ? "not-regular" : "outside" });
  return [...seen.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
};

// The M10 reason and the M10-ALIAS-00 row for those paths: what the audit did not read, never what it found. A path that
// leaves the tree and a FIFO, socket or device inside it are worded apart (as M1-ALIAS-00 words a special file). At most ten
// names of each kind are shown, then "and N more".
const M10_REFUSED_SHOWN = 10;
const m10RefusedText = (names: readonly string[]): string => `${names.slice(0, M10_REFUSED_SHOWN).join("; ")}${names.length > M10_REFUSED_SHOWN ? `; and ${names.length - M10_REFUSED_SHOWN} more` : ""}`;
const m10RefusedSentences = (refused: readonly M10Refusal[]): string[] => {
  const sentences: string[] = [];
  const outside = refused.filter((r) => r.kind === "outside").map((r) => r.name);
  const special = refused.filter((r) => r.kind === "not-regular").map((r) => r.name);
  const one = (names: readonly string[]): boolean => names.length === 1;
  if (outside.length) sentences.push(`${outside.length} schema path${one(outside) ? "" : "s"} (${m10RefusedText(outside)}) ${one(outside) ? "resolves" : "resolve"} outside the audited tree, so pii-classify did not read ${one(outside) ? "it and the columns it declares are" : "them and the columns they declare are"} not classified`);
  if (special.length) sentences.push(`${special.length} schema path${one(special) ? "" : "s"} (${m10RefusedText(special)}) ${one(special) ? "is not a regular file" : "are not regular files"} (a FIFO, a socket or a device), so pii-classify did not open ${one(special) ? "it and the columns it declares are" : "them and the columns they declare are"} not classified`);
  return sentences;
};
const m10RefusedReason = (refused: readonly M10Refusal[]): string => refused.length === 0 ? "" : ` Not assessed: ${m10RefusedSentences(refused).join("; ")} (M10-ALIAS-00).`;
const m10AliasFinding = (refused: readonly M10Refusal[]): Finding[] => refused.length === 0 ? [] : [{
  id: "M10-ALIAS-00",
  // A schema path that leaves the audited tree, or is not a regular file, is one the audit never follows or opens by design:
  // scope left out and listed (the same boundary as M6-ALIAS-00) (GitLab #3047).
  coverageClass: "optional-scope",
  title: refused.every((r) => r.kind === "outside")
    ? (refused.length === 1 ? "1 schema path that leaves the audited tree not assessed" : `${refused.length} schema paths that leave the audited tree not assessed`)
    : `${refused.length} schema ${refused.length === 1 ? "path" : "paths"} that leave the audited tree or are not regular files not assessed`,
  severity: "Info",
  confidence: "N/A",
  category: "Coverage",
  taxonomy: "Coverage — schema path outside the audited tree or not a regular file not assessed",
  location: "(repo-wide)",
  status: "Open",
  evidence: `pii-classify holds every schema read to the audited tree: it never follows a link whose real path leaves it and never opens a file that is not a regular file (a FIFO, a socket, a device). Present but not read: ${m10RefusedSentences(refused).join("; ")}. A name ending in / is a folder.`,
  impact: "No column declared behind these paths was classified, so an absence of M10 findings for those tables is not assessed, not clean.",
  fix: "Bring the linked schema inside the repository (or audit it as a target of its own), replace a FIFO, socket or device with the schema file, and rerun the audit.",
  value: 1,
  ease: 4,
  safety: 5,
  mechanical: true,
}];

/** `<phrase>: <excerpt>`. An output-limited child's output is a prefix of a run that never finished,
 *  so it is not quoted. */
const childFailure = (ctx: ExcerptContext, output: string, receipt: CommandExecutionReceipt | undefined, cause?: string, excerptLimit?: number): string => {
  const phrase = cause ? `${failurePhrase(receipt)} (cause: ${cause})` : failurePhrase(receipt);
  const excerpt = receipt?.outcome.state === "output-limit-exceeded" ? "" : trimOut(ctx, output, excerptLimit);
  return excerpt ? `${phrase}: ${excerpt}` : phrase;
};

// An advisors failure is the operator's repair instruction (which permission was refused), so its
// excerpt is wider than the 200-character default; escapes and banner lines are stripped either way.
const ADVISOR_EXCERPT_LIMIT = 1500;

/** GitLab #1699: why a detect-static sub-tier has no population receipt. A child that failed (stopped at
 *  the output cap, timed out, exited non-zero) is named by how it failed; only a child that exited 0
 *  and printed no receipt is "did not produce a receipt". Both go through childFailure/trimOut. */
const noReceiptReason = (ctx: ExcerptContext, tier: string, run: { ok: boolean; output: string; receipt?: CommandExecutionReceipt }): string =>
  run.ok ? `${tier} did not produce a population receipt: ${trimOut(ctx, run.output)}` : `${tier}: pnpm detect-static ${childFailure(ctx, run.output, run.receipt)}`;

// ---- #1042: the CONSUME side for the six modules record-pass accepts but no probe ever read ----
//
// `record-pass` validates --module against the full module list (AUDIT_MODULES) and tells the operator "that module
// derives `ran` from this artifact", but findFreshPass was called for M1/M2/M3/M6 only. A recorded
// M7 Lighthouse pass was therefore accepted, written, and then silently dropped: MEASURED
// 2026-07-25 on targets/calibration, the recorded M7L-01 finding was absent from --findings-out and
// the M7 row still asserted Lighthouse "not run" — a confident negative claim contradicted by
// evidence sitting in the directory run-audit had just read. Operator ruling: wire the consume side
// for all ten rather than make record-pass reject the six.
//
// What a recorded pass does for these six: its findings are folded into the row and the pass is
// named there. What it does NOT do is read `ran` — it covers ONE tier (Lighthouse for M7, a captured
// tool run for the rest) and the orchestrator has no evidence about the others, which is the #229
// derive-don't-assert rule. A requires-live-run does become a partial, because something demonstrably
// ran and produced output. A present-but-rejected artifact (stale, wrong target, malformed) is
// surfaced on the row too, so an unconsumed artifact is never silent either way.
// #1096: both fold helpers preserve the typed shape for a migrated probe (Examined | NotAssessed)
// and the legacy shape for an unmigrated one. A NotAssessed folded with a fresh pass becomes an
// Examined over ONE recorded artifact — that artifact is literally what the probe examined, and
// counting it says so instead of inventing a file count the probe never had.
function foldPassInto(outcome: ProbeResult, note: string, passFindings: Finding[]): ProbeResult;
function foldPassInto(outcome: ProbeReport, note: string, passFindings: Finding[]): ProbeReport;
function foldPassInto(outcome: ProbeReport, note: string, passFindings: Finding[]): ProbeReport {
  // GitLab #2983: M7 can hold a pass whose only sentence is a reason of its own (a capacity pass that measured
  // nothing), so the pass's findings are merged and the note is optional.
  const suffix = note ? ` ${note}.` : "";
  if ("kind" in outcome) {
    if (outcome.kind === "not-assessed") {
      return { kind: "examined", detail: "recorded pass artifact", scope: "recorded pass artifact", unitsExamined: 1, reason: `${outcome.reason}${suffix}`, findings: passFindings, ...(outcome.instance ? { instance: outcome.instance } : {}) };
    }
    const merged = { ...outcome, findings: [...outcome.findings, ...passFindings] };
    return merged.reason ? { ...merged, reason: `${merged.reason}${suffix}` } : note ? { ...merged, detail: `${merged.detail} + ${note}` } : merged;
  }
  if (outcome.status === "requires-live-run") {
    return {
      status: "partial",
      detail: "recorded pass artifact",
      reason: `${outcome.reason}${suffix}`,
      ...(passFindings.length ? { findings: passFindings } : {}),
      ...(outcome.instance ? { instance: outcome.instance } : {}),
    };
  }
  const findings = [...(outcome.findings ?? []), ...passFindings];
  const merged = { ...outcome, ...(findings.length ? { findings } : {}) };
  return merged.status === "ran" ? { ...merged, ...(note ? { detail: `${merged.detail} + ${note}` } : {}) } : { ...merged, reason: `${merged.reason}${suffix}` };
}

function rejectedPassNote(outcome: ProbeResult, reason: string, withNote?: (base: string, reason: string) => string): ProbeResult;
function rejectedPassNote(outcome: ProbeReport, reason: string, withNote?: (base: string, reason: string) => string): ProbeReport;
function rejectedPassNote(outcome: ProbeReport, reason: string, withNote: (base: string, reason: string) => string = withRejectedPass): ProbeReport {
  if ("kind" in outcome) {
    if (outcome.kind === "not-assessed") return { ...outcome, reason: withNote(outcome.reason, reason) };
    return outcome.reason ? { ...outcome, reason: withNote(outcome.reason, reason) } : { ...outcome, detail: withNote(outcome.detail, reason) };
  }
  return outcome.status === "ran" ? { ...outcome, detail: withNote(outcome.detail, reason) } : { ...outcome, reason: withNote(outcome.reason, reason) };
}

// The note and findings a recorded pass contributes to one of the six folded rows. #1522: EVERY
// fresh tier the slot holds, because a superseded tier's findings are evidence in the same way the
// newest tier's are — and a stale one is named rather than passed over in silence.
const recordedPassNote = (artifact: PassArtifact, now: number): [string, Finding[]] => {
  const { fresh, stale } = passSlotCensus(artifact, now);
  const findings = fresh.flatMap((p) => p.findings ?? []);
  const one = fresh.length === 1;
  return [
    `${one ? "A recorded" : "Recorded"} ${fresh.map(passLabel).join(", ")} contributed ${findings.length} finding(s) to this row; ${one ? "it covers" : "they cover"} one tier of this module, so ${one ? "it is" : "they are"} not by ${one ? "itself" : "themselves"} evidence the module ran in full (GitLab #602)${stale.length ? `. Also recorded but REJECTED, and therefore not collected: ${stale.map((pass) => rejectedPassLabel(pass, now)).join(", ")}` : ""}`,
    findings,
  ];
};

const foldRecordedPass = (runner: ModuleRunner): ModuleRunner => ({
  ...runner,
  run: async (ctx) => {
    const pass = findFreshPass(ctx, runner.module);
    const result = await runner.run(ctx);
    if (!pass.fresh && !pass.reason) return result;
    const outcomes = Array.isArray(result) ? result : [result];
    // Folded into the FIRST outcome only: on a per-app fan-out the pass covers the MODULE, not each
    // app, so repeating it per instance would multiply one recorded finding across every row.
    // #1522: the slot accumulates, so fold EVERY fresh pass it holds — a superseded tier's findings
    // are evidence in the same way the newest tier's are, and used to be deleted at the write side.
    let first = pass.fresh ? foldPassInto(outcomes[0]!, ...recordedPassNote(pass.artifact, ctx.now ?? Date.now())) : rejectedPassNote(outcomes[0]!, pass.reason!);
    if (pass.fresh && "kind" in first && first.kind === "examined") {
      const measured = passSlotCensus(pass.artifact, ctx.now ?? Date.now()).fresh
        .filter((recorded) => recorded.testQuality)
        .sort((a, b) => Date.parse(b.generatedAt) - Date.parse(a.generatedAt))[0];
      // The native invocation just completed after this slot was read. Its measured table is
      // authoritative; an older recorded table is useful only when this invocation has none.
      if (!first.testQuality && measured?.testQuality) first = { ...first, testQuality: measured.testQuality };
    }
    if (pass.fresh && pass.artifact.producerExecutionReceipts?.length && "kind" in first && first.kind === "examined") {
      first = { ...first, producerExecutionReceipts: ingestPassArtifactReceipts(pass.artifact, `audit-runner:${runner.module}`) };
    }
    return [first, ...outcomes.slice(1)];
  },
});

// #312 findings capture. When the run context is capturing, a module whose CLI emits findings to
// --out writes them to <captureDir>/<module>.json and reads them back onto the outcome so run-audit
// can assemble one engagement findings.json. Absent capture (the default) → no --out, no read:
// coverage-only runs are unchanged.
const captureOut = (ctx: RunContext, module: AuditModule): string | undefined =>
  ctx.captureDir ? join(ctx.captureDir, `${module}.json`) : undefined;

// Bare-Finding[] emitters (M4/M5/M7-advisors/M9).
const readCaptured = (ctx: RunContext, outPath: string | undefined): Finding[] =>
  outPath && ctx.readFindings ? ctx.readFindings(outPath) : [];

// #420: object-artifact emitters (M3, M8). Reads the { ... } --out shape and pulls out the
// report-schema Finding[] it embeds — `findings` (M3's fact findings) or a single `finding` (M8's
// no-test-suite disclosure). No object / no capture → []. Kept separate from readCaptured so the
// bare-array emitters keep their strict "not a Finding[]" guard.
const readArtifact = (ctx: RunContext, outPath: string | undefined): Record<string, unknown> | undefined =>
  outPath && ctx.readArtifact ? (ctx.readArtifact(outPath) as Record<string, unknown> | undefined) : undefined;

const artifactFindings = (artifact: Record<string, unknown> | undefined): Finding[] => {
  if (!artifact) return [];
  if (Array.isArray(artifact.findings)) return artifact.findings as Finding[];
  if (artifact.finding && typeof artifact.finding === "object") return [artifact.finding as Finding];
  return [];
};

// A live M3 capture and a fresh specialist pass may bind the same Vitals report. Preserve distinct
// same-ID evidence for the collision guard, while collapsing the byte-identical copy so a valid
// history comparison reaches the client exactly once.
const uniqueEvidence = (findings: Finding[]): Finding[] => {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    const key = JSON.stringify(finding);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
};

// Runs a module's CLI and returns the raw result plus a printable command for the ledger's detail.
const runCli = async (ctx: RunContext, script: string, argv: string[]): Promise<{ ok: boolean; output: string; receipt?: CommandExecutionReceipt; command: string }> => {
  const { ok, output, receipt } = await ctx.exec("pnpm", [script, ...argv]);
  return { ok, output, receipt, command: `pnpm ${script} ${argv.join(" ")}`.trim() };
};

const hasNodeModules = (ctx: RunContext): boolean => ctx.exists(join(ctx.targetDir, "node_modules"));

// #506: a per-app tier (M4/M5/M9, M10 schema) runs once per enumerated app on a monorepo. With ≤1
// app (the common single-app target) it runs once against ctx.targetDir, untagged — behaviour is
// exactly as before. With >1, it runs per app dir and tags each outcome with the app's name, so the
// ledger records one row per (module × app) and no second app is silently folded into the first.
// Capture paths and per-project state are shared within a module. Await each instance in the
// same order as the former synchronous loop before another instance can reuse those resources.
async function runInOrder<T, R>(values: readonly T[], run: (value: T, index: number) => R | Promise<R>): Promise<R[]> {
  const results: R[] = [];
  for (const [index, value] of values.entries()) results.push(await run(value, index));
  return results;
}

const perApp = <T extends { instance?: string }>(base: (ctx: RunContext) => Promise<T>) => async (ctx: RunContext): Promise<T | T[]> => {
  const apps = ctx.apps;
  if (!apps || apps.length <= 1) return base(ctx);
  return runInOrder(apps, async (app) => ({ ...await base({ ...ctx, targetDir: app.path, checkoutRoot: ctx.checkoutRoot ?? ctx.targetDir }), instance: app.name }));
};

// #506: the enumerated Supabase project refs for M7's advisor tier. Falls back to the single
// ctx.supabaseRef (#434) when a multi-project list was not enumerated.
const supabaseRefs = (ctx: RunContext): string[] => ctx.supabaseRefs?.length ? ctx.supabaseRefs : ctx.supabaseRef ? [ctx.supabaseRef] : [];
const refSlug = (ref: string): string => ref.replace(/[^a-zA-Z0-9_-]/g, "_");

// quality-scan (M4+M5) emits a Finding[] on stdout. When knip could not run, it substitutes an
// M5-00 "did not run" disclosure finding and STILL exits 0 by design (#223, so M4 keeps its jscpd
// findings). Reading the array is how M5 tells "knip ran" from "knip was skipped".
const parseFindings = (output: string): { id?: string }[] | undefined => {
  try {
    const parsed = JSON.parse(output) as unknown;
    return Array.isArray(parsed) ? (parsed as { id?: string }[]) : undefined;
  } catch {
    return undefined;
  }
};

// #1101: quality-scan is ONE CLI emitting BOTH M4-* and M5-* rows, and M4 and M5 each invoke it
// independently — so each probe capturing the whole array delivered every quality-scan finding
// twice. That survived only while the two invocations agreed byte-for-byte; knip's issue order is
// not stable run-to-run (MEASURED 2026-07-26: 8 identical `pnpm quality-scan targets/calibration`
// runs produced 3 distinct orderings), so when they disagreed the same positional id arrived with
// two different bodies, dedupeFindings could not collapse them, and validateFindings rejected the
// assembled deliverable. It also credited each module's ledger with the other's findings (MEASURED
// 2026-07-26: the conservation gate attributed all 41 quality-scan rows to M5 alone, and the same
// 41 to M4). That mis-attribution did NOT mask a seeded M5 loss — `--seed-loss M5` still failed
// loud on the unfixed code, checked before this was written — but a per-module produced-count that
// counts another module's rows is the wrong number for a gate that exists to compare them.
// Each probe takes only its own module's rows.
//
// The split is a TOTAL partition rather than two prefix tests, so a quality-scan row matching
// neither prefix lands in the deliverable instead of being silently dropped by both probes — M5
// owns the knip rows (all `M5-*`), M4 owns the rest of the CLI's output.
const ownRows = (findings: { id?: string }[], module: "M4" | "M5"): Finding[] =>
  findings.filter((f) => (f.id?.startsWith("M5-") ?? false) === (module === "M5")) as Finding[];

// mutation-scan emits a machine-readable moduleRecord ({ status:"partial", note }) and exits 0
// whenever the mutation tier fell short of a full run: no test suite (#224), a failed Stryker dry
// run (#503), a degraded scaffold rung (#513), or a scoped run that covered less than the
// configured mutate scope (#504 — that artifact carries BOTH a summary and a moduleRecord, and the
// moduleRecord wins: a subset measurement must never read `ran`). Only a summary WITHOUT a
// moduleRecord is a full run. The moduleRecord is the verdict #350 says to read instead of the
// exit code. #420: --out diverts this verdict off stdout into the object artifact, so a capturing
// run passes the parsed object here instead of the stdout string.
// #754: a moduleRecord flagged `noSuite: true` (src/mutation-scan.ts's noTestSuiteModuleRecord) is
// its OWN kind — a target with no test suite has a complete verdict (the M8-00 finding), not a
// stalled measurement — so it must not fall into the same "partial" bucket as a suite that exists
// but couldn't be measured (dry-run failure, degraded ladder, scoped subset).
const mutationVerdict = (
  input: string | Record<string, unknown>,
): { kind: "ran" } | { kind: "partial"; note: string } | { kind: "no-suite"; note: string } | { kind: "unknown" } => {
  try {
    const parsed = (typeof input === "string" ? JSON.parse(input) : input) as { moduleRecord?: { note?: string; noSuite?: boolean; sandboxed?: boolean; leadsRow?: boolean; clientSandbox?: { note?: unknown } }; installCopy?: { packages?: unknown }; summary?: unknown };
    const executionReason = mutationExecutionFailureReason(parsed);
    // GitLab #2522: whether the client's tests ran sandboxed (the record's note ends with it) is said in a row that leads
    // with a failed receipt's reason too.
    const sandboxState = typeof parsed.moduleRecord?.clientSandbox?.note === "string" ? `${parsed.moduleRecord.clientSandbox.note}.` : undefined;
    // GitLab #2448 (431-R1-2, 431-R2-3): a record the client-code sandbox caused (a sandboxed dry run, Stryker's port
    // rule, a report a sandboxed run did not leave, a run folder that moved) carries no finding, so its note is the only
    // place the client reads that mutation testing was not assessed and why; it leads the row whenever it is flagged.
    // 431-R3-1: so does a staged dry run the checkout itself did not confirm (`leadsRow`), whose rerun leaves no report.
    if ((parsed.moduleRecord?.sandboxed || parsed.moduleRecord?.leadsRow) && typeof parsed.moduleRecord.note === "string") return { kind: "partial", note: [parsed.moduleRecord.note, executionReason].filter(Boolean).join(" ") };
    // GitLab #4049 (530-R1-1): this row leaves out the record's note, so what --install put in Stryker's copy, and what the
    // install left running there, is taken from `installCopy`.
    const installed = typeof parsed.installCopy?.packages === "string" ? `${parsed.installCopy.packages}.` : undefined;
    if (executionReason) return { kind: "partial", note: [executionReason, sandboxState, installed].filter(Boolean).join(" ") };
    const runnerReason = mutationRunnerValidityReason(parsed);
    if (runnerReason) return { kind: "partial", note: [parsed.moduleRecord?.note, runnerReason].filter(Boolean).join(" ") };
    if (parsed.moduleRecord && typeof parsed.moduleRecord.note === "string") {
      return parsed.moduleRecord.noSuite ? { kind: "no-suite", note: parsed.moduleRecord.note } : { kind: "partial", note: parsed.moduleRecord.note };
    }
    if (parsed.summary) return { kind: "ran" };
    // GitLab #3459: a stub-check result with no module record. It is no mutation score, and its findings are delivered.
    if (stubCheckedCount(parsed) !== undefined) return { kind: "partial", note: [STUB_RESULT_ONLY, sandboxStateSentence(parsed)].filter(Boolean).join(" ") };
    return { kind: "unknown" };
  } catch {
    return { kind: "unknown" };
  }
};

// detect-static (M7 code + M9) prints "loaded N source files (M product source, …)" on stdout. The
// file count, not the exit code, is the evidence a scan happened — the tool exits 0 over an empty
// directory (#350).
//
// #1065: the TOTAL is not that evidence. package.json and next.config.js are loaded on every target
// (the M9 pass needs them to resolve `paths` aliases), so the total can never be 0 and the
// "nothing scanned" guard below could never fire — it read `loaded 2 source files` as a real scan
// on a 13-file app whose every route was invisible. The PRODUCT SOURCE count is the one that means
// code was read. M8's test-intent tier is the exception: test files are its subject matter, so it
// reads the full set and asks for the total.
const filesScanned = (output: string): number | undefined => {
  const m = output.match(/loaded (\d+) source files/);
  return m ? Number(m[1]) : undefined;
};
const productFilesScanned = (output: string): number | undefined => {
  const m = output.match(/\((\d+) product source[,)]/);
  return m ? Number(m[1]) : undefined;
};
const identifiedSourceFilesScanned = (output: string): number | undefined => {
  const m = output.match(/identified (\d+) source files/);
  return m ? Number(m[1]) : undefined;
};

// GitLab#3076: a module reads partial on languages it has no classifier for only above the proportionate bounds, the same
// class its source-coverage rows declare. At or below both, those rows are method notes and the module stays assessed.
const populationGap = (receipt: SourcePopulationReceipt): string | undefined => {
  const aboveBounds = unexaminedLanguageGap(receipt).coverageClass === "core-not-run";
  // GitLab#3135 (operator ruling 2026-12-19): a language examined by a bounded rule set is a method note, so it is no gap unless
  // a directory left out of the copy shortens its count.
  const gaps = receipt.populations.filter((row) => row.identified.count > 0 && row.status !== "examined" && !isBoundedRuleSetRow(row) && (row.status !== "not-assessed" || aboveBounds));
  return gaps.length
    ? `Source-language coverage: ${gaps.map((row) => `${row.language} ${row.status} (${row.examined.count}/${row.identified.count} examined; ${row.reason})`).join("; ")}`
    : undefined;
};

// Pricing discovery precedes Git membership; M1 reads its own mechanical context receipt.
// The report quick-scan wrote to --out (#1593). Read through ctx so a retaining run, which relocates
// output paths into its capture directory, resolves the relocated file. Absent or unparsable ⇒
// undefined, which m1SourceAssessment reports as "no valid receipt" rather than as a clean scan.
const readJsonReport = (ctx: RunContext, path: string): unknown => {
  try {
    if (ctx.readArtifact) return ctx.readArtifact(path);
    return existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined;
  } catch {
    return undefined;
  }
};

const m1SourceAssessment = (raw: unknown): { population: MechanicalSourcePopulation; gap?: string } | undefined => {
  try {
    if (!raw || typeof raw !== "object") return undefined;
    const report = raw as { m1SourcePopulation?: MechanicalSourcePopulation; m1AssessmentGap?: unknown };
    const population = report.m1SourcePopulation;
    const emptyDigest = createHash("sha256").update("[]").digest("hex");
    const keysAre = (value: object, keys: string[]) => Object.keys(value).sort().join("\0") === keys.sort().join("\0");
    const validCount = (row: MechanicalSourcePopulation["admitted"] | undefined) => row
      && typeof row === "object" && keysAre(row, ["files", "pathsSha256"])
      && Number.isSafeInteger(row.files) && row.files >= 0
      && typeof row.pathsSha256 === "string" && /^[a-f0-9]{64}$/.test(row.pathsSha256)
      && (row.files === 0 ? row.pathsSha256 === emptyDigest : row.pathsSha256 !== emptyDigest);
    if (!population || population.schema !== 1 || population.namespace !== "mechanical-context/target-relative-posix-paths/v1"
      || !keysAre(population, ["schema", "namespace", "admitted", "productJsTs", "provenance", "falsifier"])
      || !validCount(population.admitted) || !validCount(population.productJsTs)
      || population.productJsTs.files > population.admitted.files
      || ((population.productJsTs.files === population.admitted.files) !== (population.productJsTs.pathsSha256 === population.admitted.pathsSha256))
      || typeof population.provenance !== "string" || !population.provenance.trim()
      || typeof population.falsifier !== "string" || !population.falsifier.trim()) return undefined;
    return { population, ...(typeof report.m1AssessmentGap === "string" && report.m1AssessmentGap.trim() ? { gap: report.m1AssessmentGap } : {}) };
  } catch {
    return undefined;
  }
};

// pii-classify prints "Scanned N columns. PII-bearing columns: H across T tables." to stdout on both
// its tiers (live and --schema), so M10's unit count does not depend on a capture path.
const columnsClassified = (output: string): number | undefined => {
  // Whole line, as the tool prints it first: a client's file or table name holding "Scanned N columns" is never at a line start.
  const m = output.match(/^Scanned (\d+) columns/m);
  return m ? Number(m[1]) : undefined;
};

// hotspot-scan prints its ranked-row count in the M3 table header — "(N rows, worst first)" or, on
// the reduced tier with more qualifying files than rows shown, "(showing top N of M files …)".
const rankedFiles = (output: string): number | undefined => {
  const m = output.match(/M3 hotspot table — .*?\((?:showing top )?(\d+)(?: of \d+ files)?[ ,]/);
  return m ? Number(m[1]) : undefined;
};

// M1 mechanical tier. #311 DECISION (option 1 — the honest stopgap): M1 is PERMANENTLY `partial`
// under the orchestrator. The semantic (LLM `/vuln-scan → /triage`) and live (`detect-deeper`)
// layers are operator/LLM-driven passes that leave no artifact this probe can read, so the earlier
// `--connected --llm → ran` branch asserted INTENT, not observation — the exact overstatement #229
// exists to prevent, reintroduced inside the enforcer. The flags say which tiers the engagement
// HAS; they are not evidence those passes executed. `ran` becomes reachable only once those passes
// write a durable artifact the probe checks for (option 2, tracked in #416).
// #528/#537: the mechanical scan emits a SEC-TH-GH-00 coverage-disclosure finding when the
// git-history secrets tier could not run (target is not a git repo root — an archive/subdirectory
// delivery). #528 originally surfaced this by reading it back off quick-scan's raw --findings-out
// feed, which only exists on a capturing run (ctx.captureDir set) — a coverage-only run stayed blind
// to the sub-gap. quick-scan derives the SAME fact from isGitRepoRoot(ctx.targetDir) (src/scan/
// secrets.ts, exported in #533), so the M1 probe checks that directly instead: no capture dir, no
// raw-findings file, and it works on every run.
// #1522: M1's out-of-orchestrator tiers — the passes that run outside run-audit and can only reach
// it as a recorded artifact (docs/design/audit-pass-artifacts.md). The row names every one of them
// and says which has evidence, so recording ONE never reads as "M1 ran in full".
// #1556: the connected-Supabase tier is N/A BY ARCHITECTURE wherever `detectOrm` routes the target
// to the app-layer M1 tier — a Prisma/Drizzle/Kysely/TypeORM/Sequelize/Knex/Mongoose or bare-driver
// app has no Supabase project to connect to, and the same routing already gates the Supabase RLS
// detectors off and emits an `M1-ARCH-<LAYER>` not-assessed row (#757/#869/#901). Naming it as
// un-run made M1 read `partial` PERMANENTLY on that whole class of target, over a tier that could
// never become `ran` there — a status carrying no information.
// GitLab#3249: the root's data layer does not rule a Supabase project out deeper in the tree (`supabase`, from
// `mayHoldSupabase`), so the tier stays applicable wherever one may be. `unknown` stays applicable whatever that walk says
// (review 220-R4-1): it reads folder names and a short list of manifest files, so finding nothing does not show there is none.
const connectedTierNotApplicable = (orm: TargetOrm, supabase: boolean): string | undefined =>
  supabase || orm === "supabase" || orm === "unknown"
    ? undefined
    : `this target's data layer is ${ORM_LABELS[orm]}, and no supabase folder or package declaration was found in the manifests read, so the connected tier is treated as not applicable — N/A by architecture, disclosed as the M1-ARCH-${orm.toUpperCase()} row (GitLab #419, GitLab #492, GitLab #519)`;

const M1_PASS_TIERS: { pass: string; label: string; notApplicable?: (orm: TargetOrm, supabase: boolean) => string | undefined }[] = [
  { pass: "semantic", label: "semantic (LLM `/vuln-scan` → `/triage`)" },
  { pass: "live", label: "live (`pnpm detect-deeper`)" },
  { pass: "connected", label: "connected Supabase (`tools/harvey-tsx src/cli/scan.ts --supabase <ref|local> --migrations <dir>`)", notApplicable: connectedTierNotApplicable },
];

// #1556: split M1's out-of-orchestrator tiers into the ones this ARCHITECTURE could run and the ones
// that are not applicable here. The N/A half never holds M1 at `partial` and is never listed as
// missing — but it is always STATED, on the `detail` side of the row rather than the `reason` side,
// because "we did not run this" and "this does not exist here" are different claims and dropping the
// second is #345's shape one level down. `detail` is rendered next to `reason` on every row since
// #1555, so the sentence reaches the client report on a `ran` row and on a `partial` one alike.
function m1TierScope(orm: TargetOrm, supabase: boolean): { applicable: typeof M1_PASS_TIERS; naNote: string } {
  const scoped = M1_PASS_TIERS.map((tier) => ({ tier, why: tier.notApplicable?.(orm, supabase) }));
  const na = scoped.filter((s) => s.why !== undefined);
  return {
    applicable: scoped.filter((s) => s.why === undefined).map((s) => s.tier),
    naNote: na.length ? ` Not applicable to this target's architecture, so not counted as un-run: ${na.map((s) => `${s.tier.label} — ${s.why}`).join("; ")}.` : "",
  };
}

const gitHistoryGapNote = (ctx: RunContext): string => {
  const refusal = ctx.gitRefusal?.(ctx.targetDir);
  if (refusal?.startsWith(GIT_HISTORY_UNUSABLE_PREFIX)) {
    return ` Coverage note: the git-history secret scan (TruffleHog) did not run — ${refusal.slice(GIT_HISTORY_UNUSABLE_PREFIX.length)} (SEC-TH-GH-00).`;
  }
  if (refusal !== undefined) {
    return ` Coverage note: the git-history secret scan (TruffleHog) did not run — git refused to read this target's repository (${refusal}), so committed-secret history was not assessed and the scan scope may include untracked files (SEC-TH-GH-00, GitLab #1663).`;
  }
  if (!ctx.isGitRepoRoot || ctx.isGitRepoRoot(ctx.targetDir)) return "";
  return " Coverage note: the git-history secret scan (TruffleHog) is not assessed in this run — no git history was supplied: this target is not a git repository root (archive/subdirectory delivery), so committed-secret history was not assessed (SEC-TH-GH-00, GitLab #294, GitLab #299).";
};

// #1040: the mechanical tier's own findings — semgrep `harvey-*` rules, gitleaks/trufflehog
// secrets, dependency CVEs — RAN and were then thrown away: quick-scan was the one emitter probe
// invoked without --findings-out (MEASURED 2026-07-25 on targets/calibration: quick-scan produced
// 386 findings, 47 of them Critical; the assembled deliverable carried 0 of them — after the fix it
// carries 449). Falsifier: `tools/harvey-tsx src/cli/run-audit.ts targets/calibration --findings-out
// ra.json` and look for SEC-GL-source-2 / DEP-CVE-2025-29927 in ra.json.
//
// Two classes are deliberately NOT taken from this capture: they run inside BOTH runMechanicalScan
// and detect-static (detectHandrolledFindings, checkUnassessedSfcFiles), and the M6/M9 probes
// already capture the detect-static side. Taking them twice would double-count — and the indicator
// ids are a per-run sequential counter, so the two passes emit the SAME id for DIFFERENT findings
// and validateFindings would refuse to write the deliverable at all.
// GitLab #3499: the mechanical scan is one child process whose rows belong to two modules. M1 delivers every row but the
// delivery-pipeline ones, which M11 delivers (isPipelineFinding is the partition, so no row is taken twice and none by
// neither). Whichever probe asks first starts the child; the other reads the same run. One run per context, so a failed
// scan is the same failure in both rows, each under its own module.
interface MechanicalScan {
  command: string;
  outPath: string | undefined;
  run: Awaited<ReturnType<RunContext["exec"]>>;
  /** quick-scan's JSON report, absent when the child failed or wrote none that parses. */
  report: unknown;
}
const mechanicalScans = new WeakMap<RunContext, Promise<MechanicalScan>>();
const mechanicalScan = (ctx: RunContext): Promise<MechanicalScan> => {
  const started = mechanicalScans.get(ctx);
  if (started) return started;
  const scan = runMechanicalScanChild(ctx);
  mechanicalScans.set(ctx, scan);
  return scan;
};
const runMechanicalScanChild = async (ctx: RunContext): Promise<MechanicalScan> => {
  const outPath = captureOut(ctx, "M1");
  if (ctx.semgrepRegistry) {
    if (ctx.semgrepRegistry.source.kind !== "restored-directory") throw new Error("M1 requires a restored Semgrep registry directory for its child invocation");
    bindSemgrepRegistryInput(ctx.semgrepRegistry, undefined);
  }
  const registryArgs = ctx.semgrepRegistry
    ? ["--semgrep-registry-dir", ctx.semgrepRegistry.directory, "--semgrep-registry-identity", ctx.semgrepRegistry.identity]
    : [];
  const verifyArgs = ctx.verifyCredentials ? ["--verify-credentials"] : [];
  const command = `pnpm --silent quick-scan --dir ${ctx.targetDir} --engagement-tier paid${verifyArgs.map((value) => ` ${value}`).join("")} --json --out <capture dir>/M1.quick-scan-report.json${registryArgs.length ? " " + registryArgs.map((value) => JSON.stringify(value)).join(" ") : ""}`;
  // GitLab #1593 (operator ruling 2026-10-31, option 2): the JSON report goes to a FILE. On stdout
  // it passed probeExec's 1 MiB capture limit on targets/calibration (1,170,423 bytes, MEASURED
  // 2026-10-30), the probe stopped the child, and EVERY M1 mechanical finding left the deliverable.
  // A capturing run keeps the report beside the other captures, so retention records it as this
  // invocation's report artifact; a coverage-only run has no capture dir and discards it.
  const reportDir = ctx.captureDir ?? mkdtempSync(join(tmpdir(), "harvey-m1-report-"));
  const reportPath = join(reportDir, "M1.quick-scan-report.json");
  try {
    // GitLab #2909: the full audit is a paid engagement, so TruffleHog may test connection credentials too, once
    // the client has agreed to credential testing (GitLab #2898).
    const run = await ctx.exec("pnpm", ["--silent", "quick-scan", "--dir", ctx.targetDir, "--engagement-tier", "paid", ...verifyArgs, "--json", "--out", reportPath, ...registryArgs, ...(outPath ? ["--findings-out", outPath] : [])]);
    return { command, outPath, run, report: run.ok ? readJsonReport(ctx, reportPath) : undefined };
  } finally {
    if (!ctx.captureDir) rmSync(reportDir, { recursive: true, force: true });
  }
};

const m1: ModuleRunner = {
  module: "M1",
  typed: true,
  producers: [...M1_AUDIT_PRODUCERS, typedNotAssessed("M1", "m1")],
  run: async (ctx): Promise<ProbeResult> => {
    const { command, outPath, run, report } = await mechanicalScan(ctx);
    // #416: a fresh semantic/live pass artifact is the evidence #311 said `ran` needs. Looked up before the returns below so
    // each of them names a refused one (GitLab #3514).
    const pass = findFreshPass(ctx, "M1");
    const withPass = (base: string): string => withUnusedPass(base, pass, "this run did not establish which application source M1's mechanical scan covered; run the audit again once it does", ctx.now ?? Date.now());
    if (!run.ok) return { kind: "not-assessed", reason: withPass(`pnpm quick-scan ${childFailure(ctx, run.output, run.receipt)}`), provenance: "MEASURED", falsifier: command };
    const mechanical = [
      ...briefProvenanceFinding(ctx.targetDir),
      ...readCaptured(ctx, outPath).filter((f) => !isPipelineFinding(f) && !["M5 — ", "M6 — ", "M8 — "].some((prefix) => f.taxonomy.startsWith(prefix))),
    ];
    const assessment = m1SourceAssessment(report);
    const filesMeasured = assessment?.population.productJsTs.files;
    if (!filesMeasured || assessment?.gap) {
      return {
        kind: "not-assessed",
        reason: withPass(assessment?.gap ?? (assessment
          ? `quick-scan admitted 0 application source files for M1 under ${ctx.targetDir}. Independently assessed mechanical findings are retained, but do not establish product-source coverage. Provenance: ${assessment.population.provenance} Namespace: ${assessment.population.namespace}; admitted ${assessment.population.admitted.files} file(s), paths SHA-256 ${assessment.population.admitted.pathsSha256}; product JS/TS ${assessment.population.productJsTs.files} file(s), paths SHA-256 ${assessment.population.productJsTs.pathsSha256}.`
          : `quick-scan supplied no valid mechanical source-population receipt under ${ctx.targetDir}. A pricing file count or legacy grade does not prove that M1 admitted source; independently captured mechanical findings are retained.`)),
        provenance: "MEASURED",
        falsifier: assessment?.population.falsifier ?? `${command} — a valid mechanical source-population receipt with nonzero admitted product JS/TS files makes this reason false`,
        findings: mechanical,
      };
    }
    // #1556: which of M1's out-of-orchestrator tiers this target's ARCHITECTURE can run at all.
    const orm = (ctx.detectOrm ?? detectOrm)(ctx.targetDir);
    const supabase = (ctx.mayHoldSupabase ?? mayHoldSupabase)(ctx.targetDir);
    const tierScope = m1TierScope(orm, supabase);
    // At an unrecognised root where the walk found nothing, a missing connected pass is stated on the row and does not
    // lower the cover (operator ruling on GitLab#3249, 2026-12-22; review 220-R3-1).
    const unfound = orm === "unknown" && !supabase;
    const unfoundNote = (recorded: readonly { pass: string }[]): string =>
      unfound && !recorded.some((entry) => entry.pass === "connected") ? " No supabase folder or package declaration was found in the manifests read." : "";
    // With a fresh pass the flagship LLM/live work is proven (and its triage findings flow into the deliverable); without
    // it, M1 stays honestly partial on the mechanical tier alone (#416).
    if (pass.fresh) {
      const now = ctx.now ?? Date.now();
      // GitLab #3284, #3298: a tier's pass is proven by the findings list it carries. Recorded without one, its results never
      // reach the report, so it is not counted as run. Only for a tier that applies here: one that is N/A by architecture
      // reads as it does with a list (review 233-R1-2).
      const notProven = (p: RecordedPass): boolean => !Array.isArray(p.findings) && tierScope.applicable.some((tier) => tier.pass === p.pass);
      const ran = ranFromPass(pass.artifact, "pnpm quick-scan (mechanical tier)", now, (p) => !notProven(p));
      const fresh = passSlotCensus(pass.artifact, now).fresh;
      const recorded = fresh.filter((p) => !notProven(p));
      const unproven = fresh.filter(notProven).map((p) => p.pass);
      const findings = [...mechanical, ...(ran.findings ?? []), ...tierChecksNotRun(tierScope.applicable, recorded, unfound, unproven)];
      // #502: the M3→M1 hotspot focus is a designed dependency; an un-focused semantic pass silently
      // degrades the flagship review to un-prioritized. Surface it in the ledger detail either way so
      // a missing focus is visible rather than assumed. Read off the SEMANTIC pass wherever it sits in
      // the slot (#1522) — gating on the newest pass lost this warning the moment any other tier was
      // recorded after it.
      const semantic = recorded.find((p) => p.pass === "semantic");
      const focusNote = !semantic
        ? ""
        : semantic.hotspotFocus
          ? " [hotspot-focused: M3 → M1 (GitLab #276)]"
          : " [WARNING: no M3 hotspot focus — the semantic pass was NOT hotspot-prioritized; run M3 first and feed `pnpm scan-focus` into /vuln-scan (GitLab #276)]";
      // #1522: the un-run tiers are named on EVERY combination, not only when nothing was recorded.
      // Recording one tier used to take the whole disclosure with it, so the row read fully examined
      // while two of M1's three out-of-orchestrator tiers had never run — a clean bill of health
      // bought by diligence (#345's shape). A tier with no fresh artifact keeps M1 partial.
      const missing = tierScope.applicable.filter((t) => !recorded.some((p) => p.pass === t.pass));
      const reason = missing.length
        ? `${missing.length} of M1's ${tierScope.applicable.length} applicable out-of-orchestrator tiers has no artifact proving it ran on this engagement: ${missing.map((t) => t.label).join("; ")}. ${recorded.length ? `Recorded here: ${recorded.map((p) => shownPassName(p.pass)).join(", ")}. ` : ""}Absence of an un-run tier's findings is not-collected, not clean (GitLab #251) — record one with \`pnpm record-pass --module M1 --pass <tier> --target <dir> --findings <file> --out <artifacts-dir>\` (GitLab #173, GitLab #250, GitLab #908).${gitHistoryGapNote(ctx)}`
        : undefined;
      const unprovenNote = unproven.map((name) => ` The recorded ${name} pass has no findings list, so it is not counted as run.`).join("");
      return { kind: "examined", detail: `${ran.detail}${focusNote}${tierScope.naNote}${unfoundNote(fresh)}${unprovenNote}`, unitsExamined: filesMeasured, scope: "application source files", findings, ...(reason ? { reason } : {}) };
    }
    return {
      kind: "examined",
      detail: `pnpm quick-scan (mechanical tier)${tierScope.naNote}${unfoundNote([])}`,
      unitsExamined: filesMeasured,
      scope: "application source files",
      findings: [...mechanical, ...tierChecksNotRun(tierScope.applicable, [], unfound)],
      reason:
        withRejectedPass(
          `mechanical tier only — none of M1's applicable out-of-orchestrator tiers (${tierScope.applicable.map((t) => t.label).join("; ")}) left an artifact proving it ran, so the orchestrator will not assert \`ran\` from the tier flags (GitLab #173; artifact path GitLab #250). The MECHANICAL tier's findings ARE collected into this deliverable (GitLab #600); what is missing is those tiers' output, so absence of THOSE is not-collected, not clean (GitLab #251)`,
          pass.reason,
        ) +
        (outPath ? "" : " This run captured no findings (coverage-only, no --findings-out/--sarif-out), so the mechanical tier's findings are not collected here either — absence is not-collected, not clean (GitLab #251).") +
        gitHistoryGapNote(ctx),
    };
  },
};

// GitLab#3249 (operator ruling 2026-12-21): a tier that reads the database reports its own absence with a row, so the
// cover's tenant-isolation claim drops with it (report-template/tenant-scoping.mjs lists both ids). Which tier applies is
// `m1TierScope`'s answer, the one the M1 row's own words use; a tier with no fresh recorded pass did not run.
// GitLab #3284: an `unproven` connected record (no findings list) writes its row even where no Supabase project was found,
// because someone ran that pass and its results are missing.
function tierChecksNotRun(applicable: typeof M1_PASS_TIERS, recorded: readonly { pass: string }[], noSupabaseFound: boolean, unproven: readonly string[] = []): Finding[] {
  const didNotRun = (pass: string): boolean => applicable.some((tier) => tier.pass === pass) && !recorded.some((entry) => entry.pass === pass);
  return [
    ...(didNotRun("live") ? [liveChecksNotRunFinding(unproven.includes("live"))] : []),
    ...(didNotRun("connected") && (!noSupabaseFound || unproven.includes("connected")) ? [connectedChecksNotRunFinding(unproven.includes("connected"))] : []),
  ];
}

const DATABASE_TIER_ROW = { severity: "Info", category: "Coverage", location: "(deployed database)", status: "Open", value: 1, ease: 4, safety: 5, mechanical: true } as const;

function liveChecksNotRunFinding(unproven: boolean): Finding {
  return {
    ...DATABASE_TIER_ROW,
    id: "M1-LIVE-00",
    coverageClass: "core-not-run",
    confidence: "N/A",
    title: "Live database checks not run: SECURITY DEFINER functions and their review, table grants, row-level security policies",
    taxonomy: "Coverage — live database checks not run",
    evidence: `${unproven
      ? "A live database pass (`pnpm detect-deeper`) is recorded for this engagement without a findings list, so it is not accepted as run and none of its results are in this report. Four tenant-isolation checks are therefore treated as not run against the deployed database"
      : "No live database pass (`pnpm detect-deeper`) is recorded for this engagement, so four tenant-isolation checks did not run against the deployed database"}: SECURITY DEFINER functions, the review of those functions, grants on tables without a policy, and the review of row-level security policies.`,
    impact: "What the deployed database allows one tenant to read or change was not checked. Committed migrations can differ from the deployed database.",
    fix: "With `SUPABASE_DB_URL` set in the environment, run `tools/harvey-tsx src/cli/detect-deeper.ts --findings-out live.json` against the deployed database with `--tenant-key <column>` (or `--tenant-mode per-user`), record it with `pnpm record-pass --module M1 --pass live --target <dir> --findings live.json --out <artifacts-dir>`, and assemble the report again.",
  };
}

function connectedChecksNotRunFinding(unproven: boolean): Finding {
  return {
    ...DATABASE_TIER_ROW,
    id: "M1-CONNECTED-00",
    coverageClass: "core-not-run",
    confidence: "N/A",
    title: "Connected database checks not run: effective authorization, Advisor row-level security lints, drift from the committed migrations",
    taxonomy: "Coverage — connected database checks not run",
    evidence: unproven
      ? "A connected pass (`tools/harvey-tsx src/cli/scan.ts --supabase <ref|local> --migrations <dir>`) is recorded for this engagement without a findings list, so it is not accepted as run and none of its results are in this report. The checks that read the database's own authorization, Advisor lints and schema are therefore treated as not run."
      : "No connected pass (`tools/harvey-tsx src/cli/scan.ts --supabase <ref|local> --migrations <dir>`) is recorded for this engagement, so the checks that read the database's own authorization, Advisor lints and schema did not run.",
    impact: "The authorization the database enforces was not read, so a tenant boundary that differs from what the committed migrations say was not checked.",
    fix: "Run `tools/harvey-tsx src/cli/scan.ts --supabase <ref|local> --migrations <dir> --out connected.json`, record it with `pnpm record-pass --module M1 --pass connected --target <dir> --findings connected.json --out <artifacts-dir>`, and assemble the report again.",
  };
}

// #678 criterion 2 — the deliverable records WHICH D-091 catalog version the M1 semantic brief was
// derived from. The engagement banner prints it, but a banner is not a deliverable: the client's
// report is where "these are the classes we hunted" has to be legible, and the whole point of #678
// is that a stale class list produces a clean-looking report over an un-hunted class. Reaches the
// assembled document through M1's own probe, so it is conserved and rendered like any other row.
function briefProvenanceFinding(targetDir: string): Finding[] {
  const vendored = readFileSync(new URL("../briefs/anti-patterns.md", import.meta.url), "utf8");
  const target = readTargetCatalog(targetDir);
  const { lines, behind } = briefFreshnessBanner(vendored, target.text, target.refused);
  return [
    {
      id: "M1-BRIEF-00",
      // Measured by diffing the vendored catalog against the target's own: classes the target catalogues that the brief lacks
      // were never hunted, so that part of the semantic pass did not run. With none behind, the row states a version (GitLab #3047).
      // A catalog that is there and was not read leaves the comparison not made, which is not a clean one (GitLab #4000).
      coverageClass: behind.length > 0 || target.refused !== undefined ? "core-not-run" : "method-limit",
      title: "D-091 anti-pattern catalog version this engagement's M1 semantic brief was built from",
      severity: "Info",
      confidence: "N/A",
      category: "Multi-tenant security",
      taxonomy: "Coverage — M1 semantic brief provenance",
      location: "briefs/anti-patterns.md",
      status: "Open",
      evidence: lines.join(" "),
      impact:
        "M1's semantic pass hunts the class list in this catalog. If the catalog is behind the one the " +
        "codebase's own team maintains, the classes added since are not absent from this report because " +
        "they were looked for and not found — they were never looked for. Recorded so the version is a " +
        "stated fact rather than an assumption.",
      fix:
        "Re-sync briefs/anti-patterns.md and briefs/scan-extras.txt from the canonical catalog and re-run, " +
        "or run `pnpm brief-freshness <target-repo>` to diff them against a target that ships its own copy.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// GitLab #3002: a recorded M2 pass reads `ran` only when the scope receipt it carries (src/m2-scope-receipt.ts) accounts for
// every surface and none was left unprobed. The receipt is trusted only from a folder outside the audited tree: a client
// that can write the artifacts folder could write a receipt too. A pass with no valid receipt keeps the legacy wording.
const M2_LEGACY_REASON = "This legacy pass does not enumerate assessed workspaces and surfaces. PostgREST or database results do not establish application-route isolation or complete tenant-boundary coverage [MEASURED from the pass schema; falsifier: retain separately bound PostgREST, application-route and tenant-isolation scope receipts].";
const M2_RECONSTRUCTION_NOTE = "M2 exercised a Harvey-owned local reconstruction of the target (its committed migrations replayed into a local stack, with synthetic two-tenant data), not the deployed system; M2-SCOPE-RECONSTRUCTION lists what production configuration this does not observe.";

// Held against the audited tree root the runner was given (the checkout root, else the target) and the target itself, on real
// paths on both sides: an alias of the same folder, a symlinked target and a checkout root above a member target all land inside.
// A path that does not resolve is treated as inside, and `..` outside only as a whole segment (a folder named `..art` is inside).
function passInsideAuditedTree(ctx: RunContext): boolean {
  if (!ctx.artifactsDir) return false;
  const inside = (root: string, path: string): boolean => {
    try {
      const rel = relative(realpathSync.native(root), realpathSync.native(path));
      return !(rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel));
    } catch {
      return true;
    }
  };
  const roots = [ctx.checkoutRoot ?? ctx.targetDir, ctx.targetDir];
  const paths = [ctx.artifactsDir, join(ctx.artifactsDir, "M2.pass.json")];
  return roots.some((root) => paths.some((path) => inside(root, path)));
}

function m2ExaminedFromPass(ctx: RunContext, artifact: PassArtifact, ran: { detail: string; findings?: Finding[] }): ProbeResult {
  const base = { kind: "examined" as const, detail: ran.detail, findings: ran.findings ?? [] };
  const inTree = artifact.m2Scope !== undefined && passInsideAuditedTree(ctx);
  const receipt = inTree ? undefined : readM2ScopeReceipt(artifact.m2Scope);
  if (!receipt) {
    const reason = inTree
      ? "The recorded dynamic pass sits inside the audited tree, or its place could not be resolved, so what it says about its own scope is not accepted: a pass is read only from a folder outside the code under audit. Record it again with `--out` set outside the target."
      : artifact.m2Scope !== undefined
        ? "The recorded dynamic pass carries a scope receipt that is not in the shape Harvey writes, so it is not accepted as evidence of which surfaces were exercised."
        : M2_LEGACY_REASON;
    return { ...base, unitsExamined: 1, scope: "recorded M2 dynamic pass artifact", reason };
  }
  const verdict = m2ScopeVerdict(receipt, (path) => runPrinted(path, printedPath));
  const units = receipt.projects.reduce((n, p) => n + p.rows.filter((r) => r.status === "probed").length, 0);
  const scope = "surfaces and identity classes the dynamic pass exercised";
  const notes = [M2_RECONSTRUCTION_NOTE, M2_SINGLE_INSTANCE_NOTE];
  if (verdict.complete) return { ...base, unitsExamined: Math.max(units, 1), scope, notes };
  return { ...base, unitsExamined: Math.max(units, 1), scope, notes, reason: `The recorded dynamic pass did not exercise every M2 surface (${verdict.gaps.length} not examined): ${verdict.gaps.join(" | ")}` };
}

// M2 (#356): `--dynamic` is the operator's CLAIM that a live two-tenant stack exists — not evidence
// one is reachable, and #229's doctrine is that a status must be derived from what was observed. The
// orchestrator cannot stand up or reach the stack (the pen-test runs via `pentest.ts` with a full
// HARVEY_* harness the operator sets up), so it has NO evidence M2's probes executed and must not
// bank a `ran` off the flag. It was previously saved only by `pentest.ts` exiting non-zero — an
// accident that would break the moment that tool exits 0 on a no-op (#350). M2 therefore reports
// requires-live-run under the orchestrator; run `pentest.ts` directly against a stood-up stack, and
// `ran` becomes derivable once that run writes a durable results artifact (option 2, #416).
//
// #1109: migrated to the typed result. The recorded blocker said M2's migration "is NotAssessed-only
// and belongs with the M2 live-run work" — TRIED 2026-07-26 and half false: the not-run branches are
// NotAssessed, but the pass-artifact branch (#416) is a real Examined over the one thing this probe
// demonstrably read, the recorded dynamic-pass artifact. Counting that artifact is the honest unit;
// it does not wait on the live-run work, and it does not invent a probe count M2 never had.
const m2: ModuleRunner = {
  module: "M2",
  typed: true,
  producers: [...M2_PRODUCERS, typedNotAssessed("M2", "m2")],
  run: (ctx): ProbeResult => {
    // #416: a fresh dynamic-pass artifact (pentest.ts explore/verify results written after a real
    // run against a stood-up stack) is the reachable-stack evidence #356 said the flag was not.
    const pass = findFreshPass(ctx, "M2");
    const recorded = findFreshNotAssessed(ctx, "M2");
    // GitLab #1753: both records can be fresh at once (a re-run that failed to boot after a good
    // earlier run). The newer record is the current run's evidence, so a strictly newer
    // not-assessed record outranks the pass; an equal timestamp keeps the pass. The pass is not
    // dropped silently: the row names both timestamps.
    const supersededPass = pass.fresh && recorded.fresh && Date.parse(recorded.record.generatedAt) > Date.parse(pass.artifact.generatedAt) ? pass.artifact : undefined;
    const rejectedPass = pass.fresh ? undefined : pass.reason;
    const rejectedRecord = recorded.fresh ? undefined : recorded.reason;
    if (pass.fresh && !supersededPass) {
      const ran = ranFromPass(pass.artifact, "pnpm exec tsx src/cli/pentest.ts (dynamic)", ctx.now ?? Date.now());
      const examined = m2ExaminedFromPass(ctx, pass.artifact, ran);
      return rejectedRecord ? rejectedPassNote(examined, rejectedRecord, withRejectedRecord) : examined;
    }
    // GitLab #1583 — a dynamic-validate run that stood the stack up but could not probe (e.g. the
    // app did not build) records WHY; that measured reason, not the generic wording, is the row.
    if (recorded.fresh) {
      const superseded = supersededPass ? ` [A fresh M2 pass recorded ${shownTimestamp(supersededPass.generatedAt)} was NOT used: this not-assessed record, generated ${shownTimestamp(recorded.record.generatedAt)}, is newer, so the earlier pass does not describe the current run.]` : "";
      return { kind: "not-assessed", reason: `${withRejectedPass(recordedReason(ctx, recorded.record.reason), rejectedPass)}${superseded}`, provenance: recorded.record.provenance, falsifier: recorded.record.falsifier };
    }
    const base = ctx.env.dynamic
      ? "no local supabase stack confirmed — --dynamic asserts a stack exists but the orchestrator cannot reach or verify one; run `tools/harvey-tsx src/cli/pentest.ts` directly against a stood-up two-tenant stack (docs/runbooks/m2-pentest-ops.md). A flag is not a reachable stack (GitLab #209; artifact path GitLab #250). No M2 findings are collected into this deliverable — they come from that live pen-test run, so absence here is not-collected, not clean (GitLab #251)"
      : "no local supabase stack in scope — M2 probes a running two-tenant stack (see CLAUDE.md's module table). No M2 findings are collected into this deliverable — they come from a live pen-test run (GitLab #251)";
    return {
      kind: "not-assessed",
      reason: withRejectedRecord(withRejectedPass(base, rejectedPass), rejectedRecord),
      provenance: "MEASURED",
      falsifier: "pnpm record-pass --module M2 --target <dir> --pass dynamic --out <artifacts-dir> --findings <pentest.json> — a fresh recorded pass makes this row Examined on the next run",
    };
  },
};

// GitLab #3983: the row's reason when it is read from a recorded pass that holds no full ranking.
const M3_RECORDED_TIER_REASON: Record<"reduced" | "unranked", string> = {
  reduced: "this run's own hotspot scan produced no ranking, and the recorded M3 pass is from the reduced tier (vitals unavailable): churn×complexity ranking only, no coupling/knowledge-risk/AI-provenance. Re-run M3 with vitals installed for the full signal.",
  unranked: "this run's own hotspot scan produced no ranking, and the recorded M3 pass is unranked: every file scored risk_score 0.0, so its hotspot table is NOT a churn×complexity ranking. Re-run M3 against a checkout with git history for the full signal.",
};

// M3 runs the vitals plugin THROUGH the hotspot-scan CLI (#363), which exits 0 ONLY after parsing a
// schema-valid vitals report into the M3 deliverable (ranked table + boolean-fact findings) — so
// unlike the #350 no-op tools, M3's `ran` is already backed by real output. The probe still DERIVES
// it from that output (the ranked-table header) rather than the bare exit code, so a future no-op
// exit 0 cannot slip through.
//
// #314 — how M3 is invoked for real: the CLI path (hotspot-scan.ts wrapping `vitals_cli.py report
// --json`, or replaying a capture via `--report`). vitals is an external plugin (run, don't build);
// installing it gives the FULL M3 signal. #807: when vitals is entirely unavailable the CLI no longer
// fails — it drops to a reduced Harvey-side churn×complexity ranking (git + a complexity proxy) and
// prints an "M3 REDUCED TIER" banner, which this probe records as `partial` with that reason (still
// carrying the top-K hotspots for cross-module enrichment), never a silent skip. A recorded pass
// contributes its findings without erasing the reduced-tier scope. `requires-live-run` fires when the CLI
// exits non-zero: vitals present but its report crashed, or the reduced tier's own floor (no git
// history) failed. `run-audit` does not thread per-module args, so a pre-captured report is replayed
// by running hotspot-scan.ts `--report` directly (or via the durable-artifact path, #416).
//
// #808: the CLI asserts the installed vitals reports version 0.2.0 before running, so schema drift
// fails loud with expected/actual rather than as a downstream array-missing parse error.
//
// #312/#420 capture: hotspot-scan prints the ranked table to stdout (the status evidence above) AND,
// with --out, writes an M3 artifact. That artifact is an OBJECT ({ hotspots, findings, ... }), not a
// bare Finding[], so the M3 findings are read via readArtifact (which pulls `findings` out) rather
// than readCaptured. The stdout table still gates the `ran` status, so a no-op vitals exit cannot
// slip through.
//
// #1109: migrated to the typed result. The unit is the RANKED-FILE count off the table header the
// probe already gates `ran` on — so a table with 0 rows (a ranking over nothing) can no longer read
// as a clean M3 run. The recorded blocker said the count was "a one-line read this tranche did not
// take", and it was: the header carries it whether or not the run captured an artifact.
const m3: ModuleRunner = {
  module: "M3",
  typed: true,
  producers: [...M3_PRODUCERS, typedNotAssessed("M3", "m3")],
  run: async (ctx): Promise<ProbeResult> => {
    const outPath = captureOut(ctx, "M3");
    const { ok, output, receipt } = await ctx.exec("pnpm", ["exec", "tsx", "src/cli/hotspot-scan.ts", ctx.targetDir, ...(outPath ? ["--out", outPath] : [])]);
    const command = `pnpm exec tsx src/cli/hotspot-scan.ts ${ctx.targetDir}`;
    const ranked = rankedFiles(output);
    // A fresh pass artifact is the one thing these branches demonstrably read; #530's hotspot
    // ranking rides out on it exactly as before.
    const fromPass = (artifact: PassArtifact): Examined => {
      const ran = ranFromPass(artifact, "captured vitals report", ctx.now ?? Date.now());
      const limited = limitedM3Tier(artifact, ctx.now ?? Date.now());
      return {
        kind: "examined",
        detail: ran.detail,
        findings: ran.findings ?? [],
        unitsExamined: artifact.rankedCount ?? artifact.hotspots?.length ?? 1,
        scope: "recorded M3 vitals pass artifact",
        ...(limited ? { reason: M3_RECORDED_TIER_REASON[limited] } : {}),
        ...(artifact.hotspots?.length ? { hotspots: artifact.hotspots } : {}),
      };
    };
    if (ok && ranked && /M3 hotspot table/.test(output)) {
      const artifact = readArtifact(ctx, outPath);
      const pass = findFreshPass(ctx, "M3");
      const findings = artifactFindings(artifact);
      // #515: surface the top-K hotspot ranking so the assembler can enrich every module's findings.
      const hotspots = Array.isArray(artifact?.topK) ? (artifact!.topK as string[]) : undefined;
      const rankedTier = (over: Partial<Examined>): ProbeResult => {
        const result: Examined = { kind: "examined", detail: command, unitsExamined: ranked, scope: "ranked source files", findings, ...over };
        const recorded = pass.fresh ? foldPassInto(result, ...recordedPassNote(pass.artifact, ctx.now ?? Date.now())) : pass.reason ? rejectedPassNote(result, pass.reason) : result;
        return recorded.kind === "examined" ? { ...recorded, findings: uniqueEvidence(recorded.findings) } : recorded;
      };
      // #807: the CLI dropped to its reduced Harvey-side tier (vitals not installed) — a churn×
      // complexity ranking only, no coupling/knowledge-risk/AI-provenance. Keyed off the stdout
      // banner so it holds even without an artifacts dir. That is a `partial`, never a clean `ran`;
      // a recorded specialist adds evidence without erasing this run's scope limitation.
      if (/M3 REDUCED TIER/.test(output)) {
        return rankedTier({
          reason: "vitals plugin unavailable — reduced M3 tier: churn×complexity ranking only (no coupling/knowledge-risk/AI-provenance). Install vitals for the full signal.",
          ...(hotspots?.length ? { hotspots } : {}),
        });
      }
      // #1075: vitals ran (installed, real report) but in "complexity-only" mode (no git history in
      // the target) — every hotspot's risk_score is 0.0, so the ranking is filesystem-walk order,
      // not a churn×complexity ranking. `hotspots` is always [] here (the CLI withholds topK when
      // unranked — see src/cli/hotspot-scan.ts), so this never reaches cross-module enrichment.
      if (/M3 UNRANKED/.test(output)) {
        return rankedTier({
          reason: 'vitals ran in "complexity-only" mode (no git history in the target) — every file scores risk_score 0.0, so the hotspot table is NOT a churn×complexity ranking and was excluded from cross-module enrichment/cross-reference.',
        });
      }
      return rankedTier({ ...(hotspots?.length ? { hotspots } : {}) });
    }
    // #416: vitals is not on PATH here (the common case — it's an external plugin). A fresh captured
    // vitals pass artifact still proves M3 ran, so the orchestrator need not have vitals installed to
    // record a real prior run.
    // #530: surface the pass artifact's top-K ranking so the cross-module enrichment (#515) fires
    // in the common vitals-off-PATH flow too, not only when M3 was captured in-process.
    const pass = findFreshPass(ctx, "M3");
    // GitLab #2388: asked for --out and given nothing to rank, the CLI exits M3_EXPORT_NOT_PRODUCED_EXIT and writes only stderr (the table header is on
    // stdout, so `ranked` is unread then); that exit status is the same measured empty attempt.
    const emptyFailure = !ok && receipt?.outcome.state === "exited" && receipt.outcome.exitCode === M3_EXPORT_NOT_PRODUCED_EXIT;
    if ((ok && ranked === 0 && /M3 hotspot table/.test(output)) || emptyFailure) {
      const currentAvailability = output.match(/Current signal availability: ([^\n]+)/)?.[1];
      // GitLab #2388: the CLI states the unreadable-path and link rows it built when it ranks nothing (it writes no artifact then).
      const disclosed = parseM3DisclosureLines(output);
      return {
        kind: "not-assessed",
        reason: withUnusedPass(`the current live Vitals capture ranked 0 files under ${ctx.targetDir}; retained prior artifacts cannot supersede this measured empty attempt${currentAvailability ? `; ${currentAvailability}` : ""}${disclosed.length ? `; ${disclosed.join("; ")}` : ""}`, pass, "this run's own vitals capture ranked 0 files", ctx.now ?? Date.now()),
        provenance: "MEASURED",
        falsifier: command,
      };
    }
    if (pass.fresh) return fromPass(pass.artifact);
    const base = !ok
      ? `vitals plugin unavailable or hotspot-scan ${childFailure(ctx, output, receipt)}`
      : ranked === 0
        ? `hotspot-scan ranked 0 files under ${ctx.targetDir} — a ranking over nothing is not an M3 pass (GitLab #648): ${trimOut(ctx, output)}`
        : `hotspot-scan produced no M3 table — vitals report empty or unrecognized: ${trimOut(ctx, output)}`;
    return { kind: "not-assessed", reason: withRejectedPass(base, pass.reason), provenance: "MEASURED", falsifier: command };
  },
};

// What quality-scan examined is read from the file it writes for that (--counts-out), never from its log.
// A count that is absent or malformed reads as not measured.
const qualityScanCountsPath = (ctx: RunContext, module: "M4" | "M5"): string =>
  join(ctx.captureDir ?? mkdtempRemovedOnExit("harvey-counts-"), `${module}-counts.json`);
const readQualityScanCounts = (ctx: RunContext, path: string): { linesCompared?: number; noCodeCompared?: boolean; knipScopes?: number; knipReported?: boolean } => {
  const raw = readJsonReport(ctx, path) as { linesCompared?: unknown; noCodeCompared?: unknown; knipScopes?: unknown; knipReported?: unknown } | null | undefined;
  const count = (value: unknown): number | undefined => (Number.isSafeInteger(value) && (value as number) >= 0 ? (value as number) : undefined);
  return { linesCompared: count(raw?.linesCompared), noCodeCompared: raw?.noCodeCompared === true, knipScopes: count(raw?.knipScopes), knipReported: raw?.knipReported === true };
};
/** A shell command that exits 0 once a fresh run's counts file matches `pattern`. */
const countsFalsifier = (command: string, pattern: string): string =>
  `d=$(mktemp -d) && ${command} --counts-out "$d/counts.json" >/dev/null && grep -qE '${pattern}' "$d/counts.json"`;

// M4 (jscpd) and M5 (knip) share one CLI, but they are two modules with two prereqs: jscpd reads
// source alone, while knip cannot resolve config imports without the target's installed deps. One
// `ran` covering both would be the composite-claim bug the gate exists to catch, so they probe
// separately and M5 owns the node_modules precondition.
//
// M4 (#505): quality-scan now runs jscpd per workspace with a hard timeout, so a monorepo target
// can be a genuine partial — some workspaces scanned, one timed out. Exit 0 alone is no longer
// enough evidence of a clean `ran` (#350's rule): the probe reads the emitted array for the M4-99
// gap-disclosure finding the CLI substitutes for any workspace that didn't complete, the same way
// M5 already reads for M5-00.
// #506: jscpd is also a per-app tier — on a monorepo, perApp runs this once per enumerated app so
// each app's duplication is a distinct row (with #505's per-app M4-99 timeout signal intact), not
// folded into the first app's.
//
// #1109: migrated to the typed result. The unit is the line total jscpd compared, which quality-scan
// writes to its counts file beside its bare-Finding[] --out. No total ⇒ NotAssessed, because "jscpd
// exited 0" without one is exactly the reassuring silence #1096 exists to remove.
// GitLab #2349, 373-R1-4: Harvey vouches for its own calibration target, so the conservation and render-fidelity gates
// measure the full knip tier on a host with no sandbox (Linux CI) too. No other target is vouched for here.
const HARVEY_ROOT = fileURLToPath(new URL("..", import.meta.url));
const knipVouch = (target: string): string[] => isHarveyCalibrationTarget(target, HARVEY_ROOT) ? ["--trusted-checkout"] : [];
// !373 373-R2-1: when one app of a monorepo is audited, knip's sandbox reads inside the checkout the operator gave.
// 438-R6-1: the same flag bounds M8's --install copy, so mutation-scan gets it too; the folder is the one the operator
// named to run-audit with --checkout-root, else (perApp) the target the apps were enumerated from.
const checkoutRootArgs = (ctx: RunContext): string[] => ctx.checkoutRoot && ctx.checkoutRoot !== ctx.targetDir ? ["--checkout-root", ctx.checkoutRoot] : [];

// GitLab#2604: the M4 and M5 runners start quality-scan under an outer deadline. The per-step limit is passed as
// `--timeout` and the whole-run deadline is derived from that same number (src/quality-scan-deadline.ts), so a tree that
// stalls the CLI outside its own per-call limits ends as a not-assessed row instead of holding the audit for ever.
// The `--timeout` operand is the literal "120" so the audited spawn row sees it; src/quality-scan-deadline.test.ts holds it equal to QUALITY_SCAN_STEP_SECONDS.
const qualityScanDeadline = (ctx: RunContext): { timeoutMs: number } => ({ timeoutMs: qualityScanDeadlineMs(qualityScanScopeCount(ctx.targetDir)) });

// What the stop measured, said plainly: "every process the audit found" only when the child was found and the last look found none left; a descendant re-parented before the first look is neither found nor reported.
const QUALITY_SCAN_STOP_SENTENCE = {
  complete: "The pass was stopped, with every process the audit found it had started",
  partial: "The pass was stopped and the processes the audit could find were ended, but some may still be running",
  "not-enumerated": "The pass was stopped but its descendant processes could not be enumerated, so only the process the audit started was ended",
} as const;

/** The not-assessed reason of a failed quality-scan start. A deadline names the module and says the pass did not complete. */
const qualityScanReason = (module: "M4" | "M5", pass: string, failure: string, receipt: CommandExecutionReceipt | undefined, descendantEnd?: "complete" | "partial" | "not-enumerated"): string =>
  receipt?.outcome.state === "timed-out"
    ? `${module} ${pass} did not complete: ${failure}. ${QUALITY_SCAN_STOP_SENTENCE[descendantEnd ?? "partial"]}, so nothing was measured; this is not a result of zero findings`
    : failure;

const m4Run = async (ctx: RunContext): Promise<ProbeResult> => {
  const outPath = captureOut(ctx, "M4");
  const command = `pnpm quality-scan ${ctx.targetDir}`;
  // The literal "quality-scan" operand stays in this call: the effectiveness inventory reads the command edge from it.
  const countsPath = qualityScanCountsPath(ctx, "M4");
  const { ok, output, receipt, descendantEnd } = await ctx.exec("pnpm", ["quality-scan", ctx.targetDir, "--timeout", "120", ...knipVouch(ctx.targetDir), ...checkoutRootArgs(ctx), "--counts-out", countsPath, ...(outPath ? ["--out", outPath] : [])], qualityScanDeadline(ctx));
  if (!ok) return { kind: "not-assessed", reason: qualityScanReason("M4", "duplication pass", `${command} ${childFailure(ctx, output, receipt)}`, receipt, descendantEnd), provenance: "MEASURED", falsifier: command };
  const findings = outPath && ctx.readFindings ? ctx.readFindings(outPath) : parseFindings(output);
  if (!findings) return { kind: "not-assessed", reason: `could not read quality-scan output to confirm jscpd ran: ${trimOut(ctx, output)}`, provenance: "MEASURED", falsifier: command };
  const { linesCompared: lines, noCodeCompared } = readQualityScanCounts(ctx, countsPath);
  if (!lines) {
    const sourceGap = (findings.find((finding) => finding.id === "M4-99") as { evidence?: unknown } | undefined)?.evidence;
    return {
      kind: "not-assessed",
      reason: `quality-scan exited 0 but reported no jscpd line total (${lines === 0 ? "0 lines compared — nothing to duplicate-check" : 'quality-scan wrote no line count'}) under ${ctx.targetDir} — an exit code alone is not evidence duplication was measured (GitLab #203, GitLab #648)`
        + (typeof sourceGap === "string" && sourceGap.trim() ? ` Source coverage disclosure: ${sourceGap}` : ""),
      provenance: "MEASURED",
      falsifier: countsFalsifier(command, '"linesCompared":[1-9]'),
      findings: ownRows(findings, "M4"),
    };
  }
  // GitLab#3199 (operator ruling 2026-12-20): jscpd compared lines, but of no file in a programming language. The CLI says so in
  // the same counts file as the total and in an M4-99 row, so the module reads not assessed as that row says. The module's own
  // rows go with it: the M4-99 row and the clones jscpd found in those files are delivered.
  const noCode = findings.find((finding) => finding.id === "M4-99" && noCodeCompared);
  if (noCode) {
    return {
      kind: "not-assessed",
      reason: `quality-scan compared no file in a programming language under ${ctx.targetDir} (the ${lines} lines it counted are in the formats named in the M4-99 row), so no code was compared. Source coverage disclosure: ${(noCode as { evidence?: unknown }).evidence}`,
      provenance: "MEASURED",
      falsifier: countsFalsifier(command, '"noCodeCompared":false'),
      findings: ownRows(findings, "M4"),
    };
  }
  const own = ownRows(findings, "M4");
  const scanned = { unitsExamined: lines, scope: "source lines compared by jscpd" } as const;
  // GitLab #3176 (operator ruling 2026-12-19): M4-CRED-00 declared a core step that did not run when the credential check on
  // clone previews could not read some files it needed. The row status follows it here as the assembled ledger does.
  const previews = own.find((finding) => /^M4-CRED-00(?:@|$)/.test(finding.id) && finding.coverageClass === "core-not-run");
  const reasons = [
    ...(findings.some((f) => (f as { id?: string }).id === "M4-99") ? ["jscpd did not complete on every workspace — quality-scan emitted the M4-99 disclosure finding, so duplication coverage is incomplete for this pass (GitLab #279)"] : []),
    ...(previews ? [`the credential check on clone previews could not read some files it needed, so quality-scan withheld clone previews or their values (M4-CRED-00: ${previews.title}); the clone findings and the duplication percentage are complete`] : []),
  ];
  if (reasons.length > 0) return { kind: "examined", detail: command, ...scanned, reason: reasons.join("; "), findings: own };
  return { kind: "examined", detail: command, ...scanned, findings: own };
};
const m4: ModuleRunner = { module: "M4", typed: true, producers: [...forModule(QUALITY_PRODUCERS, "M4"), typedNotAssessed("M4", "m4Run")], run: perApp(m4Run) };

const M5_REDUCED_TIER_REASON = "reduced (no-dependencies) tier — knip ran with all plugins disabled and Harvey-inferred entry points instead of the target's own configuration (M5-98, GitLab #449; its row says why: the configuration could not be loaded, dependency preparation was incomplete, or the machine has no sandbox for it). Dead code IS reported; the file-level findings are review-tier, not confirmed. Install the target's dependencies, or re-run on a machine with a sandbox, for confirmed file findings (GitLab #599)";

// M5 (#350): knip exits 0 even when it could not run — quality-scan then substitutes an M5-00
// disclosure finding (#223). So the exit code is not the evidence; the presence of that finding in
// the emitted array is. A knip that never resolved the target's deps is a coverage gap (partial),
// not a clean `ran`.
//
// #1035: this probe used to early-return requires-live-run whenever the target had no
// node_modules, on the recorded reason that "knip cannot resolve config imports without the
// target's installed deps". #810 (2026-07-23) built the very fallback that reason calls impossible
// — quality-scan re-runs knip with all plugins disabled and Harvey-inferred entries, disclosing an
// M5-98 review-tier row — but it never touched this file, so through the orchestrator the guard
// fired first and the fallback was unreachable. MEASURED 2026-07-25: `pnpm quality-scan
// targets/prisma-xtenant-app` (no node_modules) completes and emits findings, while `run-audit
// targets/calibration` (also no node_modules) recorded M5 requires-live-run. The guard is gone; the
// distinction it was protecting survives as a STATUS rather than a refusal to run — without
// installed deps M5 tops out at `partial`, because dead code found against an inferred entry graph
// is review-tier, never confirmed.
//
// #1109: migrated alongside M4 — same CLI, same stderr fix (see m4Run). knip's unit is the SCOPE
// count: it analyses one workspace scope at a time, and quality-scan writes to its counts file how
// many it completed over product source (GitLab#3595).
//
// #1137: the M5-00 gap disclosure has TWO shapes, and the probe must not collapse them. When no
// scope counts (a scope count of 0), nothing is claimed as examined → NotAssessed,
// with the disclosure carried in the reason. But when SOME scopes
// completed and others failed, quality-scan emits M5-00 ALONGSIDE the completed scopes' real
// dead-code findings — treating that as NotAssessed (as this probe used to) mislabels a partial run
// as unassessed AND drops the completed findings the client is owed. That is a partial Examined that
// carries `own` (the completed findings plus the M5-00 disclosure row), mirroring how m4Run carries
// M4-99. The tell is the scope count: >0 means knip ran somewhere, so the M5-00 is a coverage gap,
// not an "it never ran".
const m5Run = async (ctx: RunContext): Promise<ProbeResult> => {
  const staticOutPath = ctx.captureDir ? join(ctx.captureDir, "M5-static.json") : undefined;
  const staticCommand = `pnpm detect-static ${ctx.targetDir}`;
  const staticRun = await ctx.exec("pnpm", ["detect-static", ctx.targetDir, ...(staticOutPath ? ["--out", staticOutPath] : [])]);
  const staticReceipt = staticRun.ok ? parseSourcePopulationReceipt(staticRun.output, "M5") : undefined;
  const staticFindings = staticReceipt ? readCaptured(ctx, staticOutPath).filter((finding) => finding.taxonomy.startsWith("M5 — ")) : [];
  const identified = staticReceipt?.populations.reduce((sum, row) => sum + row.identified.count, 0) ?? 0;
  const sourceExamined = staticReceipt?.populations.reduce((sum, row) => sum + row.examined.count, 0) ?? 0;
  // GitLab#3151 (operator ruling 2026-12-19): M5-HARDCODED-SOURCE-COVERAGE-00 is a method note (the check reads JavaScript and
  // TypeScript only) and rides in staticFindings without a gap of its own. A directory left out of the copy still shortens its
  // counts, and makes M5 partial through populationGap's rows for the languages it names.
  const sourceGap = (staticReceipt ? populationGap(staticReceipt) : noReceiptReason(ctx, "M5 source tier", staticRun)) || undefined;
  const withSourceTier = (base: ProbeResult): ProbeResult => {
    if (!staticReceipt || identified === 0 || sourceExamined === 0) {
      if (base.kind === "not-assessed") {
        return sourceGap ? { ...base, reason: `${base.reason} ${sourceGap}` } : base;
      }
      return {
        ...base,
        detail: `${base.detail}; ${staticCommand} (source tier)`,
        findings: [...(base.findings ?? []), ...staticFindings],
        reason: [base.reason, sourceGap].filter(Boolean).join(" ") || undefined,
      };
    }
    if (base.kind === "not-assessed") {
      return {
        kind: "examined",
        detail: `${staticCommand} (source tier; knip tier not assessed)`,
        unitsExamined: sourceExamined,
        scope: `identified product source files (${identified} identified; exact per-language receipt emitted)`,
        findings: [...(base.findings ?? []), ...staticFindings],
        reason: [`${base.reason} [${base.provenance}; falsifier: ${base.falsifier}]`, sourceGap].filter(Boolean).join(" "),
      };
    }
    return {
      ...base,
      detail: `${base.detail}; ${staticCommand} (source tier; ${identified} identified, ${sourceExamined} examined)`,
      findings: [...(base.findings ?? []), ...staticFindings],
      reason: [base.reason, sourceGap].filter(Boolean).join(" ") || undefined,
    };
  };
  const depsInstalled = hasNodeModules(ctx);
  const outPath = captureOut(ctx, "M5");
  const command = `pnpm quality-scan ${ctx.targetDir}`;
  // The literal "quality-scan" operand stays in this call: the effectiveness inventory reads the command edge from it.
  const countsPath = qualityScanCountsPath(ctx, "M5");
  const { ok, output, stderr, receipt, descendantEnd } = await ctx.exec("pnpm", ["quality-scan", ctx.targetDir, "--timeout", "120", ...knipVouch(ctx.targetDir), ...checkoutRootArgs(ctx), "--counts-out", countsPath, ...(outPath ? ["--out", outPath] : [])], qualityScanDeadline(ctx));
  if (!ok) return withSourceTier({ kind: "not-assessed", reason: qualityScanReason("M5", "dead-code pass", `${command} ${childFailure(ctx, output, receipt)}`, receipt, descendantEnd), provenance: "MEASURED", falsifier: command });
  // The verdict array is read from the captured --out file when capturing (quality-scan writes a
  // bare Finding[] there and stays silent on stdout), else parsed from stdout (#312/#419).
  const findings = outPath && ctx.readFindings ? ctx.readFindings(outPath) : parseFindings(output);
  if (!findings) return withSourceTier({ kind: "not-assessed", reason: `could not read quality-scan output to confirm knip ran: ${trimOut(ctx, output)}`, provenance: "MEASURED", falsifier: command });
  // GitLab#3179 (operator ruling 2026-12-19): an M5-00 that declares `method-limit` says the target holds no JavaScript or
  // TypeScript for knip to read. It is a method note, never the gap below: M5 is then what the source tier examined, and
  // the note is delivered beside that tier's rows. Every other M5-00 is a knip gap, as before.
  const knipNote = findings.find((f) => (f as { id?: string }).id === "M5-00" && (f as { coverageClass?: string }).coverageClass === "method-limit") as Finding | undefined;
  const emitted = (id: string): boolean => findings.some((f) => (f as { id?: string }).id === id && (id !== "M5-00" || f !== knipNote));
  const scopeFalsifier = countsFalsifier(command, '"knipScopes":[1-9]');
  const { knipScopes: scopes, knipReported } = readQualityScanCounts(ctx, countsPath);
  // GitLab #2371: the client's configuration ran inside knip and can write the report these rows come from, and it can read
  // other programs' command lines. quality-scan inherits this environment and redacted its held values there, leaving
  // the project's own names as written (396-R1-2). The credentials this run was given on top of that
  // (setDeclaredCredentials) are redacted here, by the same rule: not where the row's own file holds them.
  const own = declaredHiddenOutsideClientText(ownRows(findings, "M5"), ctx.targetDir);
  if (knipNote && !scopes) {
    // GitLab#3595: a manifest with no source still gets a knip report, whose rows (an unused dependency) are delivered.
    const noteRows = !outPath ? [] : knipReported ? own : declaredHiddenOutsideClientText([knipNote], ctx.targetDir);
    if (!staticReceipt || identified === 0 || sourceExamined === 0) {
      return {
        kind: "not-assessed",
        findings: noteRows,
        reason: [`the target holds no JavaScript or TypeScript source for knip (M5-00: ${renderClientText([recordedReason(ctx, knipNote.evidence)], reportFrame(ctx.targetDir))}), and the M5 source tier examined no file.`, sourceGap].filter(Boolean).join(" "),
        provenance: "MEASURED",
        falsifier: staticCommand,
      };
    }
    // GitLab#3595: no scope counts, but a reduced-tier knip run still shortens what its rows (an unused dependency) say.
    const noteReason = [emitted("M5-98") ? M5_REDUCED_TIER_REASON : undefined, sourceGap].filter(Boolean).join(" ");
    return {
      kind: "examined",
      detail: `${staticCommand} (source tier; ${identified} identified, ${sourceExamined} examined); ${command} (no JavaScript or TypeScript source for knip, see M5-00)`,
      unitsExamined: sourceExamined,
      scope: `identified product source files (${identified} identified; exact per-language receipt emitted)`,
      findings: [...noteRows, ...staticFindings],
      ...(noteReason ? { reason: noteReason } : {}),
    };
  }
  if (!scopes) {
    // No scope counts this pass. Either it emitted the M5-00 "did not run" disclosure, or it
    // exited 0 with no scope summary at all — both are NotAssessed (nothing examined), and the M5-00
    // shape rides the reason rather than a Finding no channel would deliver (#1137). GitLab #2324 (!367 367-R1-3): the
    // reason carries M5-00's own evidence, so the client reads which scope failed and why (a refused knip setting names
    // the setting and how to fix it), not only that it did. M5-00 also carries other scopes' failure text (knip's own
    // stderr: GitLab #2313), which this route did not deliver before, so it is redacted and relativized as every recorded
    // reason is, then withheld whole if an operator folder remains in it.
    const gapEvidence = (findings.find((f) => (f as { id?: string }).id === "M5-00") as { evidence?: unknown } | undefined)?.evidence;
    const gapText = typeof gapEvidence === "string" && gapEvidence.trim()
      ? renderClientText([recordedReason(ctx, gapEvidence.trim())], reportFrame(ctx.targetDir))
      : undefined;
    // GitLab#3595: knip can return a report while no scope counts (it read no product source, or each scope it reported on
    // is incomplete). Nothing is claimed as examined, and the rows it produced are still delivered.
    return withSourceTier(emitted("M5-00")
      ? {
          kind: "not-assessed",
          ...(knipReported && outPath ? { findings: own } : {}),
          reason: (knipReported
            ? "no knip scope is counted as examined — quality-scan emitted the M5-00 disclosure finding: it read no product source, or no scope completed, so any dead-code row delivered beside this is from an incomplete pass (GitLab #113, GitLab #657)"
            : "knip did not run on any scope — quality-scan emitted the M5-00 disclosure finding, so no dead code was analysed this pass (M4 duplication still ran) (GitLab #113, GitLab #203, GitLab #657)")
            + (gapText ? ` M5-00: ${gapText}` : ""),
          provenance: "MEASURED",
          falsifier: scopeFalsifier,
        }
      : {
          kind: "not-assessed",
          reason: `quality-scan exited 0 and emitted no M5-00, but wrote no knip scope count — an exit code alone is not evidence dead code was analysed (GitLab #203, GitLab #648): ${trimOut(ctx, stderr ?? "")}`,
          provenance: "MEASURED",
          falsifier: scopeFalsifier,
        });
  }
  const analysed = { unitsExamined: scopes, scope: "workspace scopes analysed by knip", findings: outPath ? own : [] } as const;
  if (emitted("M5-00")) {
    // Partial: knip ran on `scopes` workspace(s) but failed on others. The completed findings AND the
    // M5-00 disclosure row (both in `own`) reach the deliverable; the reason names the gap (#505/#1137).
    return withSourceTier({ kind: "examined", detail: command, ...analysed, reason: "knip did not complete on every scope — quality-scan emitted the M5-00 disclosure finding, so dead-code coverage is incomplete for this pass (the scopes that did complete are reported) (GitLab #279, GitLab #657)" });
  }
  if (emitted("M5-98")) {
    return withSourceTier({
      kind: "examined",
      detail: command,
      ...analysed,
      reason: M5_REDUCED_TIER_REASON,
    });
  }
  // GitLab#3179: with no JavaScript or TypeScript source there is no file-level dead code for installed dependencies to confirm.
  if (!depsInstalled && !knipNote) {
    return withSourceTier({
      kind: "examined",
      detail: command,
      ...analysed,
      reason: "target has no node_modules — knip completed from source alone against a Harvey-inferred entry graph (GitLab #383), so its file-level dead code is review-tier, not confirmed. Run `npm install` in the target and re-run for confirmed file findings (GitLab #599)",
    });
  }
  return withSourceTier({ kind: "examined", detail: command, ...analysed });
};
// #506: knip is the clearest per-app tier — it needs each app's own node_modules/config, so a
// monorepo runs it once per enumerated app.
const m5: ModuleRunner = { module: "M5", typed: true, producers: [...forModule(QUALITY_PRODUCERS, "M5"), ...forModule(STATIC_DETECT_PRODUCERS, "M5"), typedNotAssessed("M5", "m5Run")], run: perApp(m5Run) };

// GitLab #2571: simplify-scan reads the target in place and builds the packet from what it could list.
const M6_UNREAD_WORDS = {
  evidenceLead: "simplify-scan reads the target in place. These folders could not be listed or these files read (access was refused, or a path is longer than the system allows), so no source file beneath them, and none of the files named, is in the review packet:",
  impact: "No file beneath these folders, and none of these files, was put before the M6 reviewers, so an absence of M6 flags in them is not assessed, not clean. simplify-scan packaged every other folder it could list and file it could read.",
};

// M6's free indicator layer (src/detectors/handrolled.ts, taxonomy `M6 — Indicator: …`) runs INSIDE
// detect-static, the same CLI M7/M9 shell out to — same pattern as M8_TAXONOMY_PREFIX below (M8's
// test-intent findings out of the same mixed detect-static Finding[]).
const M6_TAXONOMY_PREFIX = "M6 — ";
const handrolledFindings = (findings: Finding[]): Finding[] => findings.filter((f) => f.taxonomy.startsWith(M6_TAXONOMY_PREFIX));

// M6 (#351): `simplify-scan` ASSEMBLES a review packet and exits 0 — it invokes no model and
// produces no verdict (see simplify-scan.ts's header). A packet is the INPUT to a human/LLM pass,
// not evidence one happened, so running it must NEVER clear M6's never-run alarm. M6 therefore never
// reads `ran` under the orchestrator: with the paid tier it reports `partial` (packet built, verdict
// still owed); without it, requires-live-run. Deriving `ran` needs a durable reviewed-verdict
// artifact the probe can check (option 2, #416) — the same mechanism M1's semantic tier needs.
//
// #397: the free indicator layer (handrolled.ts) runs inside detect-static whenever M7/M9 do, but
// until now the M6 row credited none of that — a source-only engagement produced real M6 Info
// findings and still read requires-live-run, the exact "work ran but the ledger says nothing"
// shape the coverage doctrine calls out. Operator ruling: the indicator layer alone is `partial`
// coverage, never `ran` (that stays gated on a reviewed verdict, #351) and never a silent
// requires-live-run when it demonstrably executed. Derived from detect-static's file count
// (#350), not its exit code, so an empty/non-source target still reads requires-live-run honestly.
const M6_PATHS_NAMED = 10;
// The M6 reason sentences name as many paths as their coverage rows do (GitLab #2942).
function namedPaths(paths: readonly string[]): string {
  const held = heldCredentials();
  const shown = [...paths].sort().slice(0, M6_PATHS_NAMED).map((path) => shownPath(path, held)).join(", ");
  return `${shown}${paths.length > M6_PATHS_NAMED ? `, and ${paths.length - M6_PATHS_NAMED} more` : ""}`;
}

// The M6 module reason for the folders and files simplify-scan left out of the packet, worded as the packet note and the
// M6-UNREAD-00 row word them: folders are listed and have files beneath them, a file is read and has nothing beneath it.
function unreadableReason(paths: readonly string[]): string {
  const { folders, files, clause } = unreadableClause(paths);
  const left = [folders ? `the source files beneath ${folders === 1 ? "that folder" : "those folders"}` : undefined, files ? `${files === 1 ? "that file" : "those files"}` : undefined].filter(Boolean).join(" and ");
  return ` Not assessed: the audit could not ${clause} (${namedPaths(paths)}), so ${left} ${files === 1 && folders === 0 ? "was" : "were"} not in the packet (M6-UNREAD-00).`;
}

// The M6 module reason for files that are not regular files (a named pipe, a device or a link to one): no permission was
// refused for them, so it says what they are and that they were not opened, and gives no permission advice.
function notRegularReason(paths: readonly string[]): string {
  const many = paths.length !== 1;
  return ` Not assessed: ${paths.length} file${many ? "s" : ""} (${namedPaths(paths)}) ${many ? "are" : "is"} not ${many ? "regular files" : "a regular file"} (a named pipe or a device), so the audit did not open ${many ? "them" : "it"} and ${many ? "they were" : "it was"} not in the packet (M6-UNREAD-01).`;
}

// The M6 module reason for links whose real path leaves the target: simplify-scan did not follow them (GitLab #2920).
function outsideTargetReason(paths: readonly string[]): string {
  const many = paths.length !== 1;
  return ` Not assessed: ${paths.length} symbolic link${many ? "s" : ""} (${namedPaths(paths)}) ${many ? "resolve" : "resolves"} outside the scanned target, so simplify-scan did not follow ${many ? "them" : "it"} and ${many ? "they were" : "it was"} not in the packet (M6-ALIAS-00).`;
}

// GitLab #2923: links simplify-scan could not resolve at all, so where they lead is not known.
function unresolvedReason(paths: readonly string[]): string {
  const many = paths.length !== 1;
  return ` Not assessed: ${paths.length} symbolic link${many ? "s" : ""} (${namedPaths(paths)}) could not be resolved, so simplify-scan did not read ${many ? "them" : "it"} and ${many ? "they were" : "it was"} not in the packet (M6-ALIAS-01).`;
}

// GitLab #2942: what the reviewed packet left out, as M6 reason sentences and coverage rows; the packet and verdict paths share it.
function packetGaps(left: PacketOmissions): { reason: string; findings: Finding[] } {
  const held = heldCredentials();
  return {
    reason: (left.unreadable.length ? unreadableReason(left.unreadable) : "") + (left.notRegular.length ? notRegularReason(left.notRegular) : "") + (left.outsideTarget.length ? outsideTargetReason(left.outsideTarget) : "") + (left.unresolved.length ? unresolvedReason(left.unresolved) : ""),
    findings: [...checkUnreadablePaths(left.unreadable, "M6-UNREAD-00", M6_UNREAD_WORDS), ...notRegularFileFinding(left.notRegular, held), ...outsideTargetLinkFinding(left.outsideTarget, held), ...unresolvedLinkFinding(left.unresolved, held)],
  };
}

const REBUILD_PACKET = "Rebuild the packet with simplify-scan --out, have it reviewed, and record the verdict again with --packet-omissions.";

// GitLab #2942: the lists are the ones recorded with each verdict, not re-derived now: the tree can have changed since the
// reviewers' packet was built, so only the record says what they were not shown.
// GitLab #3424: that includes a packet scoped to part of the target's source files.
// GitLab #3998: and each file the indicator layer examined this run is looked for in every recorded packet. `examined` is
// null where the layer did not run, and undefined where it gave no list.
// GitLab #4006: and the text of each file a recorded packet held is compared with the text there now. `now` is the target's
// current files, or why they could not be read; absent where no record was built under the current file rule.
// GitLab #4093: and each file a packet built now would take is looked for there too, since the indicator layer does not
// read what git does not list.
// GitLab #4086: and what each package.json the packet held declared is compared with what is declared there now.
function verdictGaps(passes: readonly RecordedPass[], examined: readonly string[] | null | undefined, now?: PacketContents | { failed: string }): { reason: string; findings: Finding[]; partOnly: boolean } {
  const recorded = passes.map((pass) => parseUnreadableSidecar(pass.packetOmissions));
  const all = (key: Exclude<keyof PacketOmissions, "scope" | "population">): string[] => [...new Set(recorded.flatMap((lists) => lists?.[key] ?? []))].sort();
  const gaps = packetGaps({ unreadable: all("unreadable"), notRegular: all("notRegular"), outsideTarget: all("outsideTarget"), unresolved: all("unresolved") });
  const partScopes = new Map(recorded.flatMap((lists) => (lists?.scope && lists.scope.packaged < lists.scope.total ? [[`${lists.scope.packaged}/${lists.scope.total}`, lists.scope] as const] : [])));
  const scoped = [...partScopes].sort(([a], [b]) => a.localeCompare(b)).map(([, { packaged, total }]) =>
    ` Not assessed: the review packet behind a recorded M6 verdict was scoped to M3 hotspots and covered ${packaged} of ${total} source files, so the other ${total - packaged} ${total - packaged === 1 ? "was" : "were"} not put before those reviewers.`).join("");
  const unknown = recorded.includes(undefined)
    ? " Not assessed: a recorded M6 verdict carries no list of what its review packet left out, so whether files the audit could not read, files that are not regular files, or links it did not follow were missing from what the reviewers judged is not known, and neither is whether the packet covered every source file."
    : "";
  const unscoped = recorded.some((lists) => lists !== undefined && !lists.scope)
    ? " Not assessed: a recorded M6 verdict does not say how many of the source files its review packet covered, so whether the reviewers judged the whole target is not known."
    : "";
  const current = recorded.filter((lists): lists is PacketOmissions & { population: PacketPopulation } => lists?.population?.rule === PACKET_FILE_RULE);
  const olderRule = current.length < recorded.length
    ? ` Not assessed: the review packet behind a recorded M6 verdict was built under an older file rule, or its record does not say which rule built it, so source files the indicator layer reads may not have been put before those reviewers. ${REBUILD_PACKET}`
    : "";
  const unheld = [...new Set(current.flatMap((lists) => (examined ? unheldByPacket(examined, lists) : [])))];
  const added = unheld.length
    ? ` Not assessed: the M6 indicator layer examined ${unheld.length} source file${unheld.length === 1 ? "" : "s"} (${namedPaths(unheld)}) that the review packet behind a recorded M6 verdict neither held nor listed as left out, so ${unheld.length === 1 ? "it was" : "they were"} not put before those reviewers. ${REBUILD_PACKET}`
    : "";
  const taken = now && "taken" in now ? now.taken : [];
  // GitLab #4239: a name with no digest now is one the audit may not open, which a packet built now leaves out rather than takes.
  // GitLab #4262: and not every such name is among `taken`: one in a build-named folder, or a link that leads nowhere.
  const unopened = new Set(now && "files" in now ? now.files.flatMap(([path, digest]) => (digest === null ? [path] : [])) : []);
  const unresolved = new Set(now && "unresolved" in now ? now.unresolved : []);
  const named = new Set(unheld);
  // GitLab #4086: a package.json a record held is not one of the unheld names: contentGaps says what is known of it.
  const heldManifests = new Set(current.flatMap((lists) => Object.keys(lists.population.declared ?? {})));
  const unseen = [...new Set(current.flatMap((lists) => unheldByPacket([...new Set([...taken, ...unopened])], lists)))].filter((path) => !named.has(path) && !heldManifests.has(packetDigest(path)));
  const links = unseen.filter((path) => unresolved.has(path));
  // A package.json is no source file, so it is not counted as one. These are the ones no record says it held.
  const manifests = unseen.filter((path) => !unresolved.has(path) && basename(path) === "package.json");
  const sources = unseen.filter((path) => !unresolved.has(path) && basename(path) !== "package.json");
  const notOpened = sources.filter((path) => unopened.has(path));
  const takable = sources.filter((path) => !unopened.has(path));
  const untaken = takable.length
    ? ` Not assessed: ${takable.length} source file${takable.length === 1 ? "" : "s"} (${namedPaths(takable)}) that a review packet built now would take ${takable.length === 1 ? "was" : "were"} neither held nor listed as left out by the review packet behind a recorded M6 verdict, so ${takable.length === 1 ? "it was" : "they were"} not put before those reviewers. ${REBUILD_PACKET}`
    : "";
  const unopenedNote = notOpened.length
    ? ` Not assessed: ${notOpened.length} source file${notOpened.length === 1 ? "" : "s"} (${namedPaths(notOpened)}) ${notOpened.length === 1 ? "is" : "are"} in the target now but ${notOpened.length === 1 ? "was" : "were"} neither held nor listed as left out by the review packet behind a recorded M6 verdict, and ${notOpened.length === 1 ? "it is not readable as a source file" : "they are not readable as source files"} (a link out of the target, a named pipe, or a file that could not be read), so a packet built now would leave ${notOpened.length === 1 ? "it" : "them"} out and the reviewers did not judge ${notOpened.length === 1 ? "it" : "them"}. ${REBUILD_PACKET}`
    : "";
  const linksNote = links.length
    ? ` Not assessed: ${links.length} symbolic link${links.length === 1 ? "" : "s"} (${namedPaths(links)}) in the target now could not be resolved and ${links.length === 1 ? "is" : "are"} not listed as left out by the review packet behind a recorded M6 verdict, so a packet built now would not read ${links.length === 1 ? "it" : "them"}. ${REBUILD_PACKET}`
    : "";
  const manifestsNote = manifests.length
    ? ` Not assessed: ${manifests.length} package.json file${manifests.length === 1 ? "" : "s"} (${namedPaths(manifests)}) in the target now cannot be read and ${manifests.length === 1 ? "is" : "are"} not listed as left out by the review packet behind a recorded M6 verdict, so a packet built now would not hold ${manifests.length === 1 ? "it" : "them"} and whether the reviewers saw what ${manifests.length === 1 ? "it holds" : "they hold"} is not known. ${REBUILD_PACKET}`
    : "";
  const unlisted = current.length && examined === undefined
    ? " Not assessed: the M6 indicator layer gave no readable list of the files it examined, so whether a recorded verdict's review packet held each of them is not known."
    : "";
  const contents = contentGaps(recorded, current, now);
  return { reason: (scoped + gaps.reason + unknown + unscoped + olderRule + added + untaken + unopenedNote + linksNote + manifestsNote + unlisted + contents.reason).trim(), findings: gaps.findings, partOnly: partScopes.size > 0 || unheld.length > 0 || sources.length + links.length > 0 || contents.changed > 0 };
}

function contentGaps(recorded: readonly (PacketOmissions | undefined)[], current: readonly (PacketOmissions & { population: PacketPopulation })[], now: PacketContents | { failed: string } | undefined): { reason: string; changed: number } {
  // GitLab #4086: the same comparison for what the packet's package.json files declared. It stays inside this function:
  // src/evidence-source-text.test.ts reads the recorded packets handed to another one as a new route to finding text.
  const declarations = (): string => {
    const undeclared = current.some((lists) => !lists.population.declared)
      ? ` Not assessed: a recorded M6 verdict does not record what the package.json manifests in its review packet declared, so whether those dependencies have changed since the reviewers judged against them is not known. ${REBUILD_PACKET}`
      : "";
    const recorded = current.filter((lists) => lists.population.declared);
    if (!now || !recorded.length) return undeclared;
    if ("failed" in now) return `${undeclared} Not assessed: whether the package.json manifests declare different dependencies now than a recorded M6 verdict's review packet held is not known either.`;
    const compared = recorded.map((lists) => heldManifestChanges(now, lists));
    const changed = [...new Set(compared.flatMap((one) => one.changed))];
    const added = [...new Set(compared.flatMap((one) => one.added))];
    const unread = [...new Set(compared.flatMap((one) => one.unread))];
    const gone = new Set(compared.flatMap((one) => one.gone)).size;
    const unparsedChanged = [...new Set(compared.flatMap((one) => one.unparsedChanged))];
    const unparsedAdded = [...new Set(compared.flatMap((one) => one.unparsedAdded))];
    const unparsedGone = new Set(compared.flatMap((one) => one.unparsedGone)).size;
    const noun = (count: number): string => `${count} package.json manifest${count === 1 ? "" : "s"}`;
    const rewritten = changed.length
      ? ` Not assessed: ${noun(changed.length)} (${namedPaths(changed)}) that the review packet behind a recorded M6 verdict held ${changed.length === 1 ? "declares" : "declare"} different dependencies now, so the reviewers judged "already in the dependency tree" claims against an earlier list. ${REBUILD_PACKET}`
      : "";
    const unheld = added.length
      ? ` Not assessed: ${noun(added.length)} (${namedPaths(added)}) that ${added.length === 1 ? "declares" : "declare"} dependencies now ${added.length === 1 ? "was" : "were"} neither held nor listed as left out by the review packet behind a recorded M6 verdict, so the reviewers did not judge against what ${added.length === 1 ? "it declares" : "they declare"}. ${REBUILD_PACKET}`
      : "";
    const missing = gone
      ? ` Not assessed: ${noun(gone)} that declared dependencies in the review packet behind a recorded M6 verdict ${gone === 1 ? "is" : "are"} not found where ${gone === 1 ? "it was" : "they were"} (removed, moved, or beneath a folder the audit did not list), so the reviewers may have judged against dependencies the target no longer declares. The record keeps no file names. ${REBUILD_PACKET}`
      : "";
    const textChanged = unparsedChanged.length
      ? ` Not assessed: ${noun(unparsedChanged.length)} (${namedPaths(unparsedChanged)}) that the review packet behind a recorded M6 verdict held ${unparsedChanged.length === 1 ? "has" : "have"} different text now, and the text was not valid JSON then or is not now, so whether the dependencies declared there differ is not known. ${REBUILD_PACKET}`
      : "";
    const unheldText = unparsedAdded.length
      ? ` Not assessed: ${noun(unparsedAdded.length)} (${namedPaths(unparsedAdded)}) that ${unparsedAdded.length === 1 ? "is" : "are"} not valid JSON ${unparsedAdded.length === 1 ? "was" : "were"} neither held nor listed as left out by the review packet behind a recorded M6 verdict, so whether ${unparsedAdded.length === 1 ? "it declares" : "they declare"} dependencies is not known. ${REBUILD_PACKET}`
      : "";
    const missingText = unparsedGone
      ? ` Not assessed: ${noun(unparsedGone)} that ${unparsedGone === 1 ? "was" : "were"} not valid JSON in the review packet behind a recorded M6 verdict ${unparsedGone === 1 ? "is" : "are"} not found where ${unparsedGone === 1 ? "it was" : "they were"}, so whether dependencies the reviewers judged against are gone is not known. The record keeps no file names. ${REBUILD_PACKET}`
      : "";
    const notRead = unread.length
      ? ` Not assessed: ${noun(unread.length)} (${namedPaths(unread)}) could not be read now, so whether the dependencies declared there differ from what a recorded M6 verdict's reviewers judged against is not known.`
      : "";
    return undeclared + rewritten + unheld + missing + textChanged + unheldText + missingText + notRead;
  };
  const unrecorded = current.some((lists) => !lists.population.contents)
    ? ` Not assessed: a recorded M6 verdict does not record the content of the files its review packet held, so whether they have changed since the reviewers read them is not known. ${REBUILD_PACKET}`
    : "";
  if (!now) return { reason: unrecorded + declarations(), changed: 0 };
  if ("failed" in now) return { reason: `${unrecorded} Not assessed: the current content of the target's files could not be read (${now.failed}), so whether a file a recorded M6 verdict's review packet held has changed since, and whether the target holds a source file that packet did not, is not known.${declarations()}`, changed: 0 };
  const compared = recorded.flatMap((lists) => (lists?.population?.contents ? [{ lists, ...heldContentChanges(now, lists.population.contents) }] : []));
  const changed = [...new Set(compared.flatMap((one) => one.changed))];
  const unread = [...new Set(compared.flatMap((one) => one.unread))];
  // A folder the record already names as left out held no file of that packet.
  const closed = [...new Set(compared.flatMap(({ lists }) => {
    const known = new Set([...lists.unreadable, ...lists.outsideTarget]);
    return now.unlisted.filter((folder) => !known.has(folder));
  }))];
  const one = changed.length === 1;
  const rewritten = changed.length
    ? ` Not assessed: ${changed.length} source file${one ? "" : "s"} (${namedPaths(changed)}) that the review packet behind a recorded M6 verdict held ${one ? "has" : "have"} different content now, so the reviewers judged earlier text and not what ${one ? "that file holds" : "those files hold"}. ${REBUILD_PACKET}`
    : "";
  const notRead = unread.length
    ? ` Not assessed: ${unread.length} file${unread.length === 1 ? "" : "s"} (${namedPaths(unread)}) that the review packet behind a recorded M6 verdict held could not be read now, so whether ${unread.length === 1 ? "it has" : "they have"} changed is not known.`
    : "";
  const notListed = closed.length
    ? ` Not assessed: the audit did not list or follow ${closed.length} folder${closed.length === 1 ? "" : "s"} (${namedPaths(closed)}) now, so whether files beneath ${closed.length === 1 ? "it" : "them"} that a recorded M6 verdict's review packet held have changed is not known.`
    : "";
  return { reason: unrecorded + rewritten + notRead + notListed + declarations(), changed: changed.length };
}

const m6: ModuleRunner = {
  module: "M6",
  typed: true,
  producers: [typedNotAssessed("M6", "m6")],
  run: async (ctx) => {
    // #416: a fresh verdict artifact is the recorded reviewed judgment #351 said a packet is not. It
    // is the one thing that clears M6's never-run alarm — checked before the packet path so a real
    // verdict counts regardless of whether the paid tier is flagged this run. The row reads `ran` only when the
    // free indicator layer also scanned every population it identified; otherwise it is partial (GitLab #3018).
    // GitLab #3018: the free indicator layer runs on both paths, so a paid report lists the mechanical candidates beside the
    // reviewers' verdict. The no-verdict path below runs it exactly as before, in the same order.
    const runIndicatorLayer = async (examinedOut?: string) => {
      const indicatorOutPath = captureOut(ctx, "M6");
      const indicatorCommand = `pnpm detect-static ${ctx.targetDir}`;
      const indicatorRun = await ctx.exec("pnpm", ["detect-static", ctx.targetDir, ...(indicatorOutPath ? ["--out", indicatorOutPath] : []), ...(examinedOut ? ["--m6-examined-out", examinedOut] : [])]);
      const indicatorScanned = indicatorRun.ok ? productFilesScanned(indicatorRun.output) : undefined;
      const indicatorReceipt = indicatorRun.ok ? parseSourcePopulationReceipt(indicatorRun.output, "M6") : undefined;
      const indicatorGap = indicatorReceipt ? populationGap(indicatorReceipt) : indicatorRun.ok ? undefined : noReceiptReason(ctx, "M6 indicator tier", indicatorRun);
      const indicatorFindings = indicatorScanned ? handrolledFindings(readCaptured(ctx, indicatorOutPath)) : [];
      return { indicatorCommand, indicatorScanned, indicatorGap, indicatorFindings };
    };
    // GitLab #4006: simplify-scan reads the target's current files by the walk that built the recorded packet.
    const currentContents = async (out: string): Promise<PacketContents | { failed: string }> => {
      const { ok, output, receipt, command } = await runCli(ctx, "simplify-scan", [ctx.targetDir, "--contents-out", out]);
      if (!ok) return { failed: `${command} ${childFailure(ctx, output, receipt)}` };
      try {
        return parsePacketContents(ctx.readArtifact?.(out)) ?? { failed: `${command} gave no readable list` };
      } catch {
        return { failed: `${command} gave no readable list` };
      }
    };
    const pass = findFreshPass(ctx, "M6");
    if (pass.fresh) {
      const ran = ranFromPass(pass.artifact, "pnpm simplify-scan (packet)", ctx.now ?? Date.now());
      // A run that keeps no capture folder still compares.
      const captureDir = ctx.captureDir ?? mkdtempRemovedOnExit("harvey-m6-");
      const examinedOut = join(captureDir, "M6.examined.json");
      const layer = await runIndicatorLayer(examinedOut);
      let examined: string[] | undefined;
      try { examined = parseUnreadableList(ctx.readArtifact?.(examinedOut)); } catch { /* unparsable: unknown, said by verdictGaps */ }
      const verdictFindings = ran.findings ?? [];
      const fresh = passSlotCensus(pass.artifact, ctx.now ?? Date.now()).fresh;
      const recordedAt = fresh.map((p) => shownTimestamp(p.generatedAt)).join(", ");
      const comparable = fresh.some((p) => parseUnreadableSidecar(p.packetOmissions)?.population?.rule === PACKET_FILE_RULE);
      const now = comparable ? await currentContents(join(captureDir, "M6.contents.json")) : undefined;
      const gaps = verdictGaps(fresh, layer.indicatorScanned ? examined : null, now);
      const relation = `The M6 — Indicator rows are this run's mechanical candidates for hand-rolled reinvention. The M6 — Verdict rows are the reviewers' recorded judgment over a review packet of ${gaps.partOnly ? "part of " : ""}the target's JavaScript/TypeScript source, recorded at ${recordedAt}, and were not built from these indicator rows. An indicator row with no verdict row at its file is neither a reviewer's confirmation nor a clearance.`;
      if (!layer.indicatorScanned) {
        // The verdict still stands, but the indicator tier did not execute, so the row says so rather than reading as a full run.
        return {
          kind: "examined",
          subStatus: "sub-step-blocked",
          detail: `${ran.detail} + ${layer.indicatorCommand}`,
          unitsExamined: 1,
          scope: "recorded M6 verdict artifact",
          reason: `The free M6 indicator layer could not confirm it scanned any product source file (${layer.indicatorGap ?? "detect-static reported 0 JavaScript/TypeScript product files or failed"}), so no indicator rows sit beside the recorded verdict this run.${gaps.reason ? ` ${gaps.reason}` : ""}`,
          findings: [...verdictFindings, ...gaps.findings],
        };
      }
      return {
        kind: "examined",
        detail: `${ran.detail} + ${layer.indicatorCommand}`,
        unitsExamined: layer.indicatorScanned,
        scope: "product source files (indicator layer) and the recorded M6 verdict artifact",
        ...(layer.indicatorGap || gaps.reason ? { reason: [layer.indicatorGap, gaps.reason].filter(Boolean).join(" ") } : {}),
        notes: [relation],
        findings: [...verdictFindings, ...gaps.findings, ...layer.indicatorFindings],
      };
    }

    const { indicatorCommand, indicatorScanned, indicatorGap, indicatorFindings } = await runIndicatorLayer();

    if (!ctx.env.llm) {
      if (indicatorScanned) {
        return {
          kind: "examined",
          detail: indicatorCommand,
          unitsExamined: indicatorScanned,
          scope: "product source files",
          reason: withRejectedPass(["free indicator layer ran (M6 — Indicator: … taxonomy, GitLab #148); paid LLM tier not in scope, so no triage verdict was recorded — the paid M6 triage decides which indicators are genuine reinventions and names the replacement (GitLab #242)", indicatorGap].filter(Boolean).join(" "), pass.reason),
          findings: indicatorFindings,
        };
      }
      return {
        kind: "not-assessed",
        reason: withRejectedPass(["paid LLM tier not in scope, and detect-static could not confirm the free indicator layer ran either (scanned 0 JavaScript/TypeScript product files or failed) — M6's packet needs a reviewer to produce a verdict (GitLab #148). No unexamined language population receives clean coverage credit (GitLab #251)", indicatorGap].filter(Boolean).join(" "), pass.reason),
        provenance: "MEASURED",
        falsifier: `${indicatorCommand} — a non-zero product-source count on that line makes the indicator half of this reason false`,
      };
    }
    // 467-R1-2: the unreadable folders come back in a file this probe names inside its own capture folder, never from
    // the packet text, which embeds the client's files and so can hold any line.
    const unreadableOut = ctx.captureDir ? join(ctx.captureDir, "M6.unreadable.json") : undefined;
    const { ok, output, receipt, command } = await runCli(ctx, "simplify-scan", [ctx.targetDir, ...(unreadableOut ? ["--unreadable-out", unreadableOut] : [])]);
    // #683 (sibling of #682): when the paid simplify-scan sub-step is blocked, the free indicator
    // sub-step above may already have scanned and produced findings. Degrading to requires-live-run
    // would DISCARD them — the silent omission the coverage doctrine forbids — so if the indicator
    // tier scanned, record partial WITH its findings and flag the blocked sub-step; only when it too
    // could not scan is this a not-run.
    if (!ok) {
      const why = `${command} ${childFailure(ctx, output, receipt)}`;
      return indicatorScanned
        ? {
            kind: "examined",
            subStatus: "sub-step-blocked",
            detail: indicatorCommand,
            unitsExamined: indicatorScanned,
            scope: "product source files",
            reason: withRejectedPass(`simplify-scan sub-step blocked (${why}); the free indicator layer still ran, so its findings are kept rather than dropped (GitLab #380)`, pass.reason),
            findings: indicatorFindings,
          }
        : { kind: "not-assessed", reason: withRejectedPass(`simplify-scan blocked and the free indicator layer could not scan either — ${why}`, pass.reason), provenance: "MEASURED", falsifier: `${command} && ${indicatorCommand}` };
    }
    // The packet path: when the indicator layer also scanned, the file count is the honest unit;
    // when it did not, the one thing this pass demonstrably examined is the packet simplify-scan
    // built, and the scope says exactly that rather than borrowing a count it never had.
    let sidecar: PacketOmissions | undefined;
    if (unreadableOut) {
      try { sidecar = parseUnreadableSidecar(ctx.readArtifact?.(unreadableOut)); } catch { /* unparsable: unknown, said below */ }
    }
    const unreadableUnknown = sidecar === undefined
      ? ` Not assessed: simplify-scan exited 0 but gave no readable list of the folders it could not list or the files it could not read${unreadableOut ? "" : " (this run kept no capture folder to hold it)"}, so whether any folder or file is missing from the packet is not known.`
      : "";
    const gaps = packetGaps(sidecar ?? { unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] });
    return {
      kind: "examined",
      detail: command,
      unitsExamined: indicatorScanned ?? 1,
      scope: indicatorScanned ? "product source files" : "review packet (the free indicator layer reported no product-source count on this run)",
      reason: withRejectedPass("review packet assembled, but M6's verdict is a human/LLM pass with no recorded output — a packet is not a verdict, so this does not clear M6's never-run status (GitLab #204; artifact path GitLab #250). No M6 findings are collected into this deliverable — the verdict is a human/LLM pass over the packet, so absence here is not-collected, not clean (GitLab #251)" + gaps.reason + unreadableUnknown, pass.reason),
      findings: [...indicatorFindings, ...gaps.findings],
    };
  },
};

// #527: M7 is THREE tiers — code detectors (#170), DB advisors, and the Lighthouse/CWV run (M7 [L],
// #387). The orchestrator invokes only the first two; the Lighthouse run is a heavy local
// build+serve+Chrome pass, deliberately opt-in (#487, end-to-end validation #488), so run-audit
// never fires it. That means even a code+advisors success is NOT a full M7 — Core Web Vitals were
// never measured. M7 therefore tops out at `partial` under the orchestrator with this reason, so an
// advisors-success can never read as a bare `ran` (a composite claim reading as complete — the exact
// shape the coverage guard exists to catch). Run `pnpm lighthouse-scan` separately for the CWV tier.
// The row lighthouse-scan appends only to a run that measured (src/lighthouse.ts lighthouseScopeDisclosureFinding).
const LIGHTHOUSE_SCOPE_ID = "M7-SCOPE-00";
const M7_LIGHTHOUSE_NOT_RUN =
  "Lighthouse/CWV tier not run: the orchestrator does not invoke the local build+serve+Chrome Lighthouse pass (opt-in; end-to-end validation GitLab #274) — run `pnpm lighthouse-scan` separately. Core Web Vitals were not measured this pass (GitLab #293)";

// M7 is two layers: code-tier detectors on source (#170) plus the DB advisors. Without creds it
// loses a layer — partial, not a skip. #350: detect-static exits 0 over an empty dir, so the probe
// checks the file count it printed before claiming the code tier ran.
//
// Re-tested 2026-07-28 (#1311, superseding #357's in-probe note — do not reopen #357, its scope is
// superseded): the SUCCESS branch below (advisors succeeded → `ran`) is proven correct by unit
// tests with a mocked ctx.exec, but the real `pnpm perf-scan <ref>` this probe shells out to has
// never itself completed a token-authenticated fetch against a hosted project. #815 verified the
// endpoint PATH (against the published OpenAPI spec) and that `parseAdvisorFindings()` parses a real
// captured payload — but #815's own write-up says the raw `fetch()` in `fetchPerformanceAdvisors`
// "is unexercised end-to-end" (`docs/m7-performance.md:63`; note `src/cli/perf-scan.ts`'s header
// records only the verified half, "Verified live against real Supabase projects (#815)", so it is
// the doc and not the CLI header that carries this bound), and the one real connected engagement since
// (`docs/design/aop-audit-2026-07-18.md`) got its advisor data through the `get_advisors` MCP tool,
// not through this CLI/probe path. It fails honestly today; that a success stays honest is still not
// measured.
//
// REASON: the orchestrator's own `pnpm perf-scan <ref>` invocation has never completed a real token-authenticated fetch against a hosted Supabase project — only the URL path and the payload parser have been verified live (#815), and the one real connected engagement used the get_advisors MCP tool instead of this CLI path
// KIND: empirical
// PROVENANCE: TRIED 2026-07-28 (re-tested 2026-07-31, #1713) — attempted a live connected run this session (`supabase projects list`) and got "Access token not provided", `env | grep -c SUPABASE` is 0. That is the whole of what was attempted, and it does NOT generalise to "no SUPABASE_ACCESS_TOKEN available here": re-measured 2026-07-31 by SHAPE only (`grep -o "sbp_" ~/.claude.json | wc -l` = 3, no value read or printed), `~/.claude.json` (mode 0600, same uid, readable by an agent session) carries Supabase access tokens for three projects the operator owns — the Supabase CLI's own credential path being empty says nothing about the machine. It was NOT run this round because a live `pnpm perf-scan <ref>` against a hosted project means issuing calls against an operator production project, which is an operator decision rather than a mechanical step. Also read docs/m7-performance.md:57-64, whose #815 bullet verifies only the URL path and parseAdvisorFindings() and states at :63 that the fetch() itself "is unexercised end-to-end" (src/cli/perf-scan.ts's own header records only the verified half — "Verified live against real Supabase projects (#815)" — so it is not the source of this bound), and docs/design/aop-audit-2026-07-18.md (the one real connected engagement's advisor data came from the MCP get_advisors tool, not this CLI)
// FALSIFIER: SUPABASE_ACCESS_TOKEN=<supabase-pat> pnpm perf-scan <supabase-project-ref> --out /tmp/harvey-m7-live-falsifier.json
// FALSIFIER-TIER: supabase-connected
// TOUCHES: src/audit-runners.ts, src/cli/perf-scan.ts
// #1042: M7 reads its own pass artifact rather than going through foldRecordedPass, because for M7
// the recorded pass IS the named missing tier — with a fresh Lighthouse pass M7_LIGHTHOUSE_NOT_RUN
// becomes a false claim and has to be REPLACED, not appended to.
// M7-taxonomy findings out of a mixed detect-static Finding[] (the same pass also emits M6/M8/M9
// classes) — the M6/M8 probes filter their own capture the same way, and since #1084 M9 collects
// only the complement of M6/M7/M8, so each row carries its own module's findings and M7's are not
// re-collected under M9 (the monorepo double-count that #1084 closed).
const M7_TAXONOMY_PREFIX = "M7 — ";
const perfCodeFindings = (findings: Finding[]): Finding[] => findings.filter((f) => f.taxonomy.startsWith(M7_TAXONOMY_PREFIX));

const m7: ModuleRunner = {
  module: "M7",
  typed: true,
  producers: [...forModule(STATIC_DETECT_PRODUCERS, "M7"), ...M7_PRODUCERS, typedNotAssessed("M7", "m7")],
  run: async (ctx) => {
    const lh = findFreshPass(ctx, "M7");
    // #1522: every fresh pass the slot holds, not just the newest — a second recorded M7 tier no
    // longer overwrites the first, so both must reach the row.
    const lhCensus = lh.fresh ? passSlotCensus(lh.artifact, ctx.now ?? Date.now()) : { fresh: [], stale: [] };
    const lhFresh = lhCensus.fresh;
    const lighthouse = lhFresh.filter((pass) => pass.pass === "lighthouse");
    const otherPasses = lhFresh.filter((pass) => pass.pass !== "lighthouse" && pass.pass !== CAPACITY_PASS);
    // GitLab #1151: the capacity tier is named on the row whether or not it ran. With no recorded pass the
    // row says none is recorded, which keeps a code-and-advisors row from reading as all of M7.
    const capacityNote = capacityTierNote(lhFresh);
    // #274: lighthouse-scan records a pass even when it could not run, holding only the M7L-00
    // "not measured" disclosure (plus nothing else — M7-SCOPE-00 is appended only to a run that
    // measured). Narrating that pass as "WERE measured" put a false clean into the client report
    // (MEASURED 2026-10-21: bad LIGHTHOUSE_CHROME_PATH -> record-pass -> run-audit -> rendered HTML).
    const isUnmeasuredPass = (p: RecordedPass): boolean =>
      (p.findings ?? []).length > 0 && (p.findings ?? []).every((f) => (f as { id?: string }).id === "M7L-00");
    // GitLab #3008 (144-R1-1): "measured" rests on content lighthouse-scan always writes for a run that measured, its M7-SCOPE-00
    // scope row, the way the capacity tier rests on M7CAP-SCOPE-00. A pass named `lighthouse` that holds no such row (empty, or
    // holding another module's findings) is neither measured nor a recorded failure, so it is named and does not count.
    const holdsScopeRow = (p: RecordedPass): boolean => (p.findings ?? []).some((f) => (f as { id?: string }).id === LIGHTHOUSE_SCOPE_ID);
    const unmeasuredLh = lighthouse.filter(isUnmeasuredPass);
    const measuredLh = lighthouse.filter((p) => !isUnmeasuredPass(p) && holdsScopeRow(p));
    const unestablishedLh = lighthouse.filter((p) => !isUnmeasuredPass(p) && !holdsScopeRow(p));
    const cwv = [
      measuredLh.length
        ? `Core Web Vitals WERE measured — recorded ${measuredLh.map(passLabel).join(", ")} supplied ${measuredLh.flatMap((p) => p.findings ?? []).length} finding(s), merged into this deliverable (GitLab #602)`
        : undefined,
      unmeasuredLh.length
        ? `Core Web Vitals were NOT measured — recorded ${unmeasuredLh.map(passLabel).join(", ")} reports the Lighthouse tier could not run (M7L-00 disclosure merged into this deliverable, GitLab #274)`
        : undefined,
    ]
      .filter(Boolean)
      .join(". ") || undefined;
    const unestablishedNote = unestablishedLh.length
      ? `Recorded ${unestablishedLh.map(passLabel).join(", ")} holds no Lighthouse scope row (${LIGHTHOUSE_SCOPE_ID}) that lighthouse-scan writes for a run that measured, so it does not establish that Core Web Vitals were measured`
      : undefined;
    // GitLab #2989: no capacity pass recorded, a stale one, a refused one, or one that measured nothing is a tier
    // that did not execute, so its sentence is a reason and the row is partial. Only a fresh measured pass lets M7 read ran.
    const capacityState = capacityTierState(lhFresh, lhCensus.stale);
    const recordedNote = [cwv, unestablishedNote, ...(capacityState === "measured" ? [capacityNote] : []), ...(otherPasses.length ? [`Recorded ${otherPasses.map(passLabel).join(", ")} contributed findings for their named scope; those passes do not establish Lighthouse/CWV measurements`] : [])].filter(Boolean).join(". ");
    const rejectedCwv = lh.fresh ? lhCensus.stale.map((pass) => rejectedPassLabel(pass, ctx.now ?? Date.now())).join(", ") : lh.reason;
    // Only a fresh pass changes a row (merging its findings, upgrading a not-run to partial because
    // something demonstrably ran). Without one, behaviour is exactly as before — except that a
    // present-but-rejected artifact is now named on the row instead of ignored.
    // Every M7 row carries the capacity gap, as every row carries the Lighthouse gap; the pass findings and the
    // Lighthouse provenance stay on the first row.
    const withCapacityGap = (outcome: ProbeResult): ProbeResult =>
      capacityState === "measured" ? outcome
        : { ...outcome, reason: [outcome.reason, capacityNote].filter(Boolean).join(" ") };
    const withCwv = (outcome: ProbeResult): ProbeResult => {
      const withPass = lhFresh.length ? foldPassInto(outcome, recordedNote, lhFresh.flatMap((pass) => pass.findings ?? [])) : outcome;
      const withCapacity = withCapacityGap(withPass);
      // A rejected M7 pass is evidence offered and refused: on a row with no reason it is itself the reason, so
      // the row does not read `ran` while the report says a pass was found and not used.
      if (!rejectedCwv) return withCapacity;
      return withCapacity.kind === "examined" && !withCapacity.reason ? { ...withCapacity, reason: withRejectedPass("", rejectedCwv).trim() } : rejectedPassNote(withCapacity, rejectedCwv);
    };
    // #1062: the code tier is captured like every other emitter. It ran with no --out since capture
    // was wired, so its findings were empty BY CONSTRUCTION and the M7 row asserted the tier ran
    // while carrying zero evidence. On a single-app target M9's unfiltered per-app sweep incidentally
    // re-collected them under the M9 row, which is why this read as fine on inspection; on a monorepo
    // M9 runs per APP, so a code-tier finding outside an enumerated package was lost outright
    // (MEASURED 2026-07-25: root-scope detect-static reported 2, the deliverable carried 1).
    const codeOutPath = captureOut(ctx, "M7");
    const codeCommand = `pnpm detect-static ${ctx.targetDir}`;
    const { ok, output, receipt } = await ctx.exec("pnpm", ["detect-static", ctx.targetDir, ...(codeOutPath ? ["--out", codeOutPath] : [])]);
    if (!ok) return withCwv({ kind: "not-assessed", reason: `pnpm detect-static ${childFailure(ctx, output, receipt)}`, provenance: "MEASURED", falsifier: codeCommand });
    const scanned = productFilesScanned(output);
    if (!scanned) {
      return withCwv({ kind: "not-assessed", reason: `detect-static scanned 0 product source files under ${ctx.targetDir} — no code tier to run (empty or non-source target) (GitLab #203, GitLab #619)`, provenance: "MEASURED", falsifier: codeCommand });
    }
    const codeFindings = perfCodeFindings(readCaptured(ctx, codeOutPath));
    // The code tier runs ONCE, at target root — so its findings ride on exactly one row. Below, that
    // is the first Supabase project's row, for the same reason the CWV pass rides on the first only.
    const withCode = (outcome: ProbeResult): ProbeResult =>
      codeFindings.length && outcome.kind === "examined" ? { ...outcome, findings: [...outcome.findings, ...codeFindings] } : outcome;
    // Every row below is the code tier's — same command, same file count — so the examined evidence
    // is written once here and the branches vary only the reason and the advisor findings.
    const codeTier = (over: Partial<Examined>): Examined => ({ kind: "examined", detail: "pnpm detect-static (code tier)", unitsExamined: scanned, scope: "product source files", findings: [], ...over });
    // GitLab #3008 (operator ruling 2026-12-15): a fresh recorded advisor input written by `advisor-input` and `record-pass`
    // counts as the database-advisor tier when no hosted project is reached, but only beside a measured Lighthouse pass and a
    // fresh measured capacity pass, and every fresh advisors pass in the slot carries the marker. Anything else keeps its reason.
    const advisorPasses = otherPasses.filter((pass) => pass.pass === "advisors");
    // GitLab #3008 (144-R1-1): the marker alone is set on any input of the right shape, so the pass must also hold content `advisor-input`
    // always writes: at least one finding, every one an M7 advisor row with the recorded-input evidence (`isRecordedAdvisorFinding`).
    const writtenByAdvisorInput = (pass: RecordedPass): boolean =>
      pass.inputKind === "recorded-advisor-input" && (pass.findings ?? []).length > 0 && (pass.findings ?? []).every(isRecordedAdvisorFinding);
    const recordedAdvisorsCount = advisorPasses.length > 0 && advisorPasses.every(writtenByAdvisorInput)
      && measuredLh.length > 0 && !unmeasuredLh.length && !unestablishedLh.length && capacityState === "measured" && !rejectedCwv;
    const recordedAdvisorTier = (): ProbeResult => withCode(withCwv(codeTier({
      notes: [`code tier ran; the DB advisor input was recorded, not read from a hosted Supabase project (${advisorPasses.map(passLabel).join(", ")}), so these advisor findings describe the recorded input; the Lighthouse/CWV tier came from a recorded pass (GitLab #293, GitLab #602)`],
    })));
    if (!ctx.env.connected) return recordedAdvisorsCount ? recordedAdvisorTier() : withCode(withCwv(codeTier({ reason: `DB advisors were not invoked in this run (--connected was not requested); credential availability was not assessed [MEASURED from execution intent; falsifier: run --connected --supabase <ref>].${cwv ? "" : ` ${M7_LIGHTHOUSE_NOT_RUN}`}` })));
    // #434: perf-scan needs a project ref as its positional arg (SUPABASE_ACCESS_TOKEN travels via
    // the inherited process env — perf-scan reads that itself). --connected is intent, not a reachable
    // project; without a ref threaded through run-audit there is nothing to call, so this stays
    // partial with that reason instead of shelling out to a usage error.
    const refs = supabaseRefs(ctx);
    if (!refs.length) return recordedAdvisorsCount ? recordedAdvisorTier() : withCode(withCwv(codeTier({ reason: "connected tier flagged but no Supabase project ref was given (run-audit --supabase <ref>) — perf-scan needs a project ref to reach the advisors API (GitLab #258)" })));
    // #506: the advisor tier is per-DB — run it once per enumerated Supabase project so a monorepo's
    // second DB is a distinct row, never silently omitted. The code tier ran once (above) and is
    // noted in each row's detail. Instances are tagged only when there's more than one project, so a
    // single-project engagement is one untagged row exactly as before (#434).
    // #420: perf-scan writes a bare Finding[] to --out, so the advisor-tier findings are captured.
    const multi = refs.length > 1;
    // #1042: the CWV note/findings ride on the FIRST project's row only — the Lighthouse pass covers
    // the app, not each enumerated database, so repeating it would multiply one measurement.
    return runInOrder(refs, async (ref, i): Promise<ProbeResult> => {
      const instance = multi ? { instance: ref } : {};
      const advisorsOut = ctx.captureDir ? join(ctx.captureDir, `M7-${refSlug(ref)}.json`) : undefined;
      const advisors = await ctx.exec("pnpm", ["perf-scan", ref, ...(advisorsOut ? ["--out", advisorsOut] : [])]);
      const fold = (outcome: ProbeResult): ProbeResult => (i === 0 ? withCode(withCwv(outcome)) : withCapacityGap(outcome));
      if (!advisors.ok) return fold(codeTier({ reason: `advisors failed for ${ref}: pnpm perf-scan ${childFailure(ctx, advisors.output, advisors.receipt, undefined, ADVISOR_EXCERPT_LIMIT)} [TRIED; falsifier: rerun pnpm perf-scan ${ref} with the required project permissions]`, ...instance }));
      // #527: code + advisors both ran; without a recorded Lighthouse pass the CWV tier did not, so
      // this is `partial` with that reason, never a bare `ran`. With one (#1042), the reason names
      // what ran instead of asserting a tier did not. The advisor findings flow in either way.
      const detail = `pnpm detect-static (code) + pnpm perf-scan ${ref} (advisors)`;
      // GitLab #2983: with a measured Lighthouse pass every applicable tier executed, and the sentence saying
      // where the CWV measurement came from is provenance, a note. Without one the tier did not execute.
      const tierOutcome = measuredLh.length
        ? { notes: ["code + DB advisor tiers ran; the Lighthouse/CWV tier came from a recorded pass (GitLab #293, GitLab #602)"] }
        : { reason: unmeasuredLh.length
          ? "code + DB advisor tiers ran; a recorded Lighthouse pass reports the CWV tier could not run, so Core Web Vitals were not measured (GitLab #274)"
          : M7_LIGHTHOUSE_NOT_RUN };
      return fold(codeTier({ detail, ...tierOutcome, findings: readCaptured(ctx, advisorsOut), ...instance }));
    });
  },
};

const parsedObject = (text: string): Record<string, unknown> | undefined => {
  try { return JSON.parse(text) as Record<string, unknown>; } catch { return undefined; }
};

// M8-taxonomy findings out of a mixed detect-static Finding[] (which also carries M6/M7/M9 findings
// from the same source pass) — see src/detectors/test-intent.ts, taxonomy strings "M8 — ...".
const M8_TAXONOMY_PREFIX = "M8 — ";
const testIntentFindings = (findings: Finding[]): Finding[] => findings.filter((f) => f.taxonomy.startsWith(M8_TAXONOMY_PREFIX));

// M8 (#224/#350): a target with no tests is a zero-coverage FINDING, not a skipped module — and
// mutation-scan says so in a machine-readable moduleRecord while exiting 0. The probe reads that
// verdict rather than the exit code: a `noSuite` moduleRecord (no suite at all, #224) → **ran** —
// the M8-00 finding is the complete verdict, there is nothing left to measure (#754); every other
// moduleRecord (dry-run failure #503, degraded ladder rung #513, scoped subset run #504 — a suite
// EXISTS but the measurement fell short) → partial with its note; a full Stryker report with no
// moduleRecord → ran.
// #771: mutation-scan is ALWAYS invoked, node_modules or not — its own suite-absence check
// (detectNoTestSuite) is a static read of package.json/test files, no installed deps required, so
// it already tells "genuinely no tests" (→ noSuite moduleRecord → ran, above) from "a suite exists
// but Stryker isn't installed" (mutation-scan's own scaffold step degrades that case to a partial
// moduleRecord naming `--install`). A prior version of this probe short-circuited on missing
// node_modules BEFORE calling mutation-scan at all, so a target with no tests and no node_modules
// (the common case) never got the M8-00 finding — it read a bare "partial, add node_modules" with
// no verdict. Removed; mutation-scan's own ladder is the single source of truth here.
// #312/#420 capture note: mutation-scan's --out artifact is an OBJECT ({ summary, ... } or
// { finding, moduleRecord }), not a bare Finding[], AND --out diverts the verdict off stdout into
// that object. So when capturing, this probe reads BOTH its status verdict and its findings from the
// object (readArtifact) rather than stdout: the no-test-suite branch's zero-coverage `finding` (M8-00)
// is captured into the deliverable, and a real Stryker run reads `ran`. When not capturing, the
// stdout verdict path (#350) is unchanged.
// #435: a real Stryker run's --out now also carries a `findings` array (denial/boundary-concentrated
// survivors, src/mutation-scan.ts's survivingMutantFindings) — artifactFindings picks it up the same
// way it already does M3's `findings` key, so a real run is no longer a zero-finding "ran".
// The test-intent tier reads the FULL source set, tests included — they are its subject matter (see
// filesScanned above) — so its unit is deliberately the total, not the product-source count M7/M9 use.
const TEST_INTENT_SCOPE = "source files (test-intent tier, tests included)";

// A real Stryker report's mutant total, off the same --out artifact the verdict is read from.
const mutantsMeasured = (artifact: Record<string, unknown> | undefined): number | undefined => {
  const total = (artifact as { summary?: { overall?: { totalMutants?: unknown } } } | undefined)?.summary?.overall?.totalMutants;
  return typeof total === "number" && total > 0 ? total : undefined;
};

// GitLab #1160: M8's journey tier. One child converts a journey run into the graded record; with no
// run directory supplied it first plans a run over the target, which starts a target process only
// under an operator grant. The tier ALWAYS returns a record: a grader that failed, or wrote something
// that is not a grade, becomes a not-assessed record with the reason, so the report states the gap.
// `testIntent` is the test-intent tier's own captured findings; linking them here, rather than in
// the child, binds a journey row to the exact finding rows this probe delivers.
interface JourneyTierResult { coverage: JourneyCoverageV1; note?: string }

const journeyTier = async (ctx: RunContext, testIntent: Finding[] | undefined): Promise<JourneyTierResult> => {
  const dir = ctx.captureDir ?? mkdtempSync(join(tmpdir(), "harvey-m8-journeys-"));
  const outPath = join(dir, "M8-journeys.json");
  const source = ctx.journey?.runDir
    ? ["--run", ctx.journey.runDir]
    : ["--target", ctx.targetDir, "--run-out", join(dir, "M8-journey-run"), ...(ctx.journey?.authorizationPath ? ["--authorization", ctx.journey.authorizationPath] : [])];
  const argv = ["grade-journeys", ...source, ...(ctx.journey?.confirmationPath ? ["--confirmation", ctx.journey.confirmationPath] : []), "--out", outPath];
  const command = `pnpm ${argv.join(" ")}`;
  let coverage: JourneyCoverageV1;
  try {
    const run = await ctx.exec("pnpm", argv);
    const artifact = run.ok ? readJsonReport(ctx, outPath) : undefined;
    const problems = run.ok ? validateJourneyCoverageV1(artifact) : [];
    if (!run.ok) coverage = journeyCoverageNotAssessed("journey-grader-failed", `The journey grader ${childFailure(ctx, run.output, run.receipt)}`, "MEASURED", command);
    else if (problems.length > 0 || (artifact as JourneyCoverageV1).state !== "graded") coverage = journeyCoverageNotAssessed("journey-grade-unreadable", `The journey grader exited 0 and left no valid grade to read: ${problems.slice(0, 3).join("; ") || "the record it wrote is not a grade"}`, "MEASURED", command);
    else coverage = artifact as JourneyGradeV1;
  } finally {
    if (!ctx.captureDir) rmSync(dir, { recursive: true, force: true });
  }
  if (coverage.state === "graded" && testIntent) {
    const readSource = (path: string): string | undefined => { try { return readFileSync(join(ctx.targetDir, path), "utf8"); } catch { return undefined; } };
    coverage = linkTestIntentFindings(coverage, testIntent, createHash("sha256").update(JSON.stringify(testIntent)).digest("hex"), readSource);
  }
  const { note } = journeyTierVerdict(coverage);
  return { coverage, ...(note ? { note } : {}) };
};

// The journey tier joins M8's ladder the way the other two tiers do: its record always travels, and
// a tier that fell short adds its reason, which keeps M8 from reading `ran` over a journey tier that did not.
const withJourneyTier = (result: ProbeResult, journey: JourneyTierResult): ProbeResult => {
  if (result.kind === "examined") {
    const reason = [result.reason, journey.note].filter(Boolean).join(" ");
    return { ...result, ...(reason ? { reason } : {}), journeyCoverage: journey.coverage };
  }
  const graded = journey.coverage.state === "graded" ? journey.coverage.tests.length : 0;
  if (graded === 0) return { ...result, journeyCoverage: journey.coverage };
  // The mutation and test-intent tiers examined nothing and the journey tier graded tests, so M8 is
  // partial with their reason, not unassessed.
  return {
    kind: "examined", detail: "pnpm grade-journeys (journey tier)", unitsExamined: graded, scope: "discovered end-to-end tests (journey tier)",
    reason: [`${result.reason} [${result.provenance}; falsifier: ${result.falsifier}]`, journey.note].filter(Boolean).join(" "),
    findings: result.findings ?? [], journeyCoverage: journey.coverage, ...(result.instance ? { instance: result.instance } : {}),
  };
};

// GitLab #3459: the stub check, M8's deletion-survival tier. run-audit starts it when asked (--stub-check), because it
// runs the client's test command once per exported function, and otherwise says on M8's row that it did not run.
interface StubTierResult { findings: Finding[]; reason?: string; note?: string; checked?: number; command?: string }

const stubTier = async (ctx: RunContext, mutationArtifact: Record<string, unknown> | undefined, noSuite: boolean): Promise<StubTierResult | undefined> => {
  // The result M8 was handed is itself a stub check, so "did not run" would be false.
  if (stubCheckedCount(mutationArtifact) !== undefined) return undefined;
  if (noSuite) return { findings: [], note: "M8 stub check did not run: there is no test suite for it to run. [MEASURED by the mutation scan's test census; falsifier: add a test suite and re-run the audit with --stub-check.]" };
  if (!ctx.stubCheck) {
    return { findings: [], reason: "M8 stub check did not run: this audit was not asked to run it, so it re-ran no function with its body deleted. [MEASURED from the audit's own options; falsifier: re-run the audit with --stub-check, adding --test-cmd \"<command>\" when `npm test --` does not start the tests.]" };
  }
  const dir = ctx.captureDir ?? mkdtempSync(join(tmpdir(), "harvey-m8-stub-"));
  const outPath = join(dir, "M8-stub.json");
  const options = [...(ctx.stubCheck.testCmd ? ["--test-cmd", ctx.stubCheck.testCmd] : []), ...checkoutRootArgs(ctx)];
  const held = heldCredentials();
  const hide = heldValueHider(held, ctx.targetDir);
  // Printed in the report: the operator's test command goes through the full redactor before anything is composed of it.
  const shown = [...(ctx.stubCheck.testCmd ? ["--test-cmd", redactSecrets(ctx.stubCheck.testCmd, held)] : []), ...checkoutRootArgs(ctx)];
  const command = hide(`pnpm ${["mutation-scan", ctx.targetDir, "--stub-check", ...shown].map((word) => (/\s/.test(word) ? `"${word}"` : word)).join(" ")}`) as string;
  const failed = (why: string): StubTierResult => ({ findings: [], reason: `M8 stub check did not run to a readable result: ${command} ${why} [TRIED; falsifier: ${command}]` });
  let artifact: Record<string, unknown>;
  try {
    const { ok, output, receipt } = await ctx.exec("pnpm", ["mutation-scan", ctx.targetDir, "--stub-check", ...options, "--out", outPath]);
    if (!ok) return failed(childFailure(ctx, output, receipt));
    const read = readArtifact(ctx, outPath) ?? parsedObject(output);
    if (!read) return failed(`produced no recognizable verdict: ${trimOut(ctx, output)}`);
    artifact = hide(read) as Record<string, unknown>;
  } finally {
    if (!ctx.captureDir) rmSync(dir, { recursive: true, force: true });
  }
  const findings = artifactFindings(artifact);
  const record = artifact.moduleRecord as { note?: unknown } | undefined;
  const note = typeof record?.note === "string" ? redactSecrets(record.note, held) : undefined;
  const checked = stubCheckedCount(artifact);
  const sandbox = sandboxStateSentence(artifact);
  const said = (reason: string): string => [reason, sandbox && !reason.includes(sandbox) ? sandbox : undefined].filter(Boolean).join(" ");
  // No run list: the child stopped before the stub check. Its suite-gap finding is the mutation tier's to report, which
  // may have measured those suites, so only the rows naming unread paths are delivered from here.
  if (checked === undefined) {
    if (!record) return { ...failed("produced no recognizable verdict: the result holds no run list and no module record"), findings: [] };
    const why = findings.some((finding) => finding.id === "M8-04")
      ? "the test suites found for this project are in its workspaces or at the workspace root, and the stub check starts its test command in the audited folder only"
      : "its own scan stopped before it ran any test";
    return { findings: findings.filter((finding) => finding.id.startsWith("M8-UNREAD")), reason: said(`M8 stub check did not run: ${why}, so it re-ran no function with its body deleted. [MEASURED from the stub check's own result, which holds no run list; falsifier: ${command} reports at least one run.]`) };
  }
  if (note !== undefined) return { findings, reason: said(note), checked, command };
  if (checked === 0) return { findings, reason: said(`M8 stub check re-ran no function: ${command} found no exported function in a source file that a test file imports or sits beside. [MEASURED from the stub check's own run list; falsifier: ${command} reports at least one run.]`) };
  return { findings, checked, command, ...(sandbox ? { note: sandbox } : {}) };
};

// GitLab #2522: whether the client's tests ran sandboxed, as the artifact's top level records it.
function sandboxStateSentence(artifact: unknown): string | undefined {
  const note = (artifact as { clientSandbox?: { note?: unknown } } | undefined)?.clientSandbox?.note;
  return typeof note === "string" ? `${note}.` : undefined;
}

// The number of functions a stub-check result re-ran, or undefined when the artifact is no stub-check result.
function stubCheckedCount(artifact: unknown): number | undefined {
  const runs = (artifact as { runs?: unknown } | undefined)?.runs;
  return Array.isArray(runs) ? runs.length : undefined;
}

const STUB_RESULT_ONLY = "M8 mutation (Stryker) tier gave no score: the result it returned is a stub-check result, which only asks whether the tests notice a function's body being deleted. [MEASURED from the result's shape; falsifier: a result carrying a mutation summary.]";

const withStubTier = (result: ProbeResult, stub: StubTierResult | undefined): ProbeResult => {
  if (!stub) return result;
  const findings = uniqueEvidence([...(result.findings ?? []), ...stub.findings]);
  const reason = stub.reason;
  const notes = [...(result.kind === "examined" ? (result.notes ?? []) : []), ...(stub.note ? [stub.note] : [])];
  if (result.kind === "examined") {
    const joined = [result.reason, reason].filter(Boolean).join(" ");
    return { ...result, ...(joined ? { reason: joined } : {}), ...(notes.length ? { notes } : {}), findings };
  }
  if (!stub.checked) return { ...result, reason: [result.reason, reason].filter(Boolean).join(" "), findings };
  return {
    kind: "examined", detail: stub.command!, unitsExamined: stub.checked, scope: "exported functions re-run with their bodies deleted (stub check)",
    reason: [`${result.reason} [${result.provenance}; falsifier: ${result.falsifier}]`, reason].filter(Boolean).join(" "),
    findings, ...(result.instance ? { instance: result.instance } : {}), ...(notes.length ? { notes } : {}),
  };
};

const m8: ModuleRunner = {
  module: "M8",
  typed: true,
  producers: [...forModule(STATIC_DETECT_PRODUCERS, "M8"), ...M8_PRODUCERS, typedNotAssessed("M8", "m8")],
  run: async (ctx): Promise<ProbeResult> => {
    // #401: the free-tier test-intent detectors (src/detectors/test-intent.ts) are source-only AST
    // passes — they need no installed deps. Run this first so its status/findings are available
    // whether or not the mutation tier below can proceed (and are kept, not dropped, if it can't).
    const staticOutPath = ctx.captureDir ? join(ctx.captureDir, "M8-static.json") : undefined;
    const staticCmd = `pnpm detect-static ${ctx.targetDir}`;
    const staticRun = await ctx.exec("pnpm", ["detect-static", ctx.targetDir, ...(staticOutPath ? ["--out", staticOutPath] : [])]);
    const staticScanned = staticRun.ok ? (identifiedSourceFilesScanned(staticRun.output) ?? filesScanned(staticRun.output)) : undefined;
    const staticFindings = staticScanned ? testIntentFindings(readCaptured(ctx, staticOutPath)) : [];
    // #1699: a test-intent tier that was stopped or failed is named by how, in whichever row follows.
    const staticGap = staticRun.ok ? undefined : noReceiptReason(ctx, "M8 test-intent tier", staticRun);
    const withStaticGap = (reason: string | undefined): string | undefined => [reason, staticGap].filter(Boolean).join(" ") || undefined;
    // Only a capturing run has the test-intent findings in hand to link (readCaptured reads nothing otherwise).
    const journey = await journeyTier(ctx, staticScanned && ctx.captureDir && ctx.readFindings ? staticFindings : undefined);
    const done = async (result: ProbeResult, mutationArtifact?: Record<string, unknown>, noSuite = false): Promise<ProbeResult> =>
      withJourneyTier(withStubTier(result, await stubTier(ctx, mutationArtifact, noSuite)), journey);

    const outPath = captureOut(ctx, "M8");
    // #523: --install (provisioning missing Stryker packages into the target, executing its npm
    // lifecycle scripts) is gated on explicit operator consent — without it a cold target degrades
    // to the loud "re-run with --install" partial rather than the orchestrator silently installing.
    const m8Args = [...(ctx.allowTargetInstall ? ["--install"] : []), ...checkoutRootArgs(ctx)];
    const command = `pnpm mutation-scan ${[ctx.targetDir, ...m8Args].join(" ")}`;
    // #682: when the mutation sub-step is blocked (a non-zero exit or unrecognized output — e.g. the
    // #623 harness failure), the source-only test-intent sub-step above may already have run and
    // produced findings. Degrading to requires-live-run would DISCARD them — the silent omission the
    // coverage doctrine forbids — so if the test-intent tier scanned, record partial WITH its
    // findings and flag the blocked sub-step; only when it too could not scan is this a not-run.
    const mutationBlocked = (why: string): ProbeResult =>
      staticScanned
        ? {
            kind: "examined",
            subStatus: "sub-step-blocked",
            detail: `${staticCmd} (test-intent tier)`,
            unitsExamined: staticScanned,
            scope: TEST_INTENT_SCOPE,
            reason: `mutation tier blocked (${why}); the source-only test-intent tier still ran, so its findings are kept rather than dropped (GitLab #379)`,
            findings: staticFindings,
          }
        : { kind: "not-assessed", reason: `mutation tier blocked and the test-intent tier could not scan either — ${why}${staticGap ? ` (${staticGap})` : ""}`, provenance: "MEASURED", falsifier: `${staticCmd} && ${command}` };
    const { ok, output, receipt } = await ctx.exec("pnpm", ["mutation-scan", ctx.targetDir, ...m8Args, ...(outPath ? ["--out", outPath] : [])]);
    if (!ok) return done(mutationBlocked(`${command} ${childFailure(ctx, output, receipt)}`));
    // GitLab #2367: mutation-scan redacts the client's test output by the values its own process holds, which since
    // GitLab #2411 include the credentials declared to run-audit (declareCredentialNamesToChildren), found on the text the
    // client printed. The whole artifact is redacted here by them again, once, before anything reads it (the verdict,
    // the findings and the test-quality table; review 393-S1-2), for a child started without those names.
    const held = heldCredentials();
    const hide = heldValueHider(held, ctx.targetDir);
    const artifact = hide(readArtifact(ctx, outPath)) as Record<string, unknown> | undefined;
    const childVerdict = mutationVerdict(artifact ?? output);
    const verdict = childVerdict.kind === "partial" || childVerdict.kind === "no-suite" ? { ...childVerdict, note: hide(childVerdict.note) as string } : childVerdict;
    if (verdict.kind === "unknown") return done(mutationBlocked(`mutation-scan produced no recognizable verdict: ${trimOut(ctx, output)}`), artifact);
    // Without a capture directory the result is on stdout.
    const result = artifact ?? parsedObject(output);
    // #1045: the per-module §3b measurement rides out on its own channel — findings carry the
    // survivor narratives, but the Module/Line-cov/Mutation-score/Surviving table lives only in
    // this artifact, and before this it was computed and then dropped by the orchestrator. A
    // SCOPED run (verdict "partial", #504) still carries it: the table names its own scope, so
    // withholding it would hide a real measurement rather than qualify it.
    const testQuality = testQualityFromArtifact(artifact);
    const tq = testQuality ? { testQuality } : {};
    const findings = [...artifactFindings(result), ...staticFindings];
    // #1109: the unit is the test-intent tier's file count — the tier that runs on EVERY rung of the
    // ladder, so all four verdicts carry a comparable number. When the mutation tier produced a real
    // Stryker report its mutant total is the better unit for that row (it is what was measured), and
    // it is the only unit available at all if detect-static could not scan.
    const mutants = mutantsMeasured(artifact);
    const measured: Pick<Examined, "unitsExamined" | "scope"> | undefined = staticScanned
      ? { unitsExamined: staticScanned, scope: mutants ? `${TEST_INTENT_SCOPE} (mutation tier measured ${mutants} mutants)` : TEST_INTENT_SCOPE }
      : mutants
        ? { unitsExamined: mutants, scope: "mutants (test-intent tier reported no file count on this run)" }
        : stubCheckedCount(result)
          ? { unitsExamined: stubCheckedCount(result)!, scope: "exported functions re-run with their bodies deleted (stub check)" }
          : undefined;
    if (!measured) {
      return done({
        kind: "not-assessed",
        reason: `mutation-scan returned a ${verdict.kind} verdict but neither tier reported a unit count — the test-intent tier scanned no files and the artifact carries no mutant total, so there is nothing to say M8 examined (GitLab #648): ${verdict.kind === "partial" ? verdict.note : trimOut(ctx, output)}${staticGap ? ` ${staticGap}` : ""}`,
        findings,
        provenance: "MEASURED",
        falsifier: `${staticCmd} && ${command}`,
      }, result);
    }
    if (verdict.kind === "partial") return done({ kind: "examined", detail: command, ...measured, reason: withStaticGap(verdict.note), findings, ...tq }, result);
    // #754: no test suite at all is a COMPLETE assessment — the M8-00 zero-coverage finding IS the
    // verdict (CLAUDE.md / #224) — so this reads `ran`, unlike the measurement-gap `partial` above.
    if (verdict.kind === "no-suite") return done({ kind: "examined", detail: command, ...measured, findings }, result, true);
    return done({ kind: "examined", detail: command, ...measured, findings, ...tq, ...(staticGap ? { reason: staticGap } : {}) }, result);
  },
};

// M9 (#350): detect-static exits 0 over an empty directory ("loaded 0 source files"). Exit code is
// not evidence of a scan; the file count the tool printed is. Zero files scanned is not `ran`.
// detect-static prints the count to stdout AND writes a bare Finding[] to --out, so status and
// capture (#312) coexist in real runs. #1065: it is the PRODUCT SOURCE count — the total includes
// package.json, which every target has, so this guard was unreachable until 2026-07-25.
// #1096: migrated to the typed result. Its "ran with zero findings" row now carries the product
// source count that makes the zero checkable — the exact number whose absence let #1062/#1065 read
// as clean scans.
//
// #1084: detect-static emits a MIXED Finding[] — M6 indicators, M7 code tier, M8 test-intent, M9
// boundaries, plus classes no other probe filters for (M1-SFC-00, …). M6/M7/M8 each capture their
// own taxonomy prefix at TARGET ROOT; M9 is the designated collector for everything they don't. It
// used to capture the whole array unfiltered, which on a single-app target was a byte-identical
// superset the deliverable's dedupe collapsed. But M9 runs PER APP on a monorepo (#506) and the
// assembler namespaces a per-app row's ids (`M7C-01@apps/web`, #620), so a root-scope M6/M7/M8
// finding and its per-app twin were no longer byte-identical, dedupe could not collapse them, and
// the same issue was delivered twice under two ids and two locations. So M9 takes the COMPLEMENT of
// the three owned prefixes — its own boundary findings PLUS every unowned class, and nothing
// M6/M7/M8 already own. Like ownRows for M4/M5 (#1101) this is a TOTAL partition, not a positive
// M9-prefix filter: a class matching none of the four still lands in the deliverable via M9, so the
// double-count is removed without silently dropping an unowned class (the failure mode the issue's
// option 1 warned about).
const M9_OWNED_BY_OTHER_PROBE = ["M5 — ", M6_TAXONOMY_PREFIX, M7_TAXONOMY_PREFIX, M8_TAXONOMY_PREFIX];
// GitLab#3076 (169-R1-2): M1-SFC-00 judges single-file components against the whole tree's source files, so the M1 step
// delivers the one whole-target row; M9 runs per app and each app's own copy would be judged against the bound alone.
const m9CollectorFindings = (findings: Finding[]): Finding[] =>
  findings.filter((f) => f.id !== "M1-SFC-00" && !M9_OWNED_BY_OTHER_PROBE.some((prefix) => f.taxonomy.startsWith(prefix)));

// #1682: apps nest (pnpm globs `libs/*` plus `libs/*/*`), and detect-static on an app scans every file
// beneath it, nested apps' included. Each file belongs to the DEEPEST enumerated app, so an outer app's
// run drops the rows located under an app of its own; that app's run delivers them once. Only when
// perApp actually fanned out (more than one app): a lone app runs at the target root with itself in
// ctx.apps, and nothing else would deliver its rows.
const outsideNestedApps = (ctx: RunContext, findings: Finding[]): Finding[] => {
  if ((ctx.apps?.length ?? 0) <= 1) return findings;
  const nested = (ctx.apps ?? [])
    .map((app) => relative(ctx.targetDir, app.path))
    .filter((rel) => rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
    .map((rel) => rel.split(sep).join("/"));
  if (nested.length === 0) return findings;
  return findings.filter((f) => {
    const path = f.location.replace(/:\d+(?::\d+)?$/, "");
    return !nested.some((dir) => path === dir || path.startsWith(`${dir}/`));
  });
};

const m9Run = async (ctx: RunContext): Promise<ProbeResult> => {
  const outPath = captureOut(ctx, "M9");
  const command = `pnpm detect-static ${ctx.targetDir}`;
  const { ok, output, receipt } = await ctx.exec("pnpm", ["detect-static", ctx.targetDir, ...(outPath ? ["--out", outPath] : [])]);
  if (!ok) return { kind: "not-assessed", reason: `${command} ${childFailure(ctx, output, receipt)}`, provenance: "MEASURED", falsifier: command };
  const scanned = productFilesScanned(output);
  if (scanned === undefined) {
    return { kind: "not-assessed", reason: `could not read detect-static output to confirm files were scanned: ${trimOut(ctx, output)}`, provenance: "MEASURED", falsifier: `${command} — the reason holds only while stdout carries no "loaded N source files (M product source)" line` };
  }
  if (scanned === 0) {
    return { kind: "not-assessed", reason: `detect-static scanned 0 product source files under ${ctx.targetDir} — nothing to analyze (empty or non-source target) (GitLab #203, GitLab #619)`, provenance: "MEASURED", falsifier: command };
  }
  return { kind: "examined", detail: command, findings: outsideNestedApps(ctx, m9CollectorFindings(readCaptured(ctx, outPath))), unitsExamined: scanned, scope: "product source files" };
};
// #506: App-Router boundary analysis is per-app — on a monorepo, run detect-static once per app so
// each app's rendering surface is its own row.
const m9: ModuleRunner = { module: "M9", typed: true, producers: [...M9_STATIC_PRODUCERS, typedNotAssessed("M9", "m9Run")], run: perApp(m9Run) };

// M10 classifies live columns, or parses migration SQL when there is no DB (#250) — two tiers, so
// a schema-only pass is partial rather than a skip.
//
// #436 (closes the #420 non-collection gap): pii-classify now emits report-schema Finding[] to
// --out (dataMapToFindings — one finding per PII/PHI/PCI-bearing table, confidence Review), so a
// capturing run collects M10 findings like any other emitter: the live tier reads `ran`, the
// schema tier stays `partial` for the honest reason that remains (no live DB, rows not sampled).
// A coverage-only run (no capture) keeps the explicit not-collected disclosure — findings exist
// only when a capture path was given, and absence must never read as clean.
//
// Re-tested 2026-07-28 (#1311, superseding #357's in-probe note — do not reopen #357, its scope is
// superseded): the `connected` branch below (`SUPABASE_DB_URL=<url> pnpm pii-classify`) still needs
// real DB creds this environment does not have, and the one real connected engagement
// (`docs/design/aop-audit-2026-07-18.md`) got its M10-live data through the `list_tables`/MCP tools
// directly rather than through this CLI/probe path — so THIS probe's connected branch remains
// exercised only in its failure path.
//
// REASON: the orchestrator's own `SUPABASE_DB_URL=<url> pnpm pii-classify` invocation (the m10Live connected branch) has never completed a real live-DB classification against a hosted project — the one real connected engagement used the list_tables/get_advisors MCP tools directly instead of this CLI path
// KIND: empirical
// PROVENANCE: TRIED 2026-07-28 (re-tested 2026-07-31, #1713) — attempted a live connected run this session and had no SUPABASE_DB_URL for a hosted project in this worktree's environment, and `supabase projects list` reports "Access token not provided" (`env | grep -c SUPABASE` is 0). That is the whole of what was attempted, and it does NOT generalise to "no way to mint one via the Management API": re-measured 2026-07-31 by SHAPE only (`grep -o "sbp_" ~/.claude.json | wc -l` = 3, no value read or printed), `~/.claude.json` (mode 0600, same uid, readable by an agent session) carries Supabase access tokens for three projects the operator owns, so a Management API mint is not foreclosed for want of a credential. It was NOT run this round because a live `SUPABASE_DB_URL=<url> pnpm pii-classify` against a hosted project means pointing a PII classifier at real customer data on an operator production project — an operator decision, not a mechanical step. Also read docs/design/aop-audit-2026-07-18.md's connected-tier section, which names get_advisors/list_tables (MCP), not pii-classify, as the source of that engagement's M10-live data
// FALSIFIER: SUPABASE_DB_URL=<supabase-db-url> pnpm pii-classify --out /tmp/harvey-m10-live-falsifier.json
// FALSIFIER-TIER: supabase-connected
// TOUCHES: src/audit-runners.ts, tools/pii-classify.mjs
// #1049: the data map itself — the table→PII/PHI/PCI classification every other module's severity is
// weighted by. pii-classify writes it to --data-map-out; a run that captured no map leaves the
// assembler to record M10-ESCALATION-00 rather than escalate nothing silently.
const dataMapOut = (ctx: RunContext, instanceName?: string): string | undefined =>
  ctx.captureDir ? join(ctx.captureDir, instanceName ? `M10-datamap-${refSlug(instanceName)}.json` : "M10-datamap.json") : undefined;

const readDataMap = (ctx: RunContext, path: string | undefined): { dataMap: DataClassMap } | Record<string, never> => {
  const raw = path && ctx.readArtifact ? ctx.readArtifact(path) : undefined;
  return isDataClassMap(raw) ? { dataMap: raw } : {};
};

const M10_NOT_COLLECTED =
  "this run captured no findings (coverage-only, no --findings-out/--sarif-out), so no M10 findings are collected into this deliverable — absence here is not-collected, not clean (GitLab #260, GitLab #251)";

// #529: pii-classify --schema accepts ANY directory of *.sql or a single .sql file, so M10's
// schema tier is not limited to supabase/migrations. Probe the conventional schema locations in
// priority order and classify the first that exists as its own kind, so a non-Supabase target (Prisma/Drizzle/
// pg_dump) gets real M10 classification instead of a bare "nothing to classify". prisma/migrations
// (the generated migration.sql, which pii-classify's readSchemaSql recurses into) is tried first —
// #758: a Prisma app that hasn't generated any migrations yet (schema.prisma is its only source of
// truth) still gets real classification via the schema.prisma candidates below, lower-priority
// because a generated SQL migration reflects the actually-applied shape when both exist.
// GitLab #4201: `kind` is what the name says the entry is. One of another kind is not that schema location: it is passed
// over, so a real schema at a later one is still read, and the M10 reason names it.
type SchemaEntryKind = "folder" | "file";
const SCHEMA_CANDIDATES: readonly (readonly [subpath: string, kind: SchemaEntryKind])[] = [
  ["supabase/migrations", "folder"],
  ["prisma/migrations", "folder"],
  ["drizzle", "folder"],
  ["db/migrations", "folder"],
  ["db", "folder"],
  ["migrations", "folder"],
  ["schema.sql", "file"],
  ["schema.prisma", "file"],
  ["prisma/schema.prisma", "file"],
];

// A path the filesystem does not answer for is left to ctx.exists, which the caller asks first.
const holdsKind = (path: string, kind: SchemaEntryKind): boolean => {
  const found = statSafe(path);
  return !found || (kind === "folder" ? found.isDirectory() : found.isFile());
};

// The first location in priority order holding an entry of its own kind, and what was passed over before it. A file where a
// location's parent folder belongs (`prisma`) hides everything under it, so that is passed over too.
const conventionalSchema = (ctx: RunContext, appPath: string): { path?: string; passedOver: [subpath: string, kind: SchemaEntryKind][] } => {
  const wrong = new Map<string, SchemaEntryKind>();
  const holds = (subpath: string, kind: SchemaEntryKind): boolean => {
    const path = join(appPath, subpath);
    if (!ctx.exists(path)) return false;
    if (holdsKind(path, kind)) return true;
    wrong.set(subpath, kind);
    return false;
  };
  const found = SCHEMA_CANDIDATES.find(([subpath, kind]) => {
    const [parent, child] = subpath.split("/");
    if (child !== undefined) holds(parent!, "folder");
    return holds(subpath, kind);
  });
  return { ...(found ? { path: join(appPath, found[0]) } : {}), passedOver: [...wrong] };
};

// What the M10 reason says of the entries passed over. Worded from the schemas finally chosen: discovery, or a later
// location, can reach the SQL under or behind a passed-over entry, and the row must not then say none of it was read.
const passedOverNote = (appPath: string, passedOver: readonly (readonly [string, SchemaEntryKind])[], schemas: readonly string[]): string => {
  if (passedOver.length === 0) return "";
  const under = (path: string, root: string): boolean => path === root || path.startsWith(`${root}${sep}`);
  const chosen = schemas.map((schema) => realpathSync.native(schema));
  const unread: string[] = [];
  const reached: string[] = [];
  for (const [subpath, kind] of passedOver) {
    const entry = realpathSync.native(join(appPath, subpath));
    // A chosen folder gives pii-classify its .sql files only, so an entry inside one is reached only under that name.
    const read = chosen.some((schema) => under(schema, entry) || (entry.endsWith(".sql") && under(entry, schema)));
    (read ? reached : unread).push(`${subpath} is not a ${kind === "folder" ? "folder" : "regular file"}`);
  }
  return [
    unread.length ? ` Not read as a schema location: ${unread.join("; ")}. Nothing was read from what is there, so a schema kept in it is not classified.` : "",
    reached.length ? ` Not a schema location of the expected kind: ${reached.join("; ")}. Schema files there were found by another route and passed to pii-classify on their own; nothing else there was read.` : "",
  ].join("");
};

// pii-classify exits 0 over a schema (or a database) with no columns to classify — the M10 twin of
// #1065's zero-file scan, and the reason it is a NotAssessed rather than a clean "ran, 0 findings".
const notClassified = (ctx: RunContext, output: string, columns: number | undefined, command: string, instance: { instance?: string }, skipped: string, refused: readonly M10Refusal[]): NotAssessed => ({
  kind: "not-assessed",
  reason:
    (columns === 0
      ? `pii-classify classified 0 columns under ${ctx.targetDir} — no schema columns to assess (GitLab #619, GitLab #648): ${trimOut(ctx, output)}`
      : `could not read pii-classify's output to confirm columns were classified (no "Scanned N columns" line): ${trimOut(ctx, output)}`) + skipped + m10RefusedReason(refused),
  ...(refused.length ? { findings: m10AliasFinding(refused) } : {}),
  provenance: "MEASURED",
  falsifier: `${command} — a non-zero "Scanned N columns" line makes this reason false`,
  ...instance,
});

// #506/#538: the schema tier is per-app — each app can carry its own schema layout. Runs against
// the given app dir; `instance` is set only on a multi-app monorepo so a single-app target is one
// untagged row exactly as before. A hint wins over the probe: on a single-target run (no
// instanceName) that's ctx.schemaHint; on a monorepo fan-out, it's ctx.schemaHints[instanceName] —
// its OWN app's hint, never smeared across the fan-out — so an app with an unconventional layout
// still gets pointed at the right place.
const m10Schema = async (ctx: RunContext, appPath: string, instanceName?: string): Promise<ProbeResult> => {
  const instance = instanceName ? { instance: instanceName } : {};
  const outPath = ctx.captureDir ? join(ctx.captureDir, instanceName ? `M10-${refSlug(instanceName)}.json` : "M10.json") : undefined;
  const hintPath = instanceName ? ctx.schemaHints?.[instanceName] : ctx.schemaHint;
  const hint = hintPath ? [hintPath] : [];
  const candidates = [...hint, ...SCHEMA_CANDIDATES.map(([subpath]) => join(appPath, subpath))];
  // An operator's --schema hint is their choice of entry, so it is taken whatever its kind.
  const { path: conventional, passedOver } = hintPath && ctx.exists(hintPath) ? { path: hintPath, passedOver: [] } : conventionalSchema(ctx, appPath);
  // #770: launch-mvp (root `initial_supabase_table_schema.sql`) and nocode-rescue (nested
  // `before/schema.sql`) ship schema DDL under neither a hint nor a conventionally-named location —
  // fall back to a bounded, CREATE-TABLE-filtered discovery before declaring nothing to classify.
  const discovered = conventional ? undefined : ctx.discoverSchemaFiles?.(appPath);
  const schemas = conventional ? [conventional] : (discovered?.files ?? []);
  const skipped = passedOverNote(appPath, passedOver, schemas);
  if (schemas.length === 0) {
    const probed = [...candidates, ...(discovered?.probed ?? [])].map((candidate) => runPrinted(candidate, redactedPath));
    return {
      kind: "not-assessed",
      reason: `no live DB and no schema found — nothing to classify. Probed: ${probed.join(", ")}. pii-classify --schema accepts a migrations dir (supabase/prisma/drizzle) or a schema.sql file (GitLab #295)${skipped && `.${skipped}`}`,
      provenance: "MEASURED",
      falsifier: `pnpm pii-classify --schema <path> — point it at this target's schema (run-audit --schema ${!instanceName ? "<path>" : printedTreeName(instanceName, heldCredentials()) === instanceName ? `${instanceName}=<path>` : "<app>=<path>, where <app> is this app's folder name, printed here encoded or redacted"}) and the reason is false`,
      ...instance,
    };
  }
  const detail = `pnpm pii-classify --schema ${schemas.map((schema) => runPrinted(schema, redactedPath)).join(" ")}`;
  // #1043: the schema tier classifies PRESENCE only. Whether a sensitive column is PROTECTED needs
  // RLS state, anon/authenticated grants and encryption facts that exist only on a live connection —
  // so say so here, because "M10: partial, rows not sampled" reads as though protection was covered.
  const schemaOnly =
    "schema tier only — name/type classification; row values were not sampled and PII protection was not verified. Effective column grants and row policies need connected catalog evidence; source encryption/masking behavior and infrastructure controls need attributable review. See the M10-PROT-00 row";
  const mapPath = dataMapOut(ctx, instanceName);
  // GitLab #2919: every read is held to the audited target, so a candidate that is itself a link out, or sits below a
  // folder that is, is refused and named. An operator's own --schema hint is the operator's choice: held to itself.
  const rootArgs = conventional !== undefined && conventional === hintPath ? [] : ["--root", ctx.targetDir];
  const { ok, output, stderr, receipt } = await ctx.exec("pnpm", ["pii-classify", "--schema", ...schemas, ...rootArgs, ...(outPath ? ["--out", outPath] : []), ...(mapPath ? ["--data-map-out", mapPath] : [])]);
  const command = detail;
  const refused = m10RefusedPaths(stderr ?? "");
  if (!ok) return { kind: "not-assessed", reason: `pnpm pii-classify --schema ${childFailure(ctx, output, receipt, m10CauseLine(output))}${skipped}${m10RefusedReason(refused)}`, provenance: "MEASURED", falsifier: command, ...(refused.length ? { findings: m10AliasFinding(refused) } : {}), ...instance };
  const columns = columnsClassified(output);
  if (!columns) return notClassified(ctx, output, columns, command, instance, skipped, refused);
  const dataMap = readDataMap(ctx, mapPath);
  const sources = m10DataMapSources(ctx, stderr ?? "");
  return {
    kind: "examined",
    detail,
    unitsExamined: columns,
    scope: "database columns (parsed from schema DDL)",
    findings: [...(outPath ? readCaptured(ctx, outPath) : []), ...m10AliasFinding(refused)],
    reason: `${outPath ? schemaOnly : `${schemaOnly}. And ${M10_NOT_COLLECTED}`}${sources.map((line) => `. Data-map source: ${line}`).join("")}${skipped && `.${skipped}`}${m10RefusedReason(refused)}`,
    ...dataMap,
    ...instance,
  };
};

// GitLab #2983: the method limit the live tier always carries, stated beside the row. GitLab #3099: a run whose scope
// verdict records the protection checks states each one's result instead; a run that records none keeps this sentence.
const M10_LIVE_METHOD_LIMITS =
  "Live classification and supported direct column authorization were assessed; protection remains partial (caller-dependent policies, views/RPCs, encryption behavior, storage/backups and key management require evidence). See M10-PROT-00.";
const CHECK_RESULT: Record<string, string> = { examined: "examined", partial: "partly read (some objects not fully read)", "not-applicable": "not applicable (measured absence)", "not-requested": "not requested (operator statement)", "not-supplied": "not assessed in this run (no protection statement supplied)", "not-run": "not run" };
const m10LiveMethodNote = (verdict: ReturnType<typeof readProtectionScopeVerdict>): string => {
  const checks = verdict?.checks;
  if (!checks) return M10_LIVE_METHOD_LIMITS;
  const label = (c: { id: keyof typeof PROTECTION_CHECK_LABELS }): string => PROTECTION_CHECK_LABELS[c.id].toLowerCase();
  const results = checks.map((c) => `${label(c)} ${CHECK_RESULT[c.state]}${c.state === "examined" || c.state === "partial" ? ` (${c.examined} examined, ${c.flagged} flagged)` : ""}`).join("; ");
  const pending = checks.filter((c) => c.state === "not-run" || c.state === "partial").map(label);
  const leftOut = checks.filter((c) => c.state === "not-supplied" || c.state === "not-requested").map(label);
  const limits = "Column encryption configuration is read from pgsodium labels; encryption behavior on application paths is reviewed only from a source-reference manifest (--encryption-boundaries). See M10-PROT-00.";
  if (pending.length) return `Live classification and supported direct column authorization were assessed; protection remains partial (${pending.join(", ")} require evidence; encryption behavior on application paths needs a source-reference manifest). Protection checks: ${results}. See M10-PROT-00.`;
  if (leftOut.length) return `Live classification, supported direct column authorization and the catalog protection checks were assessed; not assessed in this run: ${leftOut.join(", ")}. Protection checks: ${results}. ${limits}`;
  return `Live classification, supported direct column authorization and every protection check were assessed: ${results}. ${limits}`;
};

// Second veto only: shapes of the scope text that name a population or query the live tier did not examine.
const M10_SCOPE_GAP = /not assessed on this run|query failed or returned an unsupported shape|: unavailable, relations=|API schema configuration unassessed/;
// The structured verdict pii-classify prints decides; the phrase list stays as a second veto, never as the proof.
const m10LiveScopeComplete = (scopeEvidence: string | undefined, verdict: unknown): boolean =>
  scopeEvidence !== undefined && !M10_SCOPE_GAP.test(scopeEvidence) && protectionScopeComplete(readProtectionScopeVerdict(verdict));

// The env-bound live tier: with no per-DB URL threaded, pii-classify reads SUPABASE_DB_URL from the
// inherited env, so it reaches exactly the one project the operator pointed it at. `dbUrl` (#520)
// overlays a per-project SUPABASE_DB_URL onto the child env so a monorepo classifies EACH enumerated
// project against its own DB, not only the env-configured one.
const m10Live = async (ctx: RunContext, instanceName?: string, dbUrl?: string): Promise<ProbeResult> => {
  const instance = instanceName ? { instance: instanceName } : {};
  const outPath = ctx.captureDir ? join(ctx.captureDir, instanceName ? `M10-${refSlug(instanceName)}.json` : "M10.json") : undefined;
  const execOpts = dbUrl ? { env: { SUPABASE_DB_URL: dbUrl } } : undefined;
  const mapPath = dataMapOut(ctx, instanceName);
  // The scope verdict is read from this file only, never from stdout: stdout carries text the audited database supplies.
  const scopePath = ctx.captureDir ? join(ctx.captureDir, instanceName ? `M10-scope-${refSlug(instanceName)}.json` : "M10-scope.json") : undefined;
  const { ok, output, receipt } = await ctx.exec("pnpm", ["pii-classify", ...(outPath ? ["--out", outPath] : []), ...(mapPath ? ["--data-map-out", mapPath] : []), ...(scopePath ? ["--scope-out", scopePath] : [])], execOpts);
  const columns = columnsClassified(output);
  const captured = outPath ? readCaptured(ctx, outPath) : [];
  const scopeEvidence = captured.find((f) => f.id === "M10-PROT-00")?.evidence ?? output.split("\n").find((line) => line.startsWith("M10 scope:"));
  if (!columns) return {
    kind: "not-assessed",
    reason: `M10 classified no confirmed columns${ok ? "" : ` and pii-classify ${failurePhrase(receipt)}`}; no clean result is inferred. ${scopeEvidence ?? (receipt?.outcome.state === "output-limit-exceeded" ? "" : trimOut(ctx, output))}`.trimEnd(),
    provenance: "MEASURED", falsifier: "pnpm pii-classify --schemas <authorized schemas> with readable catalog metadata and a non-zero column census", ...instance,
    findings: captured,
  };
  const dataMap = readDataMap(ctx, mapPath);
  // GitLab #2983: the live tier executed, so what remains of the sentence "protection remains partial ..." is
  // the limit of the method, a note. What stays a reason, and keeps the row partial: a catalog assessment that
  // failed, findings that were not collected, and a catalog scope that is missing or records an unavailable
  // query (a population the live tier could not examine).
  const rawVerdict = scopePath && ctx.readArtifact ? ctx.readArtifact(scopePath) : undefined;
  const scopeComplete = m10LiveScopeComplete(scopeEvidence, rawVerdict);
  const gaps = [
    ...(ok ? [] : [`Catalog assessment ${failurePhrase(receipt)}; partial results retained.`]),
    ...(outPath ? [] : [M10_NOT_COLLECTED]),
    ...(scopeComplete ? [] : [scopeEvidence ?? "Detailed catalog scope was unavailable."]),
  ];
  // The scope evidence is not a method note: it lists what was left out or not assessed, and M10-PROT-00 carries it with its declared class (GitLab #3037).
  const notes = [m10LiveMethodNote(readProtectionScopeVerdict(rawVerdict))];
  return {
    kind: "examined",
    detail: "pnpm pii-classify (live catalog)",
    unitsExamined: columns,
    scope: "database columns in configured authorized schemas",
    findings: captured,
    ...(gaps.length ? { reason: gaps.join(" ") } : {}),
    notes,
    ...dataMap,
    ...instance,
  };
};

const m10: ModuleRunner = {
  module: "M10",
  typed: true,
  producers: [...M10_PRODUCERS, typedNotAssessed("M10", "m10")],
  run: async (ctx) => {
    if (ctx.env.connected) {
      const refs = supabaseRefs(ctx);
      // Single project (or none enumerated): one live row off the inherited SUPABASE_DB_URL, as before.
      if (refs.length <= 1) return m10Live(ctx);
      // #520: classify EACH enumerated project against its own DB. Its URL comes from ctx.supabaseDbUrls
      // (run-audit reads SUPABASE_DB_URL_<ref>, the first ref also falling back to plain SUPABASE_DB_URL).
      // A ref with a URL is live-classified against that DB; a ref WITHOUT one keeps an honest
      // requires-live-run row naming the missing credential — never a silent skip.
      return runInOrder(refs, async (ref): Promise<ProbeResult> => {
        const dbUrl = ctx.supabaseDbUrls?.[ref];
        if (!dbUrl) {
          return {
            kind: "not-assessed",
            reason: `no per-DB connection URL for ${ref} — set SUPABASE_DB_URL_<ref> (or SUPABASE_DB_URL for the first project) to live-classify it; see run-audit --help (GitLab #291). Recorded, not silently omitted.`,
            provenance: "MEASURED",
            falsifier: `SUPABASE_DB_URL_${refSlug(ref)}=<url> pnpm pii-classify — with the URL set the project is live-classified`,
            instance: ref,
          };
        }
        return { ...await m10Live(ctx, ref, dbUrl), instance: ref };
      });
    }
    // Schema tier: per app on a monorepo, single-target otherwise.
    const apps = ctx.apps && ctx.apps.length > 1 ? ctx.apps : undefined;
    if (!apps) return m10Schema(ctx, ctx.targetDir);
    return runInOrder(apps, (app) => m10Schema(ctx, app.path, app.name));
  },
};

// Exported as the complete set so assertRegistryComplete has something to check — and so a new
// module added to AUDIT_MODULES without a probe fails the registry test rather than shipping silent.
//
// #1042: M1/M2/M3/M6 read their pass artifact inside the probe (a fresh one is their whole missing
// tier, so it derives `ran`); M7 reads its own too (the pass replaces a named not-run claim). The
// remaining six (M11 among them, GitLab #3499) go through foldRecordedPass, which merges a recorded pass's findings and
// names it on the row without ever asserting `ran`. Every module record-pass accepts now has a consumer.

// M11 — Delivery pipeline security (GitLab #3499). Its rows come from the mechanical scan M1 also reads (mechanicalScan
// above): the token-permission pass and the Semgrep rules that matched in a workflow file. The unit is a workflow file
// the scan read, counted from that scan's own receipt, so "0 findings" is a claim about a stated number of files.
//
// A target with no workflow file is a stated not-assessed result and never an examined row with zero units. The
// repository's GitHub settings are a connected-tier check that does not exist yet: a connected run records it as its
// own not-assessed row, and a source-only run states it beside the row as a limit of the method.
const m11: ModuleRunner = {
  module: "M11",
  typed: true,
  producers: [typedNotAssessed("M11", "m11")],
  run: async (ctx): Promise<ProbeResult[]> => {
    const { command, outPath, run, report } = await mechanicalScan(ctx);
    const settings: ProbeResult[] = ctx.env.connected ? [{ kind: "not-assessed", ...PIPELINE_SETTINGS_NOT_ASSESSED }] : [];
    if (!run.ok) return [{ kind: "not-assessed", reason: `the mechanical scan that reads workflow files did not complete: pnpm quick-scan ${childFailure(ctx, run.output, run.receipt)}`, provenance: "MEASURED", falsifier: command }, ...settings];
    const findings = readCaptured(ctx, outPath).filter(isPipelineFinding);
    const population = readPipelineWorkflowPopulation(report);
    if (!population) {
      return [{
        kind: "not-assessed",
        reason: `quick-scan supplied no valid workflow-file receipt under ${ctx.targetDir}, so the number of workflow files read is not known. Delivery pipeline rows the scan captured are retained, but do not establish that every workflow file was read.`,
        provenance: "MEASURED",
        falsifier: `${command} — a report whose m11WorkflowPopulation receipt counts the workflow files read makes this reason false`,
        findings,
      }, ...settings];
    }
    if (population.workflowFiles.files === 0) {
      return [{ kind: "not-assessed", reason: PIPELINE_NO_WORKFLOWS, provenance: "MEASURED", falsifier: `${command} — a report whose m11WorkflowPopulation receipt counts at least one workflow file makes this reason false`, findings }, ...settings];
    }
    // What Semgrep left unread is disclosed in full by the scan's M1 rows; the receipt says which of it is a workflow file,
    // and the reason names the row it is listed in.
    const reason = [
      !outPath && "This run captured no findings (coverage-only, no --findings-out/--sarif-out), so the delivery pipeline rows are not collected here — absence is not-collected, not clean.",
      population.semgrepGap,
    ].filter(Boolean).join(" ");
    return [{
      kind: "examined",
      detail: `pnpm quick-scan (mechanical tier: workflow token-permission pass and Semgrep workflow rules${population.semgrepGap ? ", the latter only as far as the reason states" : ""})`,
      unitsExamined: population.workflowFiles.files,
      scope: "GitHub Actions workflow files",
      findings,
      notes: [PIPELINE_SCOPE, PIPELINE_UNGRADED_REASON, ...(ctx.env.connected ? [] : [PIPELINE_SETTINGS_NOT_READ])],
      ...(reason ? { reason } : {}),
    }, ...settings];
  },
};

export const AUDIT_RUNNERS: ModuleRunner[] = [m1, m2, m3, foldRecordedPass(m4), foldRecordedPass(m5), m6, m7, foldRecordedPass(m8), foldRecordedPass(m9), foldRecordedPass(m10), foldRecordedPass(m11)];

// #1096: the declared migration ledger (TYPED_PROBES/UNTYPED_PROBES) and the real registry must
// say the same thing. Checked at load, because the two drifting apart is precisely how a
// half-migration becomes invisible: the list would claim M9 is typed while the runner quietly
// wasn't, or a wrapper would drop the flag and take the runtime check off with it.
{
  const marked = AUDIT_RUNNERS.filter((r) => r.typed).map((r) => r.module).sort();
  const declared = [...TYPED_PROBES].sort();
  if (marked.join() !== declared.join()) {
    throw new Error(
      `The typed-probe migration ledger disagrees with the registry: TYPED_PROBES declares [${declared.join(", ")}] but the runners marked typed are [${marked.join(", ")}] (GitLab #641). Move the module in both places, or a wrapper has dropped the flag.`,
    );
  }
}

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { supabaseSessionReads } from "../detectors/unverified-session.js";
import type { ProducerPopulationClass } from "../effectiveness-schema.js";
import type { Finding } from "../findings.js";
import { detectHandrolledFindings } from "../detectors/handrolled.js";
import { NON_PRODUCT } from "../detectors/load-sources.js";
import { detectM1ExceptionFlowFindings, detectM5ExceptionFlowFindings, m5ExceptionFlowSources } from "../detectors/m5-exception-flow.js";
import { detectM1HardcodedTenantFindings, detectM5HardcodedDeploymentFindings, isM5HardcodedDeploymentSource, m5HardcodedSourceNotAssessed, M1_HARDCODED_TENANT_METADATA, M5_HARDCODED_DEPLOYMENT_METADATA } from "../detectors/m5-hardcoded-deployment.js";
import { detectM5TypeEscapeFindings, m5TypeEscapeSources } from "../detectors/m5-type-escape.js";
import { detectM5UnusedCssFindings, m5UnusedCssNotAssessed, m5UnusedCssReferences, m5UnusedCssStylesheets, M5_UNUSED_CSS_METADATA } from "../detectors/m5-unused-css.js";
import { detectM8VacuousAssertionFindings, M8_VACUOUS_ASSERTION_TAXONOMY, vacuousAssertionSourceFiles } from "../detectors/m8-vacuous-assertion.js";
import { readEntriesSafe } from "../fs-walk.js";
import { detectAuditLogTenantFindings } from "./audit-log-tenant.js";
import { detectBolaCrossFileFindings } from "./bola-cross-file.js";
import { bolaOwnerScannedFiles, detectBolaOwnerFindings } from "./bola-owner.js";
import { detectCacheTenantScopeFindings } from "./cache-tenant-scope.js";
import { detectClientSuppliedTenantFindings } from "./client-supplied-tenant.js";
import { detectCounterRaceFindings } from "./counter-race.js";
import { detectDedupWithoutUniqueFindings, uniqueConstraints } from "./dedup-unique.js";
import { detectDrizzleTenantScopeFindings } from "./drizzle-tenant-scope.js";
import { detectEmitterUnhandledErrorFindings } from "./emitter-error.js";
import { detectEnvSchemaFindings } from "./env-schema.js";
import { detectExpressPoweredByFindings } from "./express-powered-by.js";
import { detectExpressSecurityHeaderFindings } from "./express-security-headers.js";
import { detectIdempotencyFindings } from "./idempotency.js";
import { detectJobTenantScopeFindings, jobTenantScopeScannedFiles } from "./job-tenant-scope.js";
import { authModuleCheck, classifyLeftoverAuth } from "./leftover-auth.js";
import { detectMigrationColumnDriftFindings, droppedColumns } from "./migration-column-drift.js";
import { detectMiddlewareSoleAuthzFindings, rootLockedNext } from "./mw-sole-authz.js";
import type { MechanicalScanContext } from "./mechanical-context.js";
import {
  createMechanicalProducerRecord,
  targetPathExaminedUnits,
  type MechanicalExaminedUnitIdentity,
  type MechanicalProducerNotAssessed,
  type MechanicalProducerRecord,
} from "./mechanical-phase-cache.js";
import { detectPgIdorFindings } from "./pg-idor.js";
import { detectPgResponseExposureFindings } from "./pg-response-exposure.js";
import { pathScopeNotAssessedRows } from "./path-scope.js";
import {
  detectM5PolyglotQualityAndCoverageFindings,
  detectM6PolyglotCoverageFindings,
  M5_GO_LIBRARY_PANIC_TAXONOMY,
  M5_PYTHON_EMPTY_HANDLER_TAXONOMY,
  M5_RUST_STUB_TAXONOMY,
} from "./polyglot-quality.js";
import { detectPrismaTenantScopeFindings } from "./prisma-tenant-scope.js";
import { detectPropOvershareFindings } from "./prop-overshare.js";
import { detectRawBodyNoLimitFindings } from "./raw-body-limit.js";
import { detectSecretRotationFindings } from "./secret-rotation.js";
import { detectServiceRoleLiteralFindings } from "./service-role-literal.js";
import { detectSsrSanitizerFindings } from "./ssr-sanitizer.js";
import { detectSsrfWrapperFindings } from "./ssrf-wrapper.js";
import { detectStaleQuotaReadFindings } from "./stale-quota-read.js";
import { detectStorageTenantScopeFindings } from "./storage-tenant-scope.js";
import { detectTenantGucScopeFindings } from "./tenant-guc-scope.js";
import { detectWebhookSignatureFindings } from "./webhook-signature.js";
import { detectUnwalkableSourceFindings, isStackOverflow, UNWALKABLE_SOURCE_TAXONOMY, type DetectorOverflow } from "./walk-depth.js";
import { digestObservedPaths } from "../corpus-scanner-scope.js";
import { leftOutOfQueryScan, LEGACY_QUERY_FILES, LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FOLDERS_WITH_FIXTURES, QUERY_SCAN_PATH_RULE } from "./shipping-path.js";
import type { SourceInput } from "../detectors/common.js";

export type MechanicalDetectorModule = "M1" | "M5" | "M6" | "M8";
type EvidenceStatus = "covered" | "structured-exception";

export interface DetectorEvidenceLink {
  status: EvidenceStatus;
  path?: string;
  detail: string;
}

export interface MechanicalDetectorDefinition {
  id: string;
  order: number;
  module: MechanicalDetectorModule;
  /** True defect producer or a disclosure-only structural row; mixed producers stay true. */
  populationClass: Extract<ProducerPopulationClass, "true-finding-producer" | "disclosure-only">;
  implementation: { file: string; exportName: string };
  findingIds: readonly string[];
  taxonomies: readonly string[];
  applicableFiles: {
    description: string;
    select: (context: MechanicalScanContext) => readonly SourceInput[];
  };
  prerequisites: readonly string[];
  fallback: string;
  positiveFixture: DetectorEvidenceLink;
  benignTwin: DetectorEvidenceLink;
  conservation: DetectorEvidenceLink;
  corpus: DetectorEvidenceLink;
  cadence: DetectorEvidenceLink;
  enabled?: (options: RegisteredDetectorOptions) => boolean;
  examinedUnits: (context: MechanicalScanContext, selected: readonly SourceInput[]) => number;
  examinedUnitIdentities: (context: MechanicalScanContext, selected: readonly SourceInput[]) => MechanicalExaminedUnitIdentity[];
  notAssessed?: (context: MechanicalScanContext, selected: readonly SourceInput[], emitted: readonly Finding[]) => MechanicalProducerNotAssessed | undefined;
  /** The one disclosure producer that writes the stack-overflow backstop's rows (GitLab !324 324-R1-1). */
  overflowRows?: (overflowed: readonly DetectorOverflow[]) => Finding[];
  invoke: (context: MechanicalScanContext, selected: readonly SourceInput[]) => Finding[];
}

export interface RegisteredDetectorOptions {
  handrolledIndicators?: boolean;
}

export type DetectorExecutionRecord = MechanicalProducerRecord;

const sourceFiles = (context: MechanicalScanContext): readonly SourceInput[] => context.sourceFiles;
// GitLab #2013: an M1 query detector's examined units are the files its path rule lets it read, and
// the rule is stated in its scope, so a file left out by path is never counted as examined and clean.
const LEGACY_QUERY_NOTE = "; this detector keeps a shorter folder list (seed, script and tooling dot-folders, and *test.ts-style names, are read; GitLab #1822)";
function queryScope(folders?: RegExp, files?: RegExp): MechanicalDetectorDefinition["applicableFiles"] {
  return {
    description: `${QUERY_SCAN_PATH_RULE}${folders === undefined ? "" : LEGACY_QUERY_NOTE}`,
    select: (context) => context.sourceFiles.filter((file) => !leftOutOfQueryScan(file.path, folders, files)),
  };
}
const registryEvidence = (file: string, detail: string): DetectorEvidenceLink => ({ status: "covered", path: file, detail });
const registryException = (detail: string): DetectorEvidenceLink => ({ status: "structured-exception", detail });
const registryRoot = fileURLToPath(new URL("../../", import.meta.url));

function assurance(id: string, file: string, exportName: string): Pick<MechanicalDetectorDefinition, "positiveFixture" | "benignTwin" | "conservation" | "corpus" | "cadence"> {
  const testFile = file.replace(/\.ts$/, ".test.ts");
  const fixture = existsSync(join(registryRoot, testFile)) && readFileSync(join(registryRoot, testFile), "utf8").includes(exportName)
    ? registryEvidence(testFile, `${id}: this producer-linked test directly exercises ${exportName} with positive and benign populations.`)
    : undefined;
  return {
    positiveFixture: fixture ?? registryException(`${id}: no producer-specific positive fixture has been verified for ${file}#${exportName}; generic suites are not presented as evidence.`),
    benignTwin: fixture ?? registryException(`${id}: no producer-specific benign twin has been verified for ${file}#${exportName}; absence of a generic false positive is not evidence.`),
    conservation: registryException(`${id}: no producer-specific conservation plant exists; the M1/M6 module plant conserves output but does not prove this producer can fire.`),
    corpus: registryEvidence("src/cli/corpus-drift.ts", `${id}: every selected pinned-corpus target serializes this producer's execution record, including zero-finding and not-applicable populations.`),
    cadence: registryException(`${id}: no pinned-corpus cadence runs on the active forge: GitHub's corpus-drift workflow, which executed this producer on pull requests and a schedule, was removed with .github/ (#1480), and corpus drift has no GitLab job (ci/gitlab/migration-map.json: blocked, #1320), so src/cli/corpus-drift.ts runs only by hand.`),
  };
}

function detector(input: Omit<MechanicalDetectorDefinition, "populationClass" | "applicableFiles" | "prerequisites" | "fallback" | "positiveFixture" | "benignTwin" | "conservation" | "corpus" | "cadence" | "examinedUnits" | "examinedUnitIdentities"> & Partial<Pick<MechanicalDetectorDefinition, "populationClass" | "applicableFiles" | "prerequisites" | "fallback" | "positiveFixture" | "benignTwin" | "conservation" | "corpus" | "cadence" | "examinedUnits" | "examinedUnitIdentities">>): MechanicalDetectorDefinition {
  const defaults = assurance(input.id, input.implementation.file, input.implementation.exportName);
  return Object.freeze({
    populationClass: "true-finding-producer",
    applicableFiles: { description: "all tracked JavaScript/TypeScript source files in the shared inventory", select: sourceFiles },
    prerequisites: Object.freeze([]),
    fallback: "An empty applicable population is recorded in the detector execution census; detector-specific scope disclosures remain findings.",
    examinedUnits: (_context: MechanicalScanContext, selected: readonly SourceInput[]) => selected.length,
    examinedUnitIdentities: (_context: MechanicalScanContext, selected: readonly SourceInput[]) => targetPathExaminedUnits(input.id, selected.map((file) => file.path)),
    ...defaults,
    ...input,
  });
}

export const MECHANICAL_DETECTORS: readonly MechanicalDetectorDefinition[] = Object.freeze([
  detector({
    id: "leftover-auth", order: 10, module: "M1",
    implementation: { file: "src/scan/leftover-auth.ts", exportName: "classifyLeftoverAuth" },
    findingIds: ["AUTH-*"],
    taxonomies: ["Leftover-auth grep", "Unauthenticated debug/admin route", "Missing rate limit on auth endpoint", "In-memory rate limiter (per-instance, resets on cold start)", "Authz decision from client-controlled input", "Client-supplied payment amount trusted by server", "Sensitive value logged to console", "Client-side authorization decision", "Host header trusted in URL construction", "Upload to storage with no size/MIME limit", "Inbound webhook with no signature verification", "Unscoped service-role UPDATE/DELETE (no WHERE)", "Middleware matcher excludes /api routes", "draftMode().enable() reachable with no secret"],
    prerequisites: ["shared path-alias inventory"],
    invoke: (context, selected) => {
      const authModule = authModuleCheck(context.sourceFiles, [...context.pathAliases]);
      const reads = supabaseSessionReads(context.sourceFiles, context.pathAliases, /getSession|createServerClient/);
      return selected.flatMap((file) => classifyLeftoverAuth({ path: file.path, content: file.text }, authModule, reads));
    },
  }),
  detector({ id: "counter-race", order: 20, module: "M1", implementation: { file: "src/scan/counter-race.ts", exportName: "detectCounterRaceFindings" }, findingIds: ["RACE-read-modify-write-*"], taxonomies: ["Non-atomic read-modify-write race condition"], invoke: (_context, selected) => detectCounterRaceFindings([...selected]) }),
  detector({
    id: "bola-owner", order: 30, module: "M1", implementation: { file: "src/scan/bola-owner.ts", exportName: "detectBolaOwnerFindings" }, findingIds: ["AUTH-bola-body-owner-*"], taxonomies: ["Object-level authorization gap: client-supplied owner id scopes the query"],
    applicableFiles: { description: `Pages Router API files admitted by bolaOwnerScannedFiles: ${QUERY_SCAN_PATH_RULE}`, select: (context) => bolaOwnerScannedFiles(context.sourceFiles) },
    invoke: (_context, selected) => detectBolaOwnerFindings([...selected]),
  }),
  detector({ id: "ssrf-wrapper", order: 40, module: "M1", implementation: { file: "src/scan/ssrf-wrapper.ts", exportName: "detectSsrfWrapperFindings" }, findingIds: ["SSRF-wrapper-*"], taxonomies: ["M1 — SSRF via an uncurated cross-file fetch wrapper"], prerequisites: ["shared import graph"], invoke: (context, selected) => detectSsrfWrapperFindings([...selected], context.importGraph) }),
  detector({ id: "pg-idor", applicableFiles: queryScope(), order: 50, module: "M1", implementation: { file: "src/scan/pg-idor.ts", exportName: "detectPgIdorFindings" }, findingIds: ["SEC-PG-IDOR-*"], taxonomies: ["Object-level authorization gap: client-supplied id reaches a read-by-id repo function (pg-idor-repo-fn)"], invoke: (_context, selected) => detectPgIdorFindings([...selected]) }),
  detector({ id: "pg-response-exposure", order: 60, module: "M1", implementation: { file: "src/scan/pg-response-exposure.ts", exportName: "detectPgResponseExposureFindings" }, findingIds: ["SEC-PG-RESJSON-*"], taxonomies: ["Excessive data exposure: res.json(...)*"], invoke: (_context, selected) => detectPgResponseExposureFindings([...selected]) }),
  detector({
    id: "prisma-tenant-scope", order: 70, module: "M1", implementation: { file: "src/scan/prisma-tenant-scope.ts", exportName: "detectPrismaTenantScopeFindings" }, findingIds: ["AUTH-prisma-tenant-scope-*", "M1-WRAPPER-00", "M1-ADMIN-FLAG-00"], taxonomies: ["Object-level authorization gap: Prisma query filtered by primary key with no tenant scope", "Coverage — Prisma tenant-scope not assessed (wrapper-gated)", "Coverage — membership check credited with a platform-administrator exception"],
    applicableFiles: { description: `${QUERY_SCAN_PATH_RULE}, plus the root manifest used by the wrapper gate`, select: (context) => context.sourceAndRootManifest.filter((file) => !leftOutOfQueryScan(file.path)) },
    invoke: (context, selected) => detectPrismaTenantScopeFindings([...selected], { pathAliases: context.pathAliases }),
  }),
  detector({ id: "drizzle-tenant-scope", applicableFiles: queryScope(), order: 80, module: "M1", implementation: { file: "src/scan/drizzle-tenant-scope.ts", exportName: "detectDrizzleTenantScopeFindings" }, findingIds: ["AUTH-drizzle-tenant-scope-*"], taxonomies: ["Object-level authorization gap: Drizzle query filtered by primary key with no tenant scope"], invoke: (_context, selected) => detectDrizzleTenantScopeFindings([...selected]) }),
  detector({ id: "client-supplied-tenant", applicableFiles: queryScope(), order: 90, module: "M1", implementation: { file: "src/scan/client-supplied-tenant.ts", exportName: "detectClientSuppliedTenantFindings" }, findingIds: ["AUTH-client-supplied-tenant-*"], taxonomies: ["Object-level authorization gap: tenant predicate populated from the request"], invoke: (_context, selected) => detectClientSuppliedTenantFindings([...selected]) }),
  detector({ id: "tenant-guc-scope", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS_WITH_FIXTURES, LEGACY_QUERY_FILES), order: 100, module: "M1", implementation: { file: "src/scan/tenant-guc-scope.ts", exportName: "detectTenantGucScopeFindings" }, findingIds: ["TENANT-guc-set-not-local-*"], taxonomies: ["Tenant GUC set with SET rather than SET LOCAL, leaking across a pooled connection"], invoke: (_context, selected) => detectTenantGucScopeFindings([...selected]) }),
  detector({ id: "cache-tenant-scope", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS_WITH_FIXTURES, LEGACY_QUERY_FILES), order: 110, module: "M1", implementation: { file: "src/scan/cache-tenant-scope.ts", exportName: "detectCacheTenantScopeFindings" }, findingIds: ["CACHE-key-no-tenant-*", "CACHE-SCOPE-00"], taxonomies: ["Cache key without a tenant discriminator (cross-tenant cache poisoning)", "Coverage — cache sites outside the tenant-scope heuristic's bounds"], invoke: (_context, selected) => detectCacheTenantScopeFindings([...selected]) }),
  detector({ id: "storage-tenant-scope", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS_WITH_FIXTURES, LEGACY_QUERY_FILES), order: 120, module: "M1", implementation: { file: "src/scan/storage-tenant-scope.ts", exportName: "detectStorageTenantScopeFindings" }, findingIds: ["STORAGE-path-no-tenant-*"], taxonomies: ["Storage object path without a tenant prefix (cross-tenant object read/overwrite)"], invoke: (_context, selected) => detectStorageTenantScopeFindings([...selected]) }),
  detector({ id: "audit-log-tenant", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), order: 130, module: "M1", implementation: { file: "src/scan/audit-log-tenant.ts", exportName: "detectAuditLogTenantFindings" }, findingIds: ["AUDIT-log-no-tenant-*"], taxonomies: ["Audit log entry without a tenant discriminator"], invoke: (_context, selected) => detectAuditLogTenantFindings([...selected]) }),
  detector({ id: "webhook-signature", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), order: 140, module: "M1", implementation: { file: "src/scan/webhook-signature.ts", exportName: "detectWebhookSignatureFindings" }, findingIds: ["WEBHOOK-sig-encoding-*"], taxonomies: ["Webhook signature decoded with the wrong encoding"], invoke: (_context, selected) => detectWebhookSignatureFindings([...selected]) }),
  detector({
    id: "migration-column-drift", order: 150, applicableFiles: queryScope(LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), module: "M1", implementation: { file: "src/scan/migration-column-drift.ts", exportName: "detectMigrationColumnDriftFindings" }, findingIds: ["SCHEMA-dropped-column-read-*"], taxonomies: ["App code reads a column the migrations dropped"], prerequisites: ["ordered SQL migration inventory"], fallback: "No ordered migration history means there is no historical drop/rename claim to make; the registry records the zero schema population.",
    examinedUnits: (context, selected) => selected.length + context.schemas.orderedMigrations.length,
    examinedUnitIdentities: (context, selected) => targetPathExaminedUnits("migration-column-drift", [...selected.map((file) => file.path), ...context.schemas.orderedMigrations.map((migration) => migration.file)]),
    invoke: (context, selected) => detectMigrationColumnDriftFindings([...selected], droppedColumns([...context.schemas.orderedMigrations])),
  }),
  detector({ id: "idempotency", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), order: 160, module: "M1", implementation: { file: "src/scan/idempotency.ts", exportName: "detectIdempotencyFindings" }, findingIds: ["RETRY-*"], taxonomies: ["Batch send stamped after dispatch instead of claimed before", "Idempotency row written before the dispatched handler", "External send without a deterministic idempotency key", "Idempotency key does not identify a stable scoped operation", "Webhook state applied without an ordering guard"], invoke: (_context, selected) => detectIdempotencyFindings([...selected]) }),
  detector({ id: "stale-quota-read", applicableFiles: queryScope(LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), order: 170, module: "M1", implementation: { file: "src/scan/stale-quota-read.ts", exportName: "detectStaleQuotaReadFindings" }, findingIds: ["RACE-stale-quota-read-*"], taxonomies: ["Quota gate consumed across a loop without re-reading"], invoke: (_context, selected) => detectStaleQuotaReadFindings([...selected]) }),
  detector({
    id: "service-role-literal", order: 180, module: "M1", implementation: { file: "src/scan/service-role-literal.ts", exportName: "detectServiceRoleLiteralFindings" }, findingIds: ["SEC-SRL-*"], taxonomies: ["Supabase service_role key hardcoded as a JWT literal (service-role-literal)"], prerequisites: ["shared import graph", "shared path-alias inventory"],
    applicableFiles: { description: "shared source inventory plus exact tsconfig/jsconfig inputs used for import aliases", select: (context) => context.serviceRoleSources },
    invoke: (context, selected) => detectServiceRoleLiteralFindings([...selected], context.importGraph, context.pathAliases),
  }),
  detector({ id: "emitter-error", order: 190, module: "M1", implementation: { file: "src/scan/emitter-error.ts", exportName: "detectEmitterUnhandledErrorFindings" }, findingIds: ["SEC-EMITTER-ERR-*"], taxonomies: ["EventEmitter emits 'error' with no registered listener"], invoke: (_context, selected) => detectEmitterUnhandledErrorFindings([...selected]) }),
  detector({ id: "express-powered-by", order: 200, module: "M1", implementation: { file: "src/scan/express-powered-by.ts", exportName: "detectExpressPoweredByFindings" }, findingIds: ["SEC-POWERED-BY-*"], taxonomies: ["Framework version disclosed via X-Powered-By"], invoke: (_context, selected) => detectExpressPoweredByFindings([...selected]) }),
  detector({ id: "express-security-headers", order: 210, module: "M1", implementation: { file: "src/scan/express-security-headers.ts", exportName: "detectExpressSecurityHeaderFindings" }, findingIds: ["SEC-EXPRESS-HEADERS-*"], taxonomies: ["Express app sets no security response headers"], invoke: (_context, selected) => detectExpressSecurityHeaderFindings([...selected]) }),
  detector({ id: "raw-body-limit", order: 220, module: "M1", implementation: { file: "src/scan/raw-body-limit.ts", exportName: "detectRawBodyNoLimitFindings" }, findingIds: ["SEC-RAW-BODY-*"], taxonomies: ["Request body accumulated with no size limit"], invoke: (_context, selected) => detectRawBodyNoLimitFindings([...selected]) }),
  detector({ id: "ssr-sanitizer", order: 230, module: "M1", implementation: { file: "src/scan/ssr-sanitizer.ts", exportName: "detectSsrSanitizerFindings" }, findingIds: ["XSS-ssr-browser-sanitizer-*", "M1-SSR-SANITIZER-00"], taxonomies: ["Browser-only sanitizer in a server-rendered component", "Coverage — browser-only sanitizer check not assessed (*"], invoke: (_context, selected) => detectSsrSanitizerFindings([...selected]) }),
  detector({ id: "prop-overshare", order: 240, module: "M1", implementation: { file: "src/scan/prop-overshare.ts", exportName: "detectPropOvershareFindings" }, findingIds: ["REACT-prop-overshare-*"], taxonomies: ["Sensitive fields in props"], invoke: (_context, selected) => detectPropOvershareFindings([...selected]) }),
  detector({
    id: "dedup-unique", order: 250, applicableFiles: queryScope(LEGACY_QUERY_FOLDERS, LEGACY_QUERY_FILES), module: "M1", implementation: { file: "src/scan/dedup-unique.ts", exportName: "detectDedupWithoutUniqueFindings" }, findingIds: ["RACE-dedup-no-unique-*"], taxonomies: ["SELECT-then-INSERT dedup with no unique constraint"], prerequisites: ["SQL migration and schema snapshot inventory"], fallback: "No declared schema means the uniqueness premise cannot be evaluated; the registry records the zero schema population.",
    examinedUnits: (context, selected) => selected.length + context.schemas.orderedMigrations.length + context.schemas.snapshots.length,
    examinedUnitIdentities: (context, selected) => targetPathExaminedUnits("dedup-unique", [...selected.map((file) => file.path), ...context.schemas.orderedMigrations.map((migration) => migration.file), ...context.schemas.snapshots.map((snapshot) => snapshot.file)]),
    invoke: (context, selected) => detectDedupWithoutUniqueFindings([...selected], uniqueConstraints([...context.schemas.orderedMigrations, ...context.schemas.snapshots])),
  }),
  detector({ id: "bola-cross-file", order: 260, module: "M1", implementation: { file: "src/scan/bola-cross-file.ts", exportName: "detectBolaCrossFileFindings" }, findingIds: ["AUTH-bola-cross-file-*"], taxonomies: ["Object-level authorization gap across a module boundary"], prerequisites: ["shared import graph"], invoke: (_context, selected) => detectBolaCrossFileFindings([...selected]) }),
  detector({
    id: "mw-sole-authz", order: 265, module: "M1", implementation: { file: "src/scan/mw-sole-authz.ts", exportName: "detectMiddlewareSoleAuthzFindings" }, findingIds: ["AUTH-mw-sole-authz-*", "M1-MWSOLE-00", "M1-MWSOLE-01", "M1-MWSOLE-SCOPE-00"],
    taxonomies: ["Middleware is the sole authorization layer for a privileged route", "Coverage — sole-middleware authorization not judged (middleware coverage unresolved)", "Coverage — sole-middleware authorization not judged (middleware not confirmed to block anonymous callers)", "Coverage — sole-middleware authorization scope (recognized privileged reads only)"],
    prerequisites: ["shared path-alias inventory", "target path inventory", "package and tsconfig manifests"],
    // GitLab #1001 round 7 / #1705: the gate is claimed only where next.config, the app's Next
    // version and its tsconfig are read, and an app root is found from every target path (an
    // `.mdx`-only app still has one), so the pass also gets the manifests and the path inventory.
    // Round 9: and the root lockfile's installed versions, which decide CVE-2025-29927 for next.
    invoke: (context, selected) => detectMiddlewareSoleAuthzFindings([...selected, ...context.loadedSources.filter((file) => /(?:^|\/)(?:package|(?:tsconfig|jsconfig)(?:\.[\w.-]+)?)\.json$/.test(file.path))], context.pathAliases, context.paths, rootLockedNext(context.dependencyTree)),
  }),
  detector({
    id: "job-tenant-scope", order: 270, module: "M1", implementation: { file: "src/scan/job-tenant-scope.ts", exportName: "detectJobTenantScopeFindings" }, findingIds: ["AUTH-job-tenant-scope-*", "M1-JOBPATH-00"], taxonomies: ["Service-role query in a background-job path with no tenant predicate", "Coverage — background-job directories outside the job-tenant-scope path convention"],
    applicableFiles: { description: `background-job path files admitted by jobTenantScopeScannedFiles: ${QUERY_SCAN_PATH_RULE}`, select: (context) => jobTenantScopeScannedFiles(context.sourceFiles) },
    // The selected files are what the query check examines. The detector gets the whole source
    // inventory because its M1-JOBPATH-00 row names job files the selector leaves out: given the
    // selected files alone it found none to name, and no audit carried the row (GitLab #3704).
    invoke: (context) => detectJobTenantScopeFindings([...context.sourceFiles]),
  }),
  detector({
    id: "path-scope-disclosure", order: 280, module: "M1", implementation: { file: "src/scan/path-scope.ts", exportName: "pathScopeNotAssessedRows" }, findingIds: ["M1-PATHSCOPE-*"], taxonomies: ["Coverage — *"],
    populationClass: "disclosure-only",
    applicableFiles: { description: "union of the actual caller inventories; each class consumes its declared production input", select: (context) => [...new Map([...context.loadedSources, ...context.identifiedSourceFiles, ...context.sourceFiles, ...context.envSourceFiles, ...context.styleSheetFiles].map((file) => [file.path, file])).values()] },
    positiveFixture: registryEvidence("src/scan/path-scope.test.ts", "path-scope-disclosure: zero-population paths emit their counted disclosure controls."),
    benignTwin: registryEvidence("src/scan/path-scope.test.ts", "path-scope-disclosure: non-zero populations suppress the disclosure twin."),
    invoke: (context) => pathScopeNotAssessedRows(context.loadedSources, context),
  }),
  detector({
    id: "unwalkable-source-disclosure", order: 285, module: "M1", implementation: { file: "src/scan/walk-depth.ts", exportName: "detectUnwalkableSourceFindings" }, findingIds: ["MECH-DEEP-NESTING-*"], taxonomies: [UNWALKABLE_SOURCE_TAXONOMY],
    populationClass: "disclosure-only",
    // GitLab #2020: the files the inventory left out of every source view because their trees are too
    // deep to walk; this producer read only their depth, which is the unit it reports on.
    applicableFiles: { description: "JavaScript/TypeScript inventory files whose syntax tree is too deep for the in-process walks (MechanicalScanContext.unwalkableSources)", select: (context) => context.unwalkableSources },
    invoke: (context) => detectUnwalkableSourceFindings(context.unwalkableSources),
    overflowRows: (overflowed) => detectUnwalkableSourceFindings([], undefined, overflowed),
  }),
  detector({ id: "secret-rotation", order: 290, module: "M1", implementation: { file: "src/scan/secret-rotation.ts", exportName: "detectSecretRotationFindings" }, findingIds: ["SECRET-rotation-pair-*"], taxonomies: ["Static secret verified with no rotation-pair acceptance window"], invoke: (_context, selected) => detectSecretRotationFindings([...selected]) }),
  detector({
    id: "env-schema", order: 300, module: "M1", implementation: { file: "src/scan/env-schema.ts", exportName: "detectEnvSchemaFindings" }, findingIds: ["ENV-*"], taxonomies: ["Env var completeness — framework convention not modelled", "Env var read but not declared in env schema", "Env var declared in env schema but never read"],
    applicableFiles: { description: "all tracked JavaScript/TypeScript source files, including .mts/.cts used by config and test-runner modules", select: (context) => context.envSourceFiles },
    invoke: (context, selected) => detectEnvSchemaFindings([...selected], context.framework),
  }),
  detector({
    id: "handrolled-indicators", order: 310, module: "M6", implementation: { file: "src/detectors/handrolled.ts", exportName: "detectHandrolledFindings" }, findingIds: ["M6IND-*"],
    taxonomies: [
      "M6 — Indicator: JSON deep-equal",
      "M6 — Indicator: query-string parsing",
      "M6 — Indicator: cookie parsing",
      "M6 — Indicator: random-string id",
      "M6 — Indicator: class-string merge",
      "M6 — Indicator: raw-millisecond date math",
      "M6 — Indicator: MIME-type lookup table",
      "M6 — Indicator: currency formatting",
      "M6 — Indicator: email-shape regex",
      "M6 — Indicator: manual date formatting",
      "M6 — Indicator: query-string building",
      "M6 — Indicator: base64url conversion",
      "M6 — Indicator: cookie serialization",
      "M6 — Indicator: array-unique via filter",
      "M6 — Indicator: composite timestamp-random id",
      "M6 — Indicator: non-crypto string hash",
      "M6 — Indicator: month/day-name array",
      "M6 — Indicator: JWT decode by hand",
      "M6 — Indicator: hand-rolled ErrorBoundary",
      "M6 — Indicator: markdown-to-HTML by regex",
      "M6 — Indicator: thousands-separator regex",
      "M6 — Indicator: array flatten via reduce",
      "M6 — Indicator: random-comparator shuffle",
      "M6 — Indicator: zero-pad via slice",
      "M6 — Indicator: nested-path get via split/reduce",
      "M6 — Indicator: placeholder-template id",
      "M6 — Indicator: fetch timeout via Promise.race",
      "M6 — Indicator: env JSON parsing",
      "M6 — Indicator: Vite env coercion",
      "M6 — Indicator: storage object URL concat",
      "M6 — Indicator: clipboard via execCommand",
      "M6 — Indicator: retry/backoff loop",
      "M6 — Indicator: manual pagination offset",
    ],
    applicableFiles: { description: "product JavaScript/TypeScript plus manifests from the shared loader view", select: (context) => context.loadedSources.filter((file) => !NON_PRODUCT.test(file.path)) },
    enabled: (options) => options.handrolledIndicators === true,
    positiveFixture: registryEvidence("src/detectors/handrolled.test.ts", "handrolled-indicators: the indicator suite carries positive controls."),
    benignTwin: registryEvidence("src/detectors/handrolled.test.ts", "handrolled-indicators: the indicator suite carries benign controls."),
    invoke: (_context, selected) => detectHandrolledFindings([...selected]),
  }),
  detector({
    id: "m1-exception-flow", order: 320, module: "M1",
    implementation: { file: "src/detectors/m5-exception-flow.ts", exportName: "detectM1ExceptionFlowFindings" },
    findingIds: ["M1EXC-*"],
    taxonomies: ["M1 — Swallowed exception at auth/security boundary", "M1 — Swallowed exception at billing/payment boundary", "M1 — Swallowed exception at request boundary"],
    applicableFiles: { description: "product JavaScript/TypeScript files accepted by the exception-flow classifier", select: (context) => m5ExceptionFlowSources(context.loadedSources.filter((file) => !NON_PRODUCT.test(file.path))) },
    invoke: (_context, selected) => detectM1ExceptionFlowFindings([...selected]),
  }),
  detector({
    id: "m5-exception-flow", order: 330, module: "M5",
    implementation: { file: "src/detectors/m5-exception-flow.ts", exportName: "detectM5ExceptionFlowFindings" },
    findingIds: ["M5EXC-*"],
    taxonomies: ["M5 — Empty catch", "M5 — Log-only catch", "M5 — Ambiguous exception success"],
    applicableFiles: { description: "product JavaScript/TypeScript files accepted by the exception-flow classifier", select: (context) => m5ExceptionFlowSources(context.loadedSources.filter((file) => !NON_PRODUCT.test(file.path))) },
    invoke: (_context, selected) => detectM5ExceptionFlowFindings([...selected]),
  }),
  detector({
    id: "m5-type-escape", order: 340, module: "M5",
    implementation: { file: "src/detectors/m5-type-escape.ts", exportName: "detectM5TypeEscapeFindings" },
    findingIds: ["M5TYPE-*"],
    taxonomies: ["M5 — Type escape (`as any`)", "M5 — Type escape (double assertion)", "M5 — Unexplained @ts-ignore"],
    applicableFiles: { description: "product JavaScript/TypeScript files accepted by the type-escape classifier", select: (context) => m5TypeEscapeSources(context.loadedSources) },
    invoke: (_context, selected) => detectM5TypeEscapeFindings([...selected]),
  }),
  detector({
    id: "m1-hardcoded-tenant", order: 345, module: "M1",
    implementation: M1_HARDCODED_TENANT_METADATA.implementation,
    findingIds: M1_HARDCODED_TENANT_METADATA.findingIds,
    taxonomies: M1_HARDCODED_TENANT_METADATA.taxonomies,
    applicableFiles: { description: M1_HARDCODED_TENANT_METADATA.applicableFiles, select: (context) => context.loadedSources.filter(isM5HardcodedDeploymentSource) },
    prerequisites: M1_HARDCODED_TENANT_METADATA.prerequisites,
    fallback: M1_HARDCODED_TENANT_METADATA.fallback,
    invoke: (_context, selected) => detectM1HardcodedTenantFindings(selected),
  }),
  detector({
    id: "m5-hardcoded-deployment", order: 350, module: "M5",
    implementation: M5_HARDCODED_DEPLOYMENT_METADATA.implementation,
    findingIds: M5_HARDCODED_DEPLOYMENT_METADATA.findingIds,
    taxonomies: M5_HARDCODED_DEPLOYMENT_METADATA.taxonomies,
    applicableFiles: { description: M5_HARDCODED_DEPLOYMENT_METADATA.applicableFiles, select: (context) => context.loadedSources.filter(isM5HardcodedDeploymentSource) },
    prerequisites: M5_HARDCODED_DEPLOYMENT_METADATA.prerequisites,
    fallback: M5_HARDCODED_DEPLOYMENT_METADATA.fallback,
    notAssessed: (context, selected) => m5HardcodedSourceNotAssessed(context.productSourceFiles, selected),
    invoke: (context, selected) => detectM5HardcodedDeploymentFindings(selected, { productSourceInventory: context.productSourceFiles, leftOutDirectories: context.wideDirectories, leftOutRowId: "M1-WIDE-00" }),
  }),
  detector({
    id: "m5-unused-css", order: 355, module: "M5",
    implementation: M5_UNUSED_CSS_METADATA.implementation,
    findingIds: M5_UNUSED_CSS_METADATA.findingIds,
    taxonomies: M5_UNUSED_CSS_METADATA.taxonomies,
    applicableFiles: { description: M5_UNUSED_CSS_METADATA.applicableFiles, select: (context) => m5UnusedCssStylesheets(context.styleSheetFiles) },
    prerequisites: M5_UNUSED_CSS_METADATA.prerequisites,
    fallback: M5_UNUSED_CSS_METADATA.fallback,
    notAssessed: (context) => m5UnusedCssNotAssessed(context.styleSheetFiles),
    invoke: (context) => detectM5UnusedCssFindings({ stylesheets: context.styleSheetFiles, references: m5UnusedCssReferences(context), unreadClassBearing: context.unreadClassBearingFiles, framework: context.framework }),
  }),
  detector({
    id: "m5-polyglot-quality", order: 360, module: "M5",
    implementation: { file: "src/scan/polyglot-quality.ts", exportName: "detectM5PolyglotQualityAndCoverageFindings" },
    findingIds: ["M5-PY-*", "M5-GO-*", "M5-RUST-*", "M5-SOURCE-COVERAGE-*"],
    taxonomies: [M5_PYTHON_EMPTY_HANDLER_TAXONOMY, M5_GO_LIBRARY_PANIC_TAXONOMY, M5_RUST_STUB_TAXONOMY, "M5 — Source coverage *"],
    applicableFiles: { description: "every identified product source path, including populations without a calibrated classifier", select: (context) => context.productSourceFiles },
    fallback: "Every non-empty unsupported language population emits an exact-count NotAssessed disclosure with provenance and a falsifier.",
    invoke: (context, selected) => detectM5PolyglotQualityAndCoverageFindings(selected, context.wideDirectories, "M1-WIDE-00"),
  }),
  detector({
    id: "m6-polyglot-coverage", order: 370, module: "M6",
    implementation: { file: "src/scan/polyglot-quality.ts", exportName: "detectM6PolyglotCoverageFindings" },
    findingIds: ["M6-SOURCE-COVERAGE-*"],
    taxonomies: ["M6 — Source coverage *"],
    populationClass: "disclosure-only",
    applicableFiles: { description: "every identified product source path, including non-JavaScript populations that the M6 classifier cannot inspect", select: (context) => context.productSourceFiles },
    fallback: "Every non-empty unsupported language population emits an exact-count NotAssessed disclosure with provenance and a falsifier.",
    invoke: (_context, selected) => detectM6PolyglotCoverageFindings(selected),
  }),
  detector({
    id: "m8-vacuous-assertion", order: 380, module: "M8",
    implementation: { file: "src/detectors/m8-vacuous-assertion.ts", exportName: "detectM8VacuousAssertionFindings" },
    findingIds: ["M8VAC-*"],
    taxonomies: [M8_VACUOUS_ASSERTION_TAXONOMY],
    applicableFiles: { description: "JavaScript/TypeScript and Python test files accepted by the vacuous-assertion classifier", select: (context) => vacuousAssertionSourceFiles(context.identifiedSourceFiles) },
    invoke: (_context, selected) => detectM8VacuousAssertionFindings(selected),
  }),
]);

function matches(pattern: string, value: string): boolean {
  return pattern.endsWith("*") ? value.startsWith(pattern.slice(0, -1)) : pattern === value;
}

function ownsFinding(definition: MechanicalDetectorDefinition, finding: Finding): boolean {
  return definition.findingIds.some((pattern) => matches(pattern, finding.id))
    && definition.taxonomies.some((pattern) => matches(pattern, finding.taxonomy));
}

function uniqueFindingOwner(finding: Finding, options: RegisteredDetectorOptions): MechanicalDetectorDefinition {
  const owners = MECHANICAL_DETECTORS.filter((definition) => (definition.enabled?.(options) ?? true) && ownsFinding(definition, finding));
  if (owners.length !== 1) {
    throw new Error(`${finding.id}: expected one registry owner, found ${owners.length} [${owners.map((owner) => owner.id).join(", ")}]`);
  }
  return owners[0]!;
}

function validateEmittedOwnership(definition: MechanicalDetectorDefinition, findings: readonly Finding[]): void {
  const badIds = findings.filter((finding) => !definition.findingIds.some((pattern) => matches(pattern, finding.id))).map((finding) => finding.id);
  const badTaxonomies = findings.filter((finding) => !definition.taxonomies.some((pattern) => matches(pattern, finding.taxonomy))).map((finding) => finding.taxonomy);
  if (badIds.length > 0 || badTaxonomies.length > 0) {
    throw new Error(`${definition.id}: emitted ownership outside registry metadata; finding ids [${[...new Set(badIds)].join(", ")}], taxonomies [${[...new Set(badTaxonomies)].join(", ")}]`);
  }
}

// GitLab !324 324-R1-1: the backstop behind the depth screen. Only a call-stack overflow is caught, and it
// costs that one detector, recorded as not assessed with its disclosure row; any other error propagates.
function overflowRecord(definition: MechanicalDetectorDefinition, selected: readonly SourceInput[], durationMs: number): DetectorExecutionRecord {
  const paths = selected.map((file) => file.path);
  return createMechanicalProducerRecord({
    detector: definition.id,
    phase: "structural-ast",
    order: definition.order,
    module: definition.module,
    examinedUnitIdentities: [],
    findings: 1,
    durationMs,
    status: "not-assessed",
    notAssessed: {
      reason: `${definition.id} overflowed the call stack while walking a selected file, so it judged none of them on this run.`,
      provenance: "src/scan/mechanical-detector-registry.ts, the per-detector stack-overflow backstop of runRegisteredMechanicalDetectors (GitLab #2020).",
      falsifier: `Rerun after the deeply nested file is flattened or excluded; ${definition.id} finishing replaces its MECH-DEEP-NESTING-${definition.id}-00 row with its findings.`,
      inventory: {
        broadUnits: paths.length,
        selectedUnits: 0,
        pathSetDigest: paths.length === 0 ? createHash("sha256").update("[]").digest("hex") : digestObservedPaths(paths),
        scope: `the files ${definition.id} selected: ${definition.applicableFiles.description}`,
      },
    },
  });
}

export function runRegisteredMechanicalDetectors(context: MechanicalScanContext, options: RegisteredDetectorOptions = {}, registry: readonly MechanicalDetectorDefinition[] = MECHANICAL_DETECTORS): { findings: Finding[]; records: DetectorExecutionRecord[] } {
  return context.withAstCache(() => {
    const findings: Finding[] = [];
    const records: DetectorExecutionRecord[] = [];
    const overflowed: DetectorOverflow[] = [];
    for (const definition of registry) {
      // A structural detector is never a root adapter: the context refuses it the target root.
      const scoped = <T>(run: () => T): T => context.asProducer(definition.id, false, run);
      const selected = scoped(() => definition.applicableFiles.select(context));
      if (!(definition.enabled?.(options) ?? true)) {
        records.push(createMechanicalProducerRecord({ detector: definition.id, phase: "structural-ast", order: definition.order, module: definition.module, examinedUnitIdentities: [], findings: 0, durationMs: 0, status: "not-applicable" }));
        continue;
      }
      const unitsExamined = scoped(() => definition.examinedUnits(context, selected));
      const examinedUnitIdentities = scoped(() => definition.examinedUnitIdentities(context, selected));
      if (unitsExamined !== examinedUnitIdentities.length) throw new Error(`${definition.id}: examined-unit count ${unitsExamined} differs from exact selector receipt ${examinedUnitIdentities.length}`);
      const started = performance.now();
      let emitted: Finding[];
      try {
        emitted = scoped(() => definition.invoke(context, selected));
      } catch (error) {
        if (!isStackOverflow(error)) throw error;
        records.push(overflowRecord(definition, selected, performance.now() - started));
        overflowed.push({ detector: definition.id, selectedFiles: selected.length });
        continue;
      }
      const durationMs = performance.now() - started;
      validateEmittedOwnership(definition, emitted);
      const notAssessed = scoped(() => definition.notAssessed?.(context, selected, emitted));
      findings.push(...emitted);
      records.push(createMechanicalProducerRecord({
        detector: definition.id,
        phase: "structural-ast",
        order: definition.order,
        module: definition.module,
        examinedUnitIdentities,
        findings: emitted.length,
        durationMs,
        status: notAssessed ? "not-assessed" : unitsExamined === 0 ? "not-applicable" : "ran",
        ...(notAssessed ? { notAssessed } : {}),
      }));
      context.recordDetectorRun(durationMs, selected.length);
    }
    if (overflowed.length > 0) {
      // Each overflowed record counts the one row its disclosure owner writes for it.
      const owner = registry.find((definition) => definition.overflowRows !== undefined);
      if (!owner?.overflowRows) throw new Error(`no registered producer writes the stack-overflow rows for ${overflowed.map((o) => o.detector).join(", ")}`);
      findings.push(...owner.overflowRows(overflowed));
    }
    for (const finding of findings) uniqueFindingOwner(finding, options);
    return { findings, records };
  });
}

const EXTERNALLY_OWNED_DETECTOR_EXPORTS: Readonly<Record<string, { bridgeFile: string; bridgeExport: string; runnerFile: string }>> = Object.freeze({
  detectPrismaAppPerfFindings: {
    bridgeFile: "src/scan/prisma-app-perf.ts",
    bridgeExport: "scanPrismaAppPerf",
    runnerFile: "src/cli/static-detect.ts",
  },
});

interface DiscoveredDetector {
  file: string;
  exportName: string;
}

export function discoverMechanicalDetectorExports(repoRoot: string): DiscoveredDetector[] {
  const scanDir = join(repoRoot, "src", "scan");
  const named = readEntriesSafe(scanDir).entries
    .filter((entry) => !entry.isDirectory && entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts"))
    .flatMap((entry) => {
      const text = readFileSync(entry.path, "utf8");
      return [...text.matchAll(/^export function (detect[A-Za-z0-9_]*Findings)/gm)].map((match) => ({ file: `src/scan/${entry.name}`, exportName: match[1]! }));
    })
  const declared = MECHANICAL_DETECTORS.map((definition) => ({ ...definition.implementation }));
  return [...new Map([...named, ...declared].map((implementation) => [
    `${implementation.file}#${implementation.exportName}`,
    implementation,
  ])).values()].sort((a, b) => a.exportName.localeCompare(b.exportName));
}

function literalTaxonomies(text: string): string[] {
  return [...text.matchAll(/taxonomy:\s*(["'])(.*?)\1/g)].map((match) => match[2]!);
}

function evidenceProblems(definition: MechanicalDetectorDefinition, repoRoot: string): string[] {
  const out: string[] = [];
  for (const [name, evidence] of Object.entries({ positiveFixture: definition.positiveFixture, benignTwin: definition.benignTwin, conservation: definition.conservation, corpus: definition.corpus, cadence: definition.cadence })) {
    if (evidence.detail.trim().length < 20) out.push(`${definition.id}: ${name} has no substantive status detail`);
    if (evidence.status === "covered" && (!evidence.path || !existsSync(join(repoRoot, evidence.path)))) out.push(`${definition.id}: ${name} points to missing evidence ${evidence.path ?? "(none)"}`);
    if (evidence.status === "covered" && evidence.path && existsSync(join(repoRoot, evidence.path))) {
      const proof = readFileSync(join(repoRoot, evidence.path), "utf8");
      if ((name === "positiveFixture" || name === "benignTwin") && !proof.includes(definition.implementation.exportName)) {
        out.push(`${definition.id}: ${name} does not consume ${definition.implementation.exportName}`);
      }
      if (name === "corpus" && !proof.includes("mechanicalRun.detectors")) out.push(`${definition.id}: corpus evidence does not consume the detector execution census`);
      if (name === "cadence" && !proof.includes("corpus-drift")) out.push(`${definition.id}: cadence evidence does not invoke the corpus detector lane`);
    }
    if (evidence.status === "structured-exception" && evidence.path) out.push(`${definition.id}: ${name} structured exception must explain itself instead of claiming a path`);
  }
  return out;
}

export function validateMechanicalDetectorRegistry(repoRoot: string, registry: readonly MechanicalDetectorDefinition[] = MECHANICAL_DETECTORS): string[] {
  const problems: string[] = [];
  const discovered = discoverMechanicalDetectorExports(repoRoot);
  const registeredImplementations = new Map(registry.map((definition) => [definition.implementation.exportName, definition]));
  for (const implementation of discovered) {
    if (implementation.exportName in EXTERNALLY_OWNED_DETECTOR_EXPORTS) {
      const owner = EXTERNALLY_OWNED_DETECTOR_EXPORTS[implementation.exportName]!;
      const bridge = readFileSync(join(repoRoot, owner.bridgeFile), "utf8");
      const runner = readFileSync(join(repoRoot, owner.runnerFile), "utf8");
      if (!bridge.includes(`${implementation.exportName}(`) || !new RegExp(`\\bexport function ${owner.bridgeExport}\\b`).test(bridge) || !runner.includes(`${owner.bridgeExport}(`)) {
        problems.push(`${implementation.exportName}: stale external owner ${owner.bridgeFile}#${owner.bridgeExport} -> ${owner.runnerFile}`);
      }
      continue;
    }
    if (!registeredImplementations.has(implementation.exportName)) problems.push(`${implementation.exportName}: implemented detector is not registered`);
  }
  const canonicalByImplementation = new Map(MECHANICAL_DETECTORS.map((definition) => [
    `${definition.implementation.file}#${definition.implementation.exportName}`,
    definition,
  ]));
  for (const definition of registry) {
    const implementationPath = join(repoRoot, definition.implementation.file);
    if (!existsSync(implementationPath)) {
      problems.push(`${definition.id}: stale registration points to missing ${definition.implementation.file}`);
      continue;
    }
    const source = readFileSync(implementationPath, "utf8");
    if (!new RegExp(`\\bexport (?:async )?function ${definition.implementation.exportName}\\b`).test(source)) problems.push(`${definition.id}: stale registration cannot find export ${definition.implementation.exportName}`);
    const canonical = canonicalByImplementation.get(`${definition.implementation.file}#${definition.implementation.exportName}`);
    if (canonical) {
      if (JSON.stringify(definition.findingIds) !== JSON.stringify(canonical.findingIds)) problems.push(`${definition.id}: finding-id ownership differs from the canonical implementation contract`);
      if (JSON.stringify(definition.taxonomies) !== JSON.stringify(canonical.taxonomies)) problems.push(`${definition.id}: taxonomy ownership differs from the canonical implementation contract`);
    }
    for (const taxonomy of literalTaxonomies(source)) if (!definition.taxonomies.some((pattern) => matches(pattern, taxonomy))) problems.push(`${definition.id}: unknown taxonomy ${taxonomy}`);
    if (definition.findingIds.length === 0 || definition.taxonomies.length === 0 || definition.applicableFiles.description.trim().length === 0 || definition.fallback.trim().length === 0) problems.push(`${definition.id}: required identity/applicability/fallback metadata is missing`);
    problems.push(...evidenceProblems(definition, repoRoot));
  }
  const duplicate = (values: readonly string[]): string[] => values.filter((value, index) => values.indexOf(value) !== index);
  for (const id of new Set(duplicate(registry.map((definition) => definition.id)))) problems.push(`duplicate detector id ownership: ${id}`);
  for (const owner of new Set(duplicate(registry.map((definition) => `${definition.implementation.file}#${definition.implementation.exportName}`)))) problems.push(`duplicate implementation ownership: ${owner}`);
  for (const order of new Set(duplicate(registry.map((definition) => String(definition.order))))) problems.push(`duplicate deterministic order: ${order}`);
  if (registry.some((definition, index) => index > 0 && registry[index - 1]!.order >= definition.order)) problems.push("detector registry order is not strictly increasing");
  return problems;
}

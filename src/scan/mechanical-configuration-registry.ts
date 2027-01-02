import { createHash } from "node:crypto";
import { digestObservedPaths } from "../corpus-scanner-scope.js";
import type { Finding } from "../findings.js";
import { checkComposeFiles, composeFilePaths } from "./compose-config.js";
import { checkOutsiderChain, OUTSIDER_CHAIN_CLASS } from "./gha-outsider-chain.js";
import { admittedWorkflowPaths, checkUnreadWorkflows, checkWorkflowPermissions } from "./gha-permissions.js";
import type { TargetOrm } from "./framework-detect.js";
import { checkInfrastructureScope } from "./infra-scope.js";
import { checkUnanalysedLanguages } from "./language-coverage.js";
import { architectureFindings } from "./mechanical-architecture.js";
import {
  createMechanicalProducerRecord,
  type MechanicalExaminedUnitIdentity,
  type MechanicalProducerRecord,
} from "./mechanical-phase-cache.js";
import type { MechanicalScanContext } from "./mechanical-context.js";
import { buildFolderUnreadPaths, checkBuildNamedFolders } from "./build-folder-scope.js";
import { checkUnadmittedTargetPaths, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories, OVERSIZE_SETTINGS_WORDS } from "./path-identity-coverage.js";
import { checkRuntimeVersions, runtimePinCandidates } from "./runtime-version.js";
import { checkUnassessedSfcFiles } from "./sfc-coverage.js";
import { encodedTargetPath } from "./target-path-identity.js";
import {
  checkEdgeFunctionVerifyJwt,
  checkMigrationDefinerAnonGrant,
  checkMigrationDefinerAuthz,
  checkMigrationDynamicSqlInjection,
  checkMigrationPolicySemantics,
  checkMigrationRlsBypass,
  checkMigrationRlsCommandCoverage,
  checkMigrationRlsInitplanStatic,
  checkMigrationRlsStatic,
  checkMigrationStorageBuckets,
  checkOpenSignupConfig,
  checkUnreadSqlSurfaces,
  inferAuthMethodsFromSource,
  type TenancyOverride,
} from "./supabase-static.js";
import { CI_PIPELINE_CATEGORY } from "./semgrep.js";
import { detectorOverflowFinding, isStackOverflow } from "./walk-depth.js";
import { checkWebExtensionManifest } from "./webext-manifest.js";
import { assertProducerTaxonomyOwnership } from "./mechanical-registry-contract.js";
import { LEGACY_ROOT_PRODUCERS } from "./mechanical-root-grants.js";
import { producerAssurance, type MechanicalEngineEvidence } from "./mechanical-registry-assurance.js";

interface MechanicalEngineDefinition<Input> {
  id: string;
  order: number;
  module: "M1" | "M11";
  phase: "configuration";
  implementation: { file: string; exportName: string };
  additionalImplementations?: readonly { file: string; exportName: string }[];
  taxonomies: readonly string[];
  applicableFiles: { description: string; select: (input: Input) => readonly unknown[] };
  countExaminedUnits: (input: Input, selected: readonly unknown[]) => number;
  examinedUnitIdentities: (input: Input, selected: readonly unknown[]) => MechanicalExaminedUnitIdentity[];
  prerequisites: readonly string[];
  fallback: string;
  positiveFixture: MechanicalEngineEvidence;
  benignTwin: MechanicalEngineEvidence;
  conservation: MechanicalEngineEvidence;
  corpus: MechanicalEngineEvidence;
  cadence: MechanicalEngineEvidence;
  enabled?: (input: Input) => boolean;
  invoke: (input: Input) => Finding[];
  /** GitLab #4138: the row written when this detector's call stack overflows, in place of its findings. */
  stoppedRow: (selectedFiles: number) => Finding;
}

interface ConfigurationInput {
  context: MechanicalScanContext;
  tenancyOverride?: TenancyOverride;
  orm: TargetOrm;
}

const supabaseSurface = (input: ConfigurationInput): boolean => input.orm === "supabase" || input.orm === "unknown";

const fixtureFor = (file: string): string | undefined => ({
  "src/scan/supabase-static.ts": "src/scan/supabase-static.test.ts",
  "src/scan/language-coverage.ts": "src/scan/language-coverage.test.ts",
  "src/scan/sfc-coverage.ts": "src/scan/sfc-coverage.test.ts",
  "src/scan/path-identity-coverage.ts": "src/scan/path-identity-coverage.test.ts",
  "src/scan/infra-scope.ts": "src/scan/infra-scope.test.ts",
  "src/scan/compose-config.ts": "src/scan/compose-config.test.ts",
  "src/scan/gha-permissions.ts": "src/scan/gha-permissions.test.ts",
  "src/scan/gha-outsider-chain.ts": "src/scan/gha-outsider-chain.test.ts",
  "src/scan/mechanical-architecture.ts": "src/scan/mechanical-architecture.test.ts",
  "src/scan/webext-manifest.ts": "src/scan/webext-manifest.test.ts",
  "src/scan/runtime-version.ts": "src/scan/runtime-version.test.ts",
} as Record<string, string>)[file];

function definition(input: Pick<MechanicalEngineDefinition<ConfigurationInput>, "id" | "order" | "implementation" | "taxonomies" | "applicableFiles" | "invoke"> & Partial<MechanicalEngineDefinition<ConfigurationInput>>): MechanicalEngineDefinition<ConfigurationInput> {
  return Object.freeze({
    module: "M1" as const, phase: "configuration",
    countExaminedUnits: (_full, selected) => selected.length,
    examinedUnitIdentities: (_full: ConfigurationInput, selected: readonly unknown[]) => targetPathExaminedUnits(input.id, selected.map(configurationUnitPath)),
    prerequisites: Object.freeze([]),
    stoppedRow: (selectedFiles: number) => {
      const row = detectorOverflowFinding(input.id, selectedFiles, "configuration");
      return input.module === "M11" ? { ...row, category: CI_PIPELINE_CATEGORY } : row;
    },
    fallback: "An inapplicable surface emits its architecture/scope disclosure or records zero examined units at the phase level.",
    ...producerAssurance(input.id, input.implementation, fixtureFor(input.implementation.file)),
    ...input,
  } as MechanicalEngineDefinition<ConfigurationInput>);
}

function configurationUnitPath(value: unknown): string {
  if (typeof value === "string") return value;
  if (value && typeof value === "object") {
    if ("path" in value && typeof value.path === "string") return value.path;
    if ("file" in value && typeof value.file === "string") return value.file;
  }
  throw new Error("configuration selector returned a unit with no target-relative path identity");
}

function targetPathExaminedUnits(producer: string, paths: readonly string[]): MechanicalExaminedUnitIdentity[] {
  return paths.map((identity) => ({ producer, kind: "target-path", identity }));
}

function receiptRecord(input: Omit<MechanicalProducerRecord, "unitsExamined">): MechanicalProducerRecord {
  return { ...input, unitsExamined: input.examinedUnitIdentities.length };
}

const surface = (description: string, select: (input: ConfigurationInput) => readonly unknown[]): MechanicalEngineDefinition<ConfigurationInput>["applicableFiles"] => ({ description, select });
const migrations = surface("ordered Supabase migration SQL files", ({ context }) => context.schemas.orderedMigrations.filter((entry) => entry.file.startsWith("supabase/migrations/")));
const supabaseConfiguration = surface("Supabase config and edge-function files", ({ context }) => context.paths.filter((path) => path === "supabase/config.toml" || path.startsWith("supabase/functions/")));

export const CONFIGURATION_DETECTORS: readonly MechanicalEngineDefinition<ConfigurationInput>[] = Object.freeze([
  definition({ id: "architecture-router", order: 10, implementation: { file: "src/scan/mechanical-architecture.ts", exportName: "architectureFindings" }, taxonomies: ["Architecture — *"], applicableFiles: surface("root manifest and detected data-layer signatures", ({ context }) => context.sourceAndRootManifest), invoke: ({ orm, context }) => architectureFindings(orm, context.supabaseSigns) }),
  definition({ id: "migration-rls-static", order: 20, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationRlsStatic" }, taxonomies: ["Migration table without RLS (static)", "Migration disables RLS on a public table (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationRlsStatic(context) }),
  definition({ id: "migration-rls-bypass", order: 30, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationRlsBypass" }, taxonomies: ["Role with BYPASSRLS defeats row-level security (static)", "RLS enabled without FORCE — owner bypasses policies (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationRlsBypass(context) }),
  definition({ id: "migration-rls-command", order: 40, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationRlsCommandCoverage" }, taxonomies: ["RLS policy set grants a write with no read policy (static permission matrix)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationRlsCommandCoverage(context) }),
  definition({ id: "migration-policy-semantics", order: 50, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationPolicySemantics" }, taxonomies: ["M1 — Multi-tenant security", "USING(true) read policy on an M10-classified PII table (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context, tenancyOverride }) => checkMigrationPolicySemantics(context, tenancyOverride) }),
  definition({ id: "migration-definer-authz", order: 60, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationDefinerAuthz" }, taxonomies: ["M1 — Multi-tenant security"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationDefinerAuthz(context) }),
  definition({ id: "migration-definer-anon", order: 70, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationDefinerAnonGrant" }, taxonomies: ["SECURITY DEFINER granted to anon (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationDefinerAnonGrant(context) }),
  definition({ id: "migration-dynamic-sql", order: 80, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationDynamicSqlInjection" }, taxonomies: ["plpgsql dynamic SQL injection (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationDynamicSqlInjection(context) }),
  definition({ id: "migration-rls-initplan", order: 90, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationRlsInitplanStatic" }, taxonomies: ["auth_rls_initplan (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationRlsInitplanStatic(context) }),
  definition({ id: "migration-storage-buckets", order: 100, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkMigrationStorageBuckets" }, taxonomies: ["Public storage bucket declared in migration SQL (static)", "storage.objects read policy open to anon (static)"], applicableFiles: migrations, enabled: supabaseSurface, invoke: ({ context }) => checkMigrationStorageBuckets(context) }),
  definition({ id: "unread-sql-surfaces", order: 110, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkUnreadSqlSurfaces" }, taxonomies: ["Coverage — SQL outside the schema surfaces M1 reads"], applicableFiles: surface("all SQL files classified as nested migrations, schema snapshots, seed/fixture/dump, or unrelated SQL with supported parse failures retained", ({ context }) => context.paths.filter((path) => path.endsWith(".sql"))), enabled: supabaseSurface, invoke: ({ context }) => checkUnreadSqlSurfaces(context) }),
  definition({ id: "edge-function-jwt", order: 120, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkEdgeFunctionVerifyJwt" }, taxonomies: ["Edge Function verify_jwt disabled"], applicableFiles: supabaseConfiguration, enabled: supabaseSurface, invoke: ({ context }) => checkEdgeFunctionVerifyJwt(context.legacyAdapterRoot()) }),
  definition({ id: "open-signup-config", order: 130, implementation: { file: "src/scan/supabase-static.ts", exportName: "checkOpenSignupConfig" }, additionalImplementations: [{ file: "src/scan/supabase-static.ts", exportName: "inferAuthMethodsFromSource" }], taxonomies: ["Open signup enabled", "Email confirmation disabled"], applicableFiles: surface("Supabase auth configuration plus source auth-method signals", ({ context }) => [...context.paths.filter((path) => path === "supabase/config.toml"), ...context.sourceFiles]), enabled: supabaseSurface, invoke: ({ context }) => checkOpenSignupConfig(context, inferAuthMethodsFromSource(context)) }),
  definition({ id: "web-extension-manifest", order: 140, implementation: { file: "src/scan/webext-manifest.ts", exportName: "checkWebExtensionManifest" }, taxonomies: ["Over-broad WebExtension permissions"], applicableFiles: surface("WebExtension manifest files", ({ context }) => context.paths.filter((path) => /(^|\/)manifest\.json$/.test(path))), invoke: ({ context }) => checkWebExtensionManifest(context.legacyAdapterRoot()) }),
  definition({ id: "language-coverage", order: 150, implementation: { file: "src/scan/language-coverage.ts", exportName: "checkUnanalysedLanguages" }, taxonomies: ["Coverage — non-JS/TS source not analysed for tenant isolation"], applicableFiles: surface("source-like files outside the JavaScript/TypeScript analyzer", ({ context }) => context.paths.filter((path) => /\.(py|go|rb|rs|java|kt|php|cs)$/.test(path))), invoke: ({ context }) => checkUnanalysedLanguages(context) }),
  definition({ id: "sfc-coverage", order: 160, implementation: { file: "src/scan/sfc-coverage.ts", exportName: "checkUnassessedSfcFiles" }, taxonomies: ["Coverage — single-file-component (.svelte/.vue/.astro) source not analysed"], applicableFiles: surface("Svelte, Vue, and Astro single-file components", ({ context }) => context.paths.filter((path) => /\.(svelte|vue|astro)$/.test(path))), invoke: ({ context }) => checkUnassessedSfcFiles(context) }),
  // #1373: files admission declined under the target-path identity contract. Their identities are
  // exactly what target-path evidence refuses, so they are counted in a percent-encoded kind.
  definition({ id: "path-identity-coverage", order: 165, implementation: { file: "src/scan/path-identity-coverage.ts", exportName: "checkUnadmittedTargetPaths" }, additionalImplementations: [{ file: "src/scan/path-identity-coverage.ts", exportName: "checkUnassessedAliases" }, { file: "src/scan/path-identity-coverage.ts", exportName: "checkUnreadablePaths" }, { file: "src/scan/path-identity-coverage.ts", exportName: "checkWideDirectories" }, { file: "src/scan/build-folder-scope.ts", exportName: "checkBuildNamedFolders" }, { file: "src/scan/build-folder-scope.ts", exportName: "buildFolderUnreadPaths" }], taxonomies: ["Coverage — source in a folder with a build-output name not read by some M1 checks", "Coverage — configuration in a folder with a build-output name not read by some M1 checks", "Coverage — generated-looking source in a folder with a build-output name not read by some M1 checks", "Coverage — file path outside the target-relative identity contract not assessed", "Coverage — symbolic link outside the scanned tree not assessed", "Coverage — file or directory the audit could not read not assessed", "Coverage — directory wider than the per-directory enumeration bound not assessed"], applicableFiles: surface("regular files whose target-relative path the identity contract refuses, and symbolic links the scan scope could not copy (#1829), and files or directories it was not permitted to read (#1800), and directories wider than the per-directory bound it left out (GitLab #1440), and package-manager settings files over the byte bound (GitLab #3428), and files some M1 check skips because their folder has a build-output name (GitLab #3974)", ({ context }) => [...new Set([...buildFolderUnreadPaths(context), ...context.unadmittedPaths, ...context.unassessedAliases.map((alias) => alias.path), ...context.unreadablePaths, ...context.wideDirectories.map((directory) => directory.path), ...context.oversizeSettingsFiles])]), examinedUnitIdentities: (_input, selected) => selected.map((path) => ({ producer: "path-identity-coverage", kind: "encoded-target-path", identity: encodedTargetPath(configurationUnitPath(path)) })), invoke: ({ context }) => [...checkUnadmittedTargetPaths(context.unadmittedPaths), ...checkUnassessedAliases(context.unassessedAliases), ...checkUnreadablePaths(context.unreadablePaths), ...checkUnreadablePaths(context.oversizeSettingsFiles, "M1-UNREAD-SIZE-00", OVERSIZE_SETTINGS_WORDS), ...checkWideDirectories(context.wideDirectories), ...checkBuildNamedFolders(context)] }),
  definition({ id: "infrastructure-scope", order: 170, implementation: { file: "src/scan/infra-scope.ts", exportName: "checkInfrastructureScope" }, taxonomies: ["Coverage — infrastructure/IaC out of scope", "Coverage — infrastructure as code checked; live infrastructure not probed"], applicableFiles: surface("Docker, Terraform, Kubernetes, Helm, and Compose files", ({ context }) => context.paths.filter((path) => /(^|\/)(Dockerfile|docker-compose[^/]*|compose([.-][^/]*)?\.ya?ml|.*\.(tf|tfvars)|Chart\.yaml|values\.ya?ml)$/.test(path) || /(^|\/)(k8s|kubernetes|helm)\//.test(path))), invoke: ({ context }) => checkInfrastructureScope(context) }),
  // GitLab #3102: Compose files in the audited tree, read through the context's admitted files only.
  definition({ id: "compose-misconfiguration", order: 175, implementation: { file: "src/scan/compose-config.ts", exportName: "checkComposeFiles" }, additionalImplementations: [{ file: "src/scan/compose-config.ts", exportName: "composeFilePaths" }], taxonomies: ["Compose service runs a privileged container", "Compose service adds a dangerous Linux capability", "Compose service disables container confinement", "Compose service shares a host namespace", "Compose service mounts the container engine socket", "Compose service mounts a sensitive host path", "Compose service publishes a data-store or admin port on all interfaces", "Compose service runs as root", "Compose service sets a credential inline in environment", "Compose service image uses a mutable tag", "Coverage — Compose file not parsed", "Coverage — Compose construct not evaluated", "Coverage — Compose include or extends inside the project not read", "Coverage — Compose include or extends outside the project"], applicableFiles: surface("Docker Compose files (compose.yaml, docker-compose*.yml and their overrides) outside build and vendored directories", ({ context }) => composeFilePaths(context)), fallback: "A target with no Compose file selects no unit and records not-applicable at the producer level, with no report row; a Compose file that does not parse is named in COMPOSE-PARSE-00 (core-not-run), a construct the file alone does not decide is counted in COMPOSE-SCOPE-00 (method-limit), and an include or extends target outside the project is COMPOSE-OUTSIDE-00 (optional-scope) while one inside it that was not read is COMPOSE-UNREAD-00 (core-not-run).", invoke: ({ context }) => checkComposeFiles(context) }),
  // GitLab #3499: the delivery pipeline is its own module (M11), so this producer is registered to it and the M11 probe
  // delivers its rows. The finding ids are unchanged, so a re-audit diff against an earlier findings.json still pairs them.
  definition({ id: "workflow-permissions", order: 180, module: "M11", implementation: { file: "src/scan/gha-permissions.ts", exportName: "checkWorkflowPermissions" }, additionalImplementations: [{ file: "src/scan/gha-permissions.ts", exportName: "checkUnreadWorkflows" }, { file: "src/scan/gha-permissions.ts", exportName: "admittedWorkflowPaths" }], taxonomies: ["GitHub Actions workflow grants write-all token permissions", "GitHub Actions workflow declares no token permissions", "Coverage — workflow file not read", "Coverage — YAML in a workflow subfolder not read as a workflow"], applicableFiles: surface("YAML files directly inside .github/workflows", ({ context }) => admittedWorkflowPaths(context)), invoke: ({ context }) => [...checkWorkflowPermissions(context), ...checkUnreadWorkflows(context)] }),
  // GitLab #3500: the joined-up finding over the same files. The composite actions and called workflows it follows are read
  // through the context too; the unit is the workflow file, as for the producer above.
  definition({ id: "outsider-chain", order: 185, module: "M11", implementation: { file: "src/scan/gha-outsider-chain.ts", exportName: "checkOutsiderChain" }, taxonomies: [OUTSIDER_CHAIN_CLASS.writeTaxonomy, OUTSIDER_CHAIN_CLASS.secretsTaxonomy, OUTSIDER_CHAIN_CLASS.unresolvedTaxonomy], applicableFiles: surface("GitHub Actions workflow YAML files directly inside .github/workflows", ({ context }) => admittedWorkflowPaths(context)), fallback: "A target with no workflow file selects no unit and records not-applicable at the producer level; the M11 probe then reports the module not assessed. A workflow file that was not read in full, or a job whose files do not settle whose code it runs, is counted in CI-GHA-OUTSIDER-00 (core-not-run).", invoke: ({ context }) => checkOutsiderChain(context) }),
  // #1498: a target with no pin file examines zero units, so the phase receipt says so; the
  // producer still emits RUNTIME-VERSION-00, which carries that gap to the client report.
  definition({ id: "runtime-interpreter-version", order: 190, implementation: { file: "src/scan/runtime-version.ts", exportName: "checkRuntimeVersions" }, additionalImplementations: [{ file: "src/scan/runtime-version.ts", exportName: "runtimePinCandidates" }], taxonomies: ["Known-vulnerable runtime interpreter", "EOL runtime interpreter", "Coverage — runtime interpreter version not assessed"],
    applicableFiles: surface("files that can pin a PHP/Node.js interpreter version (composer.json, package.json, .php-version, .nvmrc, .node-version, .tool-versions, Dockerfiles) and other-runtime version files", ({ context }) => runtimePinCandidates(context.paths)),
    invoke: ({ context }) => checkRuntimeVersions(context.legacyAdapterRoot(), context.paths) }),
]);

export function runRegisteredConfigurationDetectors(input: Omit<ConfigurationInput, "orm">): { findings: Finding[]; records: MechanicalProducerRecord[] } {
  const full = { ...input, orm: input.context.orm };
  const findings: Finding[] = [];
  const records: MechanicalProducerRecord[] = [];
  for (const detector of CONFIGURATION_DETECTORS) {
    const scoped = <T>(run: () => T): T => full.context.asProducer(detector.id, LEGACY_ROOT_PRODUCERS.has(detector.id), run);
    const started = performance.now();
    let selected: readonly unknown[] = [];
    try {
      if (!scoped(() => detector.enabled?.(full) ?? true)) {
        records.push(receiptRecord({ detector: detector.id, phase: detector.phase, order: detector.order, module: detector.module, examinedUnitIdentities: [], findings: 0, durationMs: 0, status: "not-applicable" }));
        continue;
      }
      selected = scoped(() => detector.applicableFiles.select(full));
      const unitsExamined = scoped(() => detector.countExaminedUnits(full, selected));
      const examinedUnitIdentities = scoped(() => detector.examinedUnitIdentities(full, selected));
      if (unitsExamined !== examinedUnitIdentities.length) throw new Error(`${detector.id}: examined-unit count ${unitsExamined} differs from exact selector receipt ${examinedUnitIdentities.length}`);
      const emitted = scoped(() => detector.invoke(full));
      assertProducerTaxonomyOwnership(detector, emitted);
      // One at a time: spreading a very long result into push overflows the stack and would discard a finished detector's rows.
      for (const finding of emitted) findings.push(finding);
      records.push(receiptRecord({ detector: detector.id, phase: detector.phase, order: detector.order, module: detector.module, examinedUnitIdentities, findings: emitted.length, durationMs: performance.now() - started, status: unitsExamined === 0 ? "not-applicable" : "ran" }));
    } catch (error) {
      // GitLab #4138: a call-stack overflow costs this detector only; any other error ends the scan.
      if (!isStackOverflow(error)) throw error;
      findings.push(detector.stoppedRow(selected.length));
      // Built here and not in a helper that takes `selected`: src/evidence-source-text.test.ts follows a call's arguments
      // into its result, and reads every selector's file access as text reaching the record.
      const paths = selected.map(configurationUnitPath);
      records.push(createMechanicalProducerRecord({
        detector: detector.id, phase: detector.phase, order: detector.order, module: detector.module, examinedUnitIdentities: [], findings: 1, durationMs: performance.now() - started, status: "not-assessed",
        notAssessed: {
          reason: `${detector.id} overflowed the call stack, so it delivered no findings on this run.`,
          provenance: "src/scan/mechanical-configuration-registry.ts, the per-detector stack-overflow backstop of runRegisteredConfigurationDetectors (GitLab #4138).",
          falsifier: `Rerun the scan; ${detector.id} finishing replaces its MECH-DEEP-NESTING-${detector.id}-00 row with its findings.`,
          inventory: {
            broadUnits: paths.length,
            selectedUnits: 0,
            pathSetDigest: paths.length === 0 ? createHash("sha256").update("[]").digest("hex") : digestObservedPaths(paths),
            scope: `the files ${detector.id} selected: ${detector.applicableFiles.description}`,
          },
        },
      }));
    }
  }
  return { findings, records };
}

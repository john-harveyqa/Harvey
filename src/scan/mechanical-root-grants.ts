// GitLab #1143: the declared list of producers that are still handed the target root, and of the
// text fields a phase input carries. It imports nothing, so every phase registry can read it: a
// registry runs each producer through context.asProducer(id, LEGACY_ROOT_PRODUCERS.has(id), ...),
// and the context refuses the root to a producer that is not on the list. The list is held to the
// code in both directions by mechanical-context-membrane.ts and its test.

/**
 * One place a registry hands the target root onward. `owner` is the producer id of the enclosing
 * registry definition, or `fn:<name>` for a function of the registry file. `consumer` is the
 * function the root is passed to, or `binding:<name>` when it is kept in a local. `producer` names
 * the producer whose invocation a `fn:` row runs inside; a `fn:` row without one is phase-level
 * preparation that runs outside any producer.
 */
export interface LegacyRootGrant {
  registryFile: string;
  owner: string;
  consumer: string;
  producer?: string;
}

const configuration = (owner: string, consumer: string): LegacyRootGrant => ({ registryFile: "src/scan/mechanical-configuration-registry.ts", owner, consumer });
const dependency = (owner: string, consumer: string): LegacyRootGrant => ({ registryFile: "src/scan/mechanical-dependency-registry.ts", owner, consumer });

/** Every place the root is handed on, MEASURED by the membrane's discovery on this tree. Shrink it as producers move to context-owned selections. */
export const LEGACY_ROOT_GRANTS: readonly LegacyRootGrant[] = Object.freeze([
  { registryFile: "src/scan/mechanical-secrets-registry.ts", owner: "fn:runSecretsEngine", consumer: "scanSecrets", producer: "secrets-history-bundle" },
  dependency("fn:observeOsvInputs", "binding:scanDir"),
  dependency("fn:buildNestedSupply", "realpathSync"),
  dependency("fn:buildNestedSupply", "join"),
  dependency("fn:dependencyState", "licenseScope"),
  dependency("fn:dependencyState", "inventoryOsvInputs"),
  dependency("fn:dependencyState", "lockfileLessManifests"),
  dependency("fn:dependencyState", "lockfileSyncUnits"),
  dependency("osv-advisories", "osvLockfileReader"),
  dependency("lockfile-presence", "checkLockfilePresence"),
  dependency("lockfile-presence", "inventoryOsvInputs"),
  dependency("fn:runRegisteredDependencyDetectors", "inventoryOsvInputs"),
  { registryFile: "src/scan/mechanical-semgrep-registry.ts", owner: "fn:runSemgrepEngine", consumer: "binding:scanDir", producer: "semgrep-and-companion-config" },
  { registryFile: "src/scan/mechanical-semgrep-registry.ts", owner: "fn:runRegisteredSemgrepEngines", consumer: "examinedSemgrepPaths" },
  configuration("migration-rls-static", "checkMigrationRlsStatic"),
  configuration("migration-rls-bypass", "checkMigrationRlsBypass"),
  configuration("migration-rls-command", "checkMigrationRlsCommandCoverage"),
  configuration("migration-policy-semantics", "checkMigrationPolicySemantics"),
  configuration("migration-definer-authz", "checkMigrationDefinerAuthz"),
  configuration("migration-definer-anon", "checkMigrationDefinerAnonGrant"),
  configuration("migration-dynamic-sql", "checkMigrationDynamicSqlInjection"),
  configuration("migration-rls-initplan", "checkMigrationRlsInitplanStatic"),
  configuration("migration-storage-buckets", "checkMigrationStorageBuckets"),
  configuration("unread-sql-surfaces", "checkUnreadSqlSurfaces"),
  configuration("edge-function-jwt", "checkEdgeFunctionVerifyJwt"),
  configuration("open-signup-config", "checkOpenSignupConfig"),
  configuration("open-signup-config", "inferAuthMethodsFromSource"),
  configuration("web-extension-manifest", "checkWebExtensionManifest"),
  configuration("language-coverage", "checkUnanalysedLanguages"),
  configuration("sfc-coverage", "checkUnassessedSfcFiles"),
  configuration("infrastructure-scope", "checkInfrastructureScope"),
  configuration("workflow-permissions", "checkWorkflowPermissions"),
  configuration("runtime-interpreter-version", "checkRuntimeVersions"),
  configuration("fn:runRegisteredConfigurationDetectors", "detectOrm"),
]);

/** The producers the context hands the root to while they run; every other producer is refused. */
export const LEGACY_ROOT_PRODUCERS: ReadonlySet<string> = new Set(LEGACY_ROOT_GRANTS.flatMap((grant) => grant.producer ?? (grant.owner.startsWith("fn:") ? [] : grant.owner)));

/**
 * Every text field a phase input or options type declares in a registry file, by what it is. A
 * directory travels as text, so a new text field fails the membrane until it is listed here as a
 * second root (with the reason the context's own root is not enough) or as something else.
 */
export const DECLARED_INPUT_STRINGS: Readonly<Record<string, { root: boolean; what: string }>> = Object.freeze({
  "src/scan/mechanical-secrets-registry.ts#SecretsInput.originalDir": { root: true, what: "Git history and a built bundle live in the directory the audit was pointed at; the context owns the tracked scan copy, which has neither." },
  "src/scan/mechanical-secrets-registry.ts#SecretsInput.bundleDir": { root: true, what: "An operator-supplied build output directory, outside the tracked scan copy by definition." },
  "src/scan/mechanical-secrets-registry.ts#SecretsInput.scopeGitRefusal": { root: false, what: "The message git gave when it refused to list the target's tracked files." },
  "src/scan/mechanical-secrets-registry.ts#SecretsInput.secretCandidateIdentity": { root: false, what: "The digest naming a pinned set of secret candidates." },
  "src/scan/mechanical-dependency-registry.ts#DependencyInput.osv.failure": { root: false, what: "Why the OSV observation did not complete." },
  "src/scan/mechanical-normalization-registry.ts#NormalizationInput.directDeps": { root: false, what: "The names of the root manifest's direct dependencies." },
  "src/scan/mechanical-semgrep-registry.ts#SemgrepInput.authGuards": { root: false, what: "Guard helper names supplied for the engagement." },
});

// GitLab #1143: every registered mechanical producer is invoked on the one shared scan context.
//
// A structural detector receives the context and the files its selector chose, and nothing else. A
// producer in another phase that still reads the target tree itself (a "legacy adapter") can obtain
// the root only through MechanicalScanContext.legacyAdapterRoot(), so it reads the tree the shared
// inventory was built from and no other. This module discovers every such grant in the live phase
// registries and holds it to the declared list below: a new producer that reads the tree by root
// fails the light suite until it is declared here, and a migrated one fails until its row is removed.
//
// What this proves and what it does not: it proves which producers are handed the root and that no
// registry input or orchestrator call carries a second one. It does not prove which files a legacy
// adapter then opens; mechanical-context-membrane.test.ts measures that for the in-process adapters
// on a planted target, and the spawned tools (Semgrep, gitleaks, TruffleHog, osv-scanner) read the
// root on their own.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { MECHANICAL_DETECTORS } from "./mechanical-detector-registry.js";

const MECHANICAL_ORCHESTRATOR_FILE = "src/scan/mechanical.ts";
const STRUCTURAL_REGISTRY_FILE = "src/scan/mechanical-detector-registry.ts";
export const PHASE_REGISTRY_FILES: readonly string[] = Object.freeze([
  "src/scan/mechanical-secrets-registry.ts",
  "src/scan/mechanical-dependency-registry.ts",
  "src/scan/mechanical-semgrep-registry.ts",
  "src/scan/mechanical-configuration-registry.ts",
  STRUCTURAL_REGISTRY_FILE,
  "src/scan/mechanical-normalization-registry.ts",
]);

const PHASE_ENTRY_POINTS = new Set([
  "runRegisteredSecretsEngines",
  "runRegisteredDependencyDetectors",
  "runRegisteredSemgrepEngines",
  "runRegisteredConfigurationDetectors",
  "runRegisteredMechanicalDetectors",
  "runRegisteredNormalizationEngines",
  "observeOsvInputs",
]);

/**
 * One place a registry hands the target root onward. `owner` is the producer id of the enclosing
 * registry definition, or `fn:<name>` for a phase-level function shared by several producers.
 * `consumer` is the function the root is passed to, or `binding:<name>` when it is kept in a local.
 */
interface LegacyRootGrant {
  registryFile: string;
  owner: string;
  consumer: string;
}

const grantKey = (grant: LegacyRootGrant): string => `${grant.registryFile}#${grant.owner}->${grant.consumer}`;

/** A second root a phase input may carry, with the reason the context's own root is not enough. */
const DECLARED_SECOND_ROOTS: Readonly<Record<string, string>> = Object.freeze({
  "src/scan/mechanical-secrets-registry.ts#SecretsInput.originalDir": "Git history and a built bundle live in the directory the audit was pointed at; the context owns the tracked scan copy, which has neither.",
  "src/scan/mechanical-secrets-registry.ts#SecretsInput.bundleDir": "An operator-supplied build output directory, outside the tracked scan copy by definition.",
});

const configuration = (owner: string, consumer: string): LegacyRootGrant => ({ registryFile: "src/scan/mechanical-configuration-registry.ts", owner, consumer });
const dependency = (owner: string, consumer: string): LegacyRootGrant => ({ registryFile: "src/scan/mechanical-dependency-registry.ts", owner, consumer });

/** Every producer still handed the root, MEASURED by discoverLegacyRootGrants on this tree. Shrink it as producers move to context-owned selections. */
const LEGACY_ROOT_GRANTS: readonly LegacyRootGrant[] = Object.freeze([
  { registryFile: "src/scan/mechanical-secrets-registry.ts", owner: "fn:runSecretsEngine", consumer: "scanSecrets" },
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
  { registryFile: "src/scan/mechanical-semgrep-registry.ts", owner: "fn:runSemgrepEngine", consumer: "binding:scanDir" },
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

function parse(file: string, text: string): ts.SourceFile {
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
}

function calleeName(expression: ts.Expression): string {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text;
  return "(computed)";
}

function producerIdOf(node: ts.ObjectLiteralExpression): string | undefined {
  for (const property of node.properties) {
    if (ts.isPropertyAssignment(property) && ts.isIdentifier(property.name) && property.name.text === "id" && ts.isStringLiteralLike(property.initializer)) return property.initializer.text;
  }
  return undefined;
}

function ownerOf(node: ts.Node): string {
  let functionName: string | undefined;
  for (let current: ts.Node | undefined = node.parent; current; current = current.parent) {
    if (ts.isObjectLiteralExpression(current)) {
      const id = producerIdOf(current);
      if (id !== undefined) return id;
    }
    if (functionName === undefined && ts.isFunctionDeclaration(current) && current.name) functionName = current.name.text;
  }
  return functionName === undefined ? "(module)" : `fn:${functionName}`;
}

function consumerOf(grant: ts.CallExpression): string {
  const parent = grant.parent;
  if (ts.isCallExpression(parent) && parent.arguments.includes(grant)) return calleeName(parent.expression);
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return `binding:${parent.name.text}`;
  return "(expression)";
}

function discoverLegacyRootGrants(read: (file: string) => string): LegacyRootGrant[] {
  const grants = new Map<string, LegacyRootGrant>();
  for (const registryFile of [...PHASE_REGISTRY_FILES, MECHANICAL_ORCHESTRATOR_FILE]) {
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "legacyAdapterRoot") {
        const grant = { registryFile, owner: ownerOf(node), consumer: consumerOf(node) };
        grants.set(grantKey(grant), grant);
      }
      ts.forEachChild(node, visit);
    };
    visit(parse(registryFile, read(registryFile)));
  }
  return [...grants.values()].sort((a, b) => grantKey(a).localeCompare(grantKey(b)));
}

function secondRootProblems(registryFile: string, source: ts.SourceFile, seenSecondRoots: Set<string>): string[] {
  const problems: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isInterfaceDeclaration(node) && node.name.text.endsWith("Input")) {
      for (const member of node.members) {
        if (!ts.isPropertySignature(member) || !ts.isIdentifier(member.name)) continue;
        if (!/^(?:dir|root)$|(?:Dir|Root)$/.test(member.name.text)) continue;
        const key = `${registryFile}#${node.name.text}.${member.name.text}`;
        seenSecondRoots.add(key);
        if (!(key in DECLARED_SECOND_ROOTS)) problems.push(`${key}: a phase input carries a target root beside the shared context; hand the root out through context.legacyAdapterRoot()`);
      }
    }
    // The root is spelled through the grant, never read off the identity, so discovery sees every use.
    if (ts.isPropertyAccessExpression(node) && node.name.text === "root" && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "identity") {
      problems.push(`${registryFile}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}: reads identity.root directly; use context.legacyAdapterRoot() so the grant is discovered`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return problems;
}

function orchestratorProblems(source: ts.SourceFile): string[] {
  const problems: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && PHASE_ENTRY_POINTS.has(node.expression.text)) {
      const inspect = (child: ts.Node): void => {
        if (ts.isIdentifier(child) && (child.text === "scanDir" || child.text === "dir")) {
          const parent = child.parent;
          const declaredSecondRoot = child.text === "dir" && ts.isPropertyAssignment(parent) && parent.initializer === child
            && ts.isIdentifier(parent.name) && parent.name.text === "originalDir";
          const propertyName = (ts.isPropertyAssignment(parent) && parent.name === child) || (ts.isPropertyAccessExpression(parent) && parent.name === child);
          if (!declaredSecondRoot && !(propertyName && child.text !== "scanDir")) {
            problems.push(`${MECHANICAL_ORCHESTRATOR_FILE}:${source.getLineAndCharacterOfPosition(child.getStart()).line + 1}: ${(node.expression as ts.Identifier).text} is passed the target root \`${child.text}\` beside the shared context`);
          }
        }
        ts.forEachChild(child, inspect);
      };
      node.arguments.forEach(inspect);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return problems;
}

const FILESYSTEM_MODULE = /^(?:node:)?(?:fs|fs\/promises|child_process)$|(?:^|\/)fs-walk\.js$/;

function filesystemImports(file: string, text: string): string[] {
  return parse(file, text).statements.flatMap((statement) => ts.isImportDeclaration(statement) && !statement.importClause?.isTypeOnly
    && ts.isStringLiteral(statement.moduleSpecifier) && FILESYSTEM_MODULE.test(statement.moduleSpecifier.text) ? [statement.moduleSpecifier.text] : []);
}

/**
 * Problems with how the live registries hand the shared context to their producers. Empty means:
 * no phase input or orchestrator call carries a root of its own beyond the declared second roots,
 * every root grant is declared, no declaration is stale, and no structural detector is granted the
 * root or imports a filesystem or process module directly (a module it imports may still; that is
 * not followed here). `read` replaces the source of a repository file, for controls.
 */
export function validateContextMembrane(repoRoot: string, read: (file: string) => string = (file) => readFileSync(join(repoRoot, file), "utf8")): string[] {
  const declared = LEGACY_ROOT_GRANTS;
  const problems: string[] = [];
  const seenSecondRoots = new Set<string>();
  for (const registryFile of PHASE_REGISTRY_FILES) problems.push(...secondRootProblems(registryFile, parse(registryFile, read(registryFile)), seenSecondRoots));
  for (const key of Object.keys(DECLARED_SECOND_ROOTS)) if (!seenSecondRoots.has(key)) problems.push(`${key}: declared second root is no longer a field of that input; remove its row`);
  problems.push(...orchestratorProblems(parse(MECHANICAL_ORCHESTRATOR_FILE, read(MECHANICAL_ORCHESTRATOR_FILE))));
  const discovered = discoverLegacyRootGrants(read);
  const discoveredKeys = new Set(discovered.map(grantKey));
  const declaredKeys = new Set(declared.map(grantKey));
  for (const grant of discovered) {
    if (grant.registryFile === STRUCTURAL_REGISTRY_FILE || grant.registryFile === MECHANICAL_ORCHESTRATOR_FILE) {
      problems.push(`${grantKey(grant)}: ${grant.registryFile === STRUCTURAL_REGISTRY_FILE ? "a structural detector consumes the context's selections and is never handed the target root" : "the orchestrator hands out no target root; a phase registry asks the context for it"}`);
    } else if (!declaredKeys.has(grantKey(grant))) {
      problems.push(`${grantKey(grant)}: producer is handed the target root but is not a declared legacy adapter; consume a context-owned selection, or declare the grant in LEGACY_ROOT_GRANTS`);
    }
  }
  for (const key of declaredKeys) if (!discoveredKeys.has(key)) problems.push(`${key}: declared legacy root grant no longer exists; remove its row`);
  for (const file of [...new Set(MECHANICAL_DETECTORS.map((definition) => definition.implementation.file))].sort()) {
    for (const module of filesystemImports(file, read(file))) problems.push(`${file}: structural detector implementation imports ${module}; it reads the target only through the context's selections`);
  }
  return problems;
}

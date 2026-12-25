// GitLab #1143: every registered mechanical producer is invoked on the one shared scan context.
//
// A structural detector receives the context and the files its selector chose, and nothing else. A
// producer in another phase that still reads the target tree itself (a "legacy adapter") obtains
// the root from the context. Two things hold that, and they hold different parts.
//
// At run time (mechanical-context.ts): each registry runs every producer callback inside
// context.asProducer, and the context refuses the root, by the grant method or by identity.root and
// by any spelling, from the registry or from an implementation file, to a producer that is not in
// LEGACY_ROOT_PRODUCERS (mechanical-root-grants.ts). A structural detector is always refused. The
// refusal is an error at scan time. The light suite sees it for the producers its planted-target
// run exercises: mechanical-context-membrane.test.ts requires the producers that took the root
// there to equal the declared ones exactly, less three it names that the run does not exercise.
//
// Statically (this module, run by validateMechanicalEngineRegistry): in the six phase-registry
// files the root is asked for only as `<context>.legacyAdapterRoot()`; each such call is discovered
// and held to LEGACY_ROOT_GRANTS in both directions; no `root` property is read and the method is
// not aliased, destructured or reached by element access; every `.invoke(` sits inside
// asProducer, whose grant decision is the declared list's (`false` for a structural detector); every text field an `*Input` or `*Options` interface declares directly, or one inline
// object level down, is listed in DECLARED_INPUT_STRINGS in both directions; the orchestrator
// passes no `scanDir` or `dir` identifier to a phase; and no structural implementation file
// imports a filesystem or process module.
//
// Phase preparation (code of a registry file that runs outside a producer callback, such as
// dependencyState) runs inside context.asPreparation under the `fn:` name its rows are declared by
// (GitLab #2117): the context refuses the root to one that is not declared and records each access
// against that name, and this module holds every such grant to its scope. The scopes are kept per
// asynchronous call chain, so a read outside any scope is never taken for a pending producer's.
//
// What neither part holds (carried on GitLab #2117):
// - A read of the root outside every scope (the session's identity check, a direct caller of the
//   context) is recorded as "(outside a producer)" and allowed.
// - A producer's implementation file that reaches the root by an alias or a copy of the identity
//   (the direct spellings are held by implementationRootProblems) is refused when a run gives the
//   producer something to examine; the test names the producers neither measured target does.
// - A directory carried inside a named type an input refers to (not an inline one), returned by a
//   function-typed field, or passed by the orchestrator under another variable name is not seen.
// - Which files a legacy adapter then opens is measured by the test for the in-process phases only;
//   the spawned tools (Semgrep, gitleaks, TruffleHog, osv-scanner) read the root on their own.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { MECHANICAL_DETECTORS } from "./mechanical-detector-registry.js";
import { DECLARED_INPUT_STRINGS, LEGACY_ROOT_GRANTS, type LegacyRootGrant } from "./mechanical-root-grants.js";

const MECHANICAL_ORCHESTRATOR_FILE = "src/scan/mechanical.ts";
const STRUCTURAL_REGISTRY_FILE = "src/scan/mechanical-detector-registry.ts";
const CONFIGURATION_REGISTRY_FILE = "src/scan/mechanical-configuration-registry.ts";
// The phases whose every producer consumes context-owned selections: no producer of theirs is handed the target
// root, a root grant declared there is a problem, and asProducer refuses with `false`. The configuration phase
// joins them when its last three producers leave the directory form (GitLab #3578).
const ROOT_FREE_REGISTRIES: Readonly<Record<string, { producer: string; consumes: string }>> = Object.freeze({
  [STRUCTURAL_REGISTRY_FILE]: { producer: "a structural detector", consumes: "the context's selections" },
});
export const PHASE_REGISTRY_FILES: readonly string[] = Object.freeze([
  "src/scan/mechanical-secrets-registry.ts",
  "src/scan/mechanical-dependency-registry.ts",
  "src/scan/mechanical-semgrep-registry.ts",
  CONFIGURATION_REGISTRY_FILE,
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

const grantKey = (grant: LegacyRootGrant): string => `${grant.registryFile}#${grant.owner}->${grant.consumer}`;

function parse(file: string, text: string): ts.SourceFile {
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
}

function calleeName(expression: ts.Expression): string {
  if (ts.isIdentifier(expression)) return expression.text;
  // `realpathSync.native(root)` hands the root to realpathSync.
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text === "native" ? calleeName(expression.expression) : expression.name.text;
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
  // A preparation scope that returns the grant and nothing else (`asPreparation(name, decision, () => <grant>)`) hands
  // it to whoever takes the scope's result, so that is the consumer (GitLab #2117).
  const scope = ts.isArrowFunction(grant.parent) && grant.parent.body === grant ? grant.parent.parent : undefined;
  if (scope && ts.isCallExpression(scope) && ts.isPropertyAccessExpression(scope.expression) && scope.expression.name.text === "asPreparation" && scope.arguments[2] === grant.parent) return consumerOf(scope);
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

/** `string`, alone or in a union, array or optional; a function type or a named type is not followed. */
function carriesText(type: ts.TypeNode | undefined): boolean {
  if (!type) return false;
  if (type.kind === ts.SyntaxKind.StringKeyword) return true;
  if (ts.isUnionTypeNode(type)) return type.types.some(carriesText);
  if (ts.isArrayTypeNode(type)) return carriesText(type.elementType);
  if (ts.isParenthesizedTypeNode(type)) return carriesText(type.type);
  if (ts.isTypeOperatorNode(type)) return carriesText(type.type);
  if (ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName) && ["Array", "ReadonlyArray", "Set", "ReadonlySet"].includes(type.typeName.text)) return (type.typeArguments ?? []).some(carriesText);
  return false;
}

function inputProblems(registryFile: string, source: ts.SourceFile, seenInputStrings: Set<string>): string[] {
  const problems: string[] = [];
  const members = (owner: string, list: ts.NodeArray<ts.TypeElement>): void => {
    for (const member of list) {
      if (!ts.isPropertySignature(member) || !(ts.isIdentifier(member.name) || ts.isStringLiteral(member.name))) continue;
      const key = `${owner}.${member.name.text}`;
      if (member.type && ts.isTypeLiteralNode(member.type)) members(key, member.type.members);
      if (!carriesText(member.type)) continue;
      seenInputStrings.add(key);
      if (!(key in DECLARED_INPUT_STRINGS)) problems.push(`${key}: a phase input carries text that is not declared; a directory travels as text, so list the field in DECLARED_INPUT_STRINGS as a second root or as what it is`);
    }
  };
  const visit = (node: ts.Node): void => {
    if (ts.isInterfaceDeclaration(node) && /(?:Input|Options)$/.test(node.name.text)) members(`${registryFile}#${node.name.text}`, node.members);
    // The root is asked for as `<context>.legacyAdapterRoot()` and by no other spelling, so discovery
    // attributes every grant: no element access, no alias or destructuring of the method, and no
    // read of a `root` property (the context identity's is the same directory) in a registry file.
    const line = (): number => source.getLineAndCharacterOfPosition(node.getStart()).line + 1;
    const readsRootProperty = (ts.isPropertyAccessExpression(node) && node.name.text === "root")
      || (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent) && ((node.propertyName ?? node.name) as ts.Node).getText(source) === "root");
    if (readsRootProperty) {
      problems.push(`${registryFile}:${line()}: reads a \`root\` property, which on the context identity is the target directory; use context.legacyAdapterRoot() so the grant is discovered`);
    }
    if (ts.isIdentifier(node) && node.text === "legacyAdapterRoot"
      && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node && ts.isCallExpression(node.parent.parent) && node.parent.parent.expression === node.parent)) {
      problems.push(`${registryFile}:${line()}: takes legacyAdapterRoot without calling it on the context; discovery attributes only the direct call`);
    }
    if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && ["legacyAdapterRoot", "identity", "root"].includes(node.argumentExpression.text)) {
      problems.push(`${registryFile}:${line()}: reaches ${node.argumentExpression.text} by element access; discovery attributes only the direct call context.legacyAdapterRoot()`);
    }
    // Every producer callback runs inside context.asProducer, where the context knows who is asking.
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "invoke") {
      let scoped = false;
      for (let current: ts.Node | undefined = node.parent; current && !scoped; current = current.parent) {
        scoped = ts.isCallExpression(current) && ((ts.isIdentifier(current.expression) && current.expression.text === "scoped")
          || (ts.isPropertyAccessExpression(current.expression) && current.expression.name.text === "asProducer"));
      }
      if (!scoped && source.text.includes("MechanicalScanContext")) {
        problems.push(`${registryFile}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}: a producer is invoked outside context.asProducer, so the context has no say in whether it is handed the target root`);
      }
    }
    // Who may be handed the root is the declared list's decision and nothing else's: never, in a root-free registry.
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "asProducer") {
      const decision = node.arguments[1]?.getText(source).replace(/\s+/g, "") ?? "(none)";
      const rootFree = ROOT_FREE_REGISTRIES[registryFile];
      const expected = rootFree ? /^false$/ : /^LEGACY_ROOT_PRODUCERS\.has\(\w+\.id\)$/;
      if (!expected.test(decision)) {
        problems.push(`${registryFile}:${line()}: asProducer decides the root grant with \`${decision}\`; ${rootFree ? `${rootFree.producer} is always refused (\`false\`)` : "it is LEGACY_ROOT_PRODUCERS.has(<producer>.id)"}`);
      }
    }
    // Phase preparation enters a scope under the name its root grants are declared by, and that name is the function
    // the scope runs: the call sits in that function, or it wraps one call of it.
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "asPreparation") {
      const owner = preparationOwner(node);
      const decision = node.arguments[1]?.getText(source).replace(/\s+/g, "") ?? "(none)";
      if (owner === undefined || !(ownerOf(node) === owner || wrappedPreparation(node) === owner)) {
        problems.push(`${registryFile}:${line()}: asPreparation is not named \`fn:<function>\` after the function it sits in or the one call it wraps, so its accesses cannot be held to that function's declared rows`);
      } else if (decision !== `LEGACY_ROOT_PREPARATIONS.has(${JSON.stringify(owner)})`) {
        problems.push(`${registryFile}:${line()}: asPreparation decides the root grant with \`${decision}\`; it is LEGACY_ROOT_PREPARATIONS.has(${JSON.stringify(owner)})`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return problems;
}

/** The `fn:<name>` literal an asPreparation call is named by. */
function preparationOwner(call: ts.CallExpression): string | undefined {
  const name = call.arguments[0];
  return name && ts.isStringLiteralLike(name) && /^fn:\w+$/.test(name.text) ? name.text : undefined;
}

/** `fn:<name>` when the scope's callback is `() => name(...)` and nothing else. */
function wrappedPreparation(call: ts.CallExpression): string | undefined {
  const run = call.arguments[2];
  return run && ts.isArrowFunction(run) && ts.isCallExpression(run.body) && ts.isIdentifier(run.body.expression) ? `fn:${run.body.expression.text}` : undefined;
}

/**
 * GitLab #2117: a root grant declared for phase preparation (a `fn:` row that names no producer) is asked for
 * inside context.asPreparation under that name, so the context records it against the declared row and refuses
 * a preparation that is not declared. Either the grant sits inside the scope, or every call of its function does.
 */
function preparationProblems(registryFile: string, source: ts.SourceFile, declared: readonly LegacyRootGrant[]): string[] {
  const preparations = new Set(declared.filter((grant) => grant.registryFile === registryFile && grant.owner.startsWith("fn:") && grant.producer === undefined).map((grant) => grant.owner));
  const calls = new Map<string, { wrapped: number; bare: number }>();
  const grants: ts.CallExpression[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && preparations.has(`fn:${node.expression.text}`)) {
      const owner = `fn:${node.expression.text}`;
      const scope = ts.isArrowFunction(node.parent) && node.parent.body === node && ts.isCallExpression(node.parent.parent) ? node.parent.parent : undefined;
      const wrapped = scope !== undefined && ts.isPropertyAccessExpression(scope.expression) && scope.expression.name.text === "asPreparation" && preparationOwner(scope) === owner;
      const count = calls.get(owner) ?? { wrapped: 0, bare: 0 };
      calls.set(owner, wrapped ? { ...count, wrapped: count.wrapped + 1 } : { ...count, bare: count.bare + 1 });
    }
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "legacyAdapterRoot" && preparations.has(ownerOf(node))) grants.push(node);
    ts.forEachChild(node, visit);
  };
  visit(source);
  const problems = new Set<string>();
  for (const grant of grants) {
    const owner = ownerOf(grant);
    let inside = false;
    for (let current: ts.Node | undefined = grant.parent; current && !inside; current = current.parent) {
      inside = ts.isCallExpression(current) && ts.isPropertyAccessExpression(current.expression) && current.expression.name.text === "asPreparation" && preparationOwner(current) === owner;
    }
    const count = calls.get(owner);
    if (!inside && !(count !== undefined && count.wrapped > 0 && count.bare === 0)) {
      problems.add(`${registryFile}#${owner}: phase preparation asks for the target root outside context.asPreparation(${JSON.stringify(owner)}, ...), so the context cannot hold it to its declared rows`);
    }
  }
  return [...problems];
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
 * GitLab #2117: no implementation file a registered producer names asks a scan context for the target root
 * by the grant's name or as `identity.root`; a declared adapter is handed the root by its registry. This is
 * the static half for the direct spellings. An alias or a copy of the identity is decided when the producer
 * runs, by the context's refusal.
 */
export function implementationRootProblems(files: readonly string[], read: (file: string) => string): string[] {
  const problems: string[] = [];
  for (const file of [...new Set(files)].filter((candidate) => !PHASE_REGISTRY_FILES.includes(candidate)).sort()) {
    const source = parse(file, read(file));
    const visit = (node: ts.Node): void => {
      const asksByName = (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) && node.text === "legacyAdapterRoot";
      const asksByIdentity = ts.isPropertyAccessExpression(node) && node.name.text === "root"
        && ((ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "identity") || (ts.isIdentifier(node.expression) && node.expression.text === "identity"));
      if (asksByName || asksByIdentity) {
        problems.push(`${file}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}: a producer's implementation asks the scan context for the target root (${asksByName ? "legacyAdapterRoot" : "identity.root"}); consume a context-owned selection, or take the root from a registry that declares the grant`);
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return problems;
}

/**
 * Problems with how the live registries hand the shared context to their producers. Empty means:
 * no phase input or orchestrator call carries a root of its own beyond the declared second roots,
 * every root grant is declared, no declaration is stale, and no structural detector is granted the
 * root or imports a filesystem or process module directly (a module it imports may still; that is
 * not followed here). `read` replaces the source of a repository file, and `declared` the declared list, for controls.
 */
export function validateContextMembrane(repoRoot: string, read: (file: string) => string = (file) => readFileSync(join(repoRoot, file), "utf8"), declared: readonly LegacyRootGrant[] = LEGACY_ROOT_GRANTS): string[] {
  const problems: string[] = [];
  const seenInputStrings = new Set<string>();
  for (const registryFile of PHASE_REGISTRY_FILES) {
    const source = parse(registryFile, read(registryFile));
    problems.push(...inputProblems(registryFile, source, seenInputStrings), ...preparationProblems(registryFile, source, declared));
  }
  for (const key of Object.keys(DECLARED_INPUT_STRINGS)) if (!seenInputStrings.has(key)) problems.push(`${key}: declared text field is no longer a field of that input; remove its row`);
  problems.push(...orchestratorProblems(parse(MECHANICAL_ORCHESTRATOR_FILE, read(MECHANICAL_ORCHESTRATOR_FILE))));
  const discovered = discoverLegacyRootGrants(read);
  const discoveredKeys = new Set(discovered.map(grantKey));
  const declaredKeys = new Set(declared.map(grantKey));
  for (const grant of discovered) {
    const rootFree = ROOT_FREE_REGISTRIES[grant.registryFile];
    if (rootFree || grant.registryFile === MECHANICAL_ORCHESTRATOR_FILE) {
      problems.push(`${grantKey(grant)}: ${rootFree ? `${rootFree.producer} consumes ${rootFree.consumes} and is never handed the target root` : "the orchestrator hands out no target root; a phase registry asks the context for it"}`);
    } else if (!declaredKeys.has(grantKey(grant))) {
      problems.push(`${grantKey(grant)}: producer is handed the target root but is not a declared legacy adapter; consume a context-owned selection, or declare the grant in LEGACY_ROOT_GRANTS`);
    }
  }
  for (const key of declaredKeys) if (!discoveredKeys.has(key)) problems.push(`${key}: declared legacy root grant no longer exists; remove its row`);
  for (const grant of declared) if (ROOT_FREE_REGISTRIES[grant.registryFile]) problems.push(`${grantKey(grant)}: a root grant is declared in a registry whose producers are never handed the target root; remove its row`);
  for (const file of [...new Set(MECHANICAL_DETECTORS.map((definition) => definition.implementation.file))].sort()) {
    for (const module of filesystemImports(file, read(file))) problems.push(`${file}: structural detector implementation imports ${module}; it reads the target only through the context's selections`);
  }
  return problems;
}

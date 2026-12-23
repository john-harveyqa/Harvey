// #1778: discovery conserves actual child_process calls into individually audited policy rows.
// Source hashes and runtime-test anchors bind that audit; this is not a control-flow proof or
// a claim that a nearby guard protects a call. Guard bypasses remain the owning runtime tests.
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readEntriesLstatSafe } from "./fs-walk.js";

const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));
const POLICY_PATH = "src/secret-spawn-policy.json";
const PRIMITIVES = ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"] as const;
type Primitive = typeof PRIMITIVES[number];
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const TEST_FILE = /\.(?:test|spec|test-d|spec-d)\.[cm]?[jt]sx?$/;
const DECLARATION_FILE = /\.d\.[cm]?ts$/;
const OMIT_DIRECTORIES = new Set(["node_modules", "__tests__", "tests", "__fixtures__", "fixtures", "test-fixtures"]);
const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
const slash = (path: string): string => path.split(sep).join("/");

interface SpawnCall {
  path: string;
  symbol: string;
  primitive: Primitive;
  callKey: string;
  reviewedSourceSha256: string;
  line: number;
  callee: string;
  commandExpression: string;
  argvExpression: string;
  callExpression: string;
}
interface EmbeddedTemplate { templateKey: string; path: string; symbol: string; templateSha256: string; calls: SpawnCall[] }
interface SpawnCensus {
  files: { path: string; sourceSha256: string }[];
  /** Host-source calls only; embedded template launchers are counted in `templates`. */
  calls: SpawnCall[];
  templates: EmbeddedTemplate[];
  /** GitLab #2084: every program-execution sink and the program it resolves to. */
  sinks: ProgramSink[];
  errors: string[];
}
interface SourceAnchor { path: string; sourceSha256: string }
interface SymbolAnchor extends SourceAnchor { symbol: string }
interface TemplatePolicyEntry {
  templateKey: string;
  path: string;
  symbol: string;
  templateSha256: string;
  fingerprintVersion: typeof FINGERPRINT_VERSION;
  callKeys: string[];
  inputConstructor: SymbolAnchor;
  guard: SymbolAnchor;
  consumer: SymbolAnchor;
  reason: string;
  provenance: { reviewer: string; evidence: string };
  falsifier: string;
  runtimeTests: (SourceAnchor & { name: string; gate: "ordinary" | "physical-docker" })[];
}
interface PolicyEntry {
  path: string;
  symbol: string;
  primitive: Primitive;
  callKey: string;
  argvSource: string;
  disposition: "guarded" | "no-target-secret";
  reason: string;
  provenance: { reviewer: string; evidence: string; inputs: SourceAnchor[] };
  falsifier: string;
  reviewedSourceSha256: string;
  fingerprintVersion: typeof FINGERPRINT_VERSION;
  guard?: SourceAnchor & { symbol: string };
  runtimeTests?: (SourceAnchor & { name: string })[];
}
interface SpawnPolicy { schemaVersion: 1; sourceRoot: "src"; entries: PolicyEntry[]; templates?: TemplatePolicyEntry[] }
type ModuleKind = "child_process" | "util" | "module" | "process" | "url";
type BoundValue =
  | { kind: "global" }
  | { kind: "namespace"; module: ModuleKind; esmNamespace?: boolean }
  | { kind: "primitive"; primitive: Primitive }
  | { kind: "promisify" | "require" | "createRequire" | "URL" | "pathToFileURL" | "fileURL" | "fileSpecifier" }
  | { kind: "promise"; module: ModuleKind }
  | { kind: "unknown"; reason: string };

function productionPaths(root: string): string[] {
  const paths: string[] = [];
  function walk(directory: string): void {
    for (const entry of readEntriesLstatSafe(directory).sort((a, b) => a.name.localeCompare(b.name))) {
      if (OMIT_DIRECTORIES.has(entry.name)) continue;
      const absolute = entry.path;
      if (entry.isSymbolicLink) throw new Error(`Unreviewed source symlink: ${slash(relative(root, absolute))}`);
      if (entry.isDirectory) walk(absolute);
      else if (entry.isFile && SOURCE_EXTENSIONS.has(extname(entry.name)) && !TEST_FILE.test(entry.name) && !DECLARATION_FILE.test(entry.name)) paths.push(slash(relative(root, absolute)));
    }
  }
  walk(join(root, "src"));
  return paths.sort();
}

function parsedSource(path: string, text: string): { source: ts.SourceFile; checker: ts.TypeChecker; syntaxErrors: readonly ts.Diagnostic[] } {
  // An embedded template key (`file.ts#template:NAME`) has no source extension; parse it as CommonJS.
  const filename = resolve("/spawn-policy-source", SOURCE_EXTENSIONS.has(extname(path)) ? path : `${path}.cjs`);
  // Node files have a module scope, including CommonJS. Script-mode globalThis has a
  // synthetic TS symbol that otherwise hides a real top-level lexical shadow.
  const options: ts.CompilerOptions = { target: ts.ScriptTarget.Latest, module: ts.ModuleKind.ESNext, moduleDetection: ts.ModuleDetectionKind.Force, allowJs: true, noLib: true, noResolve: true, types: [] };
  const host = ts.createCompilerHost(options);
  host.fileExists = (name) => name === filename;
  host.readFile = (name) => name === filename ? text : undefined;
  const program = ts.createProgram([filename], options, host);
  const source = program.getSourceFile(filename)!;
  return { source, checker: program.getTypeChecker(), syntaxErrors: program.getSyntacticDiagnostics(source) };
}

// Fingerprint version 2 (GitLab #1895): a source anchor binds the SHA-256 of its AST printed with
// comments removed, by the printer call keys already use. A comment edit, or a whitespace edit that
// keeps each block on one line or several, leaves the audit valid; any token change, a shebang
// included, still makes the row stale. A `//` inside a string is a token, not a comment. A non-source
// anchor (SQL, JSON) or a source the parser rejects binds its raw bytes, as version 1 did for every
// anchor. Not covered: a spawn whose argv embeds a function's own text (`fn.toString()`) would see a
// comment edit that this fingerprint ignores, so such an input must be bound some other way.
const FINGERPRINT_VERSION = 2;
const fingerprints = new Map<string, string>();
function sourceFingerprint(path: string, text: string, parsed?: { source: ts.SourceFile; syntaxErrors: readonly ts.Diagnostic[] }): string {
  if (!SOURCE_EXTENSIONS.has(extname(path))) return sha256(text);
  const key = `${path}\0${sha256(text)}`;
  let fingerprint = fingerprints.get(key);
  if (fingerprint === undefined) {
    // The printer keeps a literal's source spelling ('a' vs "a", 0x10 vs 16) only for a node with a
    // parent pointer, and parsedSource's program.getTypeChecker() call is what binds those pointers.
    // Parse without it and the printer normalises literals, so a large share of the policy's anchors go
    // stale at once (GitLab #1899); keep the checker call or set parent nodes some other way.
    const { source, syntaxErrors } = parsed ?? parsedSource(path, text);
    fingerprint =syntaxErrors.length > 0 ? sha256(text) : sha256(ts.createPrinter({ removeComments: true }).printFile(source));
    fingerprints.set(key, fingerprint);
  }
  return fingerprint;
}

function unwrap(node: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
}

function propertyName(node: ts.Node | undefined): string | undefined {
  return node && (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) ? node.text : undefined;
}

function printed(source: ts.SourceFile, node: ts.Node): string {
  return ts.createPrinter({ removeComments: true }).printNode(ts.EmitHint.Unspecified, node, source).trim();
}

function functionName(node: ts.Node, source: ts.SourceFile): string | undefined {
  if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) return node.name?.text ?? "<anonymous-class>";
  if (ts.isConstructorDeclaration(node)) return "constructor";
  if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) return propertyName(node.name) ?? `<computed:${sha256(printed(source, node.name)).slice(0, 16)}>`;
  if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) {
    if (node.name) return node.name.text;
  } else if (!ts.isArrowFunction(node)) return undefined;
  const parent = node.parent;
  if (ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent)) return propertyName(parent.name) ?? "<binding-function>";
  if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return `<callback:${printed(source, parent.expression)}:${parent.arguments?.indexOf(node as ts.Expression) ?? -1}>`;
  return "<anonymous-function>";
}

function containingSymbol(node: ts.Node, source: ts.SourceFile, includeSelf = false): string {
  const names: string[] = [];
  for (let parent: ts.Node | undefined = includeSelf ? node : node.parent; parent && !ts.isSourceFile(parent); parent = parent.parent) {
    const name = functionName(parent, source);
    if (name) names.unshift(name);
  }
  return names.join(".") || "<module>";
}

function scanSource(path: string, text: string, parsed = parsedSource(path, text)): { calls: SpawnCall[]; errors: string[] } {
  const { source, checker, syntaxErrors } = parsed;
  const memo = new Map<ts.Symbol, BoundValue | undefined>();
  const active = new Set<ts.Symbol>();
  const calls: SpawnCall[] = [];
  const errors = new Set(syntaxErrors.map((diagnostic) => `${path}: Unparsed source: ${ts.flattenDiagnosticMessageText(diagnostic.messageText, " ")}`));
  const occurrences = new Map<string, number>();
  // The walk resolves each identifier once per enclosing property-access link and once more as a
  // node of its own; a name resolves identically every time, so look it up once (GitLab #1672).
  const symbols = new Map<ts.Node, ts.Symbol | undefined>();
  const symbolAt = (node: ts.Node): ts.Symbol | undefined => {
    if (!symbols.has(node)) symbols.set(node, checker.getSymbolAtLocation(node));
    return symbols.get(node);
  };
  const childValue =(value: BoundValue | undefined): boolean => value?.kind === "primitive" || value?.kind === "unknown" || ((value?.kind === "namespace" || value?.kind === "promise") && value.module === "child_process");
  const loaderValue = (value: BoundValue | undefined): boolean => value?.kind === "global" || value?.kind === "require" || value?.kind === "createRequire" || ((value?.kind === "namespace" || value?.kind === "promise") && (value.module === "process" || value.module === "module"));
  const watchedValue = (value: BoundValue | undefined): boolean => childValue(value) || loaderValue(value);
  const error = (node: ts.Node, message: string): void => { errors.add(`${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}: ${message}`); };
  function moduleValue(name: string | undefined, esmNamespace = false): BoundValue | undefined {
    const module = name?.replace(/^node:/, "");
    return ["child_process", "util", "module", "process", "url"].includes(module ?? "") ? { kind: "namespace", module: module as ModuleKind, esmNamespace } : undefined;
  }
  function member(value: BoundValue | undefined, name: string | undefined): BoundValue | undefined {
    if (value?.kind === "global") {
      if (name === "globalThis" || name === "global") return value;
      if (name === "process" || name === "module") return { kind: "namespace", module: name };
      if (name === "require" || name === "URL") return { kind: name };
      if (name === undefined) return { kind: "unknown", reason: "Unresolved native global member can hide a child_process loader" };
    }
    if (value?.kind === "namespace") {
      // A builtin ESM namespace's default is the CommonJS value, not another ESM namespace.
      if (name === "default") return value.esmNamespace ? { kind: "namespace", module: value.module } : { kind: "unknown", reason: "Unsupported default member on a CommonJS builtin value" };
      if (value.module === "child_process") return PRIMITIVES.includes(name as Primitive) ? { kind: "primitive", primitive: name as Primitive } : { kind: "unknown", reason: `Unknown child_process member ${name ?? "<dynamic>"}` };
      if (value.module === "util" && name === "promisify") return { kind: "promisify" };
      if (value.module === "module" && name === "createRequire") return { kind: "createRequire" };
      if ((value.module === "module" && name === "require") || (value.module === "process" && name === "getBuiltinModule")) return { kind: "require" };
      if (value.module === "process" && name === "mainModule") return { kind: "namespace", module: "module" };
      if (value.module === "module" && ["_load", "Module", "constructor", "prototype"].includes(name ?? "")) return { kind: "unknown", reason: "Unsupported native loader module indirection" };
      if ((value.module === "process" || value.module === "module") && name === undefined) return { kind: "unknown", reason: "Unresolved native loader member can hide child_process" };
      if (value.module === "url" && (name === "URL" || name === "pathToFileURL")) return { kind: name };
    }
    // Treat a bound loader's call/apply/bind or dynamic property as unresolved indirection.
    // require.resolve returns a module name, not an executable loader value.
    if ((value?.kind === "require" || value?.kind === "createRequire") && name !== "resolve") return { kind: "unknown", reason: "Unsupported member access on a native loader" };
    if (value?.kind === "promise" && loaderValue(value)) return { kind: "unknown", reason: "Unsupported member access on a native loader promise" };
    if (value?.kind === "fileURL" && (name === "href" || name === "pathname")) return { kind: "fileSpecifier" };
    if (childValue(value)) return { kind: "unknown", reason: "Unsupported member access on a child_process value" };
    return undefined;
  }
  function constantString(expression: ts.Expression | undefined, seen = new Set<ts.Symbol>()): string | undefined {
    if (!expression) return undefined;
    const node = unwrap(expression);
    if (ts.isStringLiteralLike(node)) return node.text;
    if (ts.isPropertyAccessExpression(node)) {
      if (ts.isMetaProperty(node.expression) && node.expression.keywordToken === ts.SyntaxKind.ImportKeyword && node.name.text === "url") return pathToFileURL(source.fileName).href;
      const object = unwrap(node.expression);
      if (ts.isNewExpression(object) && expressionValue(object.expression)?.kind === "URL" && (node.name.text === "href" || node.name.text === "pathname")) {
        const input = constantString(object.arguments?.[0], new Set(seen));
        const base = constantString(object.arguments?.[1], new Set(seen));
        if (input !== undefined && (object.arguments?.length === 1 || base !== undefined)) {
          try { return new URL(input, base)[node.name.text]; } catch { return undefined; }
        }
      }
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = constantString(node.left, seen), right = constantString(node.right, seen);
      return left !== undefined && right !== undefined ? left + right : undefined;
    }
    if (ts.isIdentifier(node)) {
      const symbol = symbolAt(node);
      if (symbol && !seen.has(symbol)) {
        const declaration = symbol.valueDeclaration;
        if (declaration && ts.isVariableDeclaration(declaration) && (declaration.parent.flags & ts.NodeFlags.Const)) return constantString(declaration.initializer, new Set([...seen, symbol]));
      }
    }
    return undefined;
  }
  function symbolValue(symbol: ts.Symbol | undefined): BoundValue | undefined {
    if (!symbol || active.has(symbol)) return undefined;
    if (memo.has(symbol)) return memo.get(symbol);
    active.add(symbol);
    let value: BoundValue | undefined;
    for (const declaration of symbol.declarations ?? []) {
      if (ts.isImportSpecifier(declaration)) {
        const clause = declaration.parent.parent;
        if (!declaration.isTypeOnly && !clause.isTypeOnly) value = member(moduleValue(constantString(clause.parent.moduleSpecifier), true), (declaration.propertyName ?? declaration.name).text);
      } else if (ts.isNamespaceImport(declaration)) {
        const clause = declaration.parent;
        if (!clause.isTypeOnly) value = moduleValue(constantString(clause.parent.moduleSpecifier), true);
      } else if (ts.isImportClause(declaration)) {
        if (!declaration.isTypeOnly) value = member(moduleValue(constantString(declaration.parent.moduleSpecifier), true), "default");
      } else if (ts.isImportEqualsDeclaration(declaration) && ts.isExternalModuleReference(declaration.moduleReference)) {
        if (!declaration.isTypeOnly) value = moduleValue(constantString(declaration.moduleReference.expression));
      } else if (ts.isVariableDeclaration(declaration) && declaration.initializer) {
        value = expressionValue(declaration.initializer);
      } else if (ts.isBindingElement(declaration) && ts.isObjectBindingPattern(declaration.parent)) {
        const owner = declaration.parent.parent;
        if (ts.isVariableDeclaration(owner) && owner.initializer) {
          const original = expressionValue(owner.initializer);
          value = declaration.dotDotDotToken && watchedValue(original) ? { kind: "unknown", reason: "Child_process or native loader rest binding escapes discovery" } : member(original, propertyName(declaration.propertyName ?? declaration.name));
        }
      } else if (ts.isShorthandPropertyAssignment(declaration)) {
        value = symbolValue(checker.getShorthandAssignmentValueSymbol(declaration));
      } else if (ts.isExportSpecifier(declaration)) {
        value = symbolValue(checker.getExportSpecifierLocalTargetSymbol(declaration));
      } else if (ts.isParameter(declaration) && declaration.initializer && watchedValue(expressionValue(declaration.initializer))) {
        value = { kind: "unknown", reason: "Child_process value supplied as an overridable parameter default" };
      }
      if (value) break;
    }
    active.delete(symbol);
    memo.set(symbol, value);
    return value;
  }
  function expressionValue(expression: ts.Expression): BoundValue | undefined {
    const node = unwrap(expression);
    if (ts.isIdentifier(node)) {
      const symbol = symbolAt(node);
      // TypeScript gives CommonJS require a synthetic symbol with no declarations in JS.
      // Real lexical shadows have declarations and must never become native loaders.
      const unbound = !symbol?.declarations?.length;
      if (unbound && node.text === "require") return { kind: "require" };
      if (unbound && node.text === "URL") return { kind: "URL" };
      if (unbound && (node.text === "globalThis" || node.text === "global")) return { kind: "global" };
      if (unbound && (node.text === "module" || node.text === "process")) return { kind: "namespace", module: node.text };
      return symbolValue(symbol);
    }
    if (ts.isPropertyAccessExpression(node)) return member(expressionValue(node.expression), node.name.text);
    if (ts.isElementAccessExpression(node)) return member(expressionValue(node.expression), constantString(node.argumentExpression));
    if (ts.isAwaitExpression(node)) {
      const value = expressionValue(node.expression);
      return value?.kind === "promise" ? { kind: "namespace", module: value.module, esmNamespace: true } : value;
    }
    if (ts.isCallExpression(node)) {
      const callee = expressionValue(node.expression);
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword || callee?.kind === "require") {
        const name = constantString(node.arguments[0]);
        // Preserve the file-module classification of a symbol-bound pathToFileURL result
        // when its filename is computed dynamically.
        if (name === undefined && node.arguments[0] && expressionValue(node.arguments[0])?.kind === "fileSpecifier") return undefined;
        if (name === undefined) return { kind: "unknown", reason: "Unresolved dynamic module loader can hide child_process" };
        const value = moduleValue(name);
        return node.expression.kind === ts.SyntaxKind.ImportKeyword && value?.kind === "namespace" ? { kind: "promise", module: value.module } : value;
      }
      if (callee?.kind === "createRequire") return { kind: "require" };
      if (callee?.kind === "pathToFileURL") return { kind: "fileURL" };
      if (callee?.kind === "promisify" && node.arguments[0]) {
        const value = expressionValue(node.arguments[0]);
        return value?.kind === "primitive" ? value : childValue(value) ? { kind: "unknown", reason: "Unsupported promisified child_process value" } : undefined;
      }
    }
    return undefined;
  }
  function declarationName(node: ts.Identifier): boolean {
    const parent = node.parent;
    return ts.isImportSpecifier(parent) || ts.isNamespaceImport(parent) || ts.isImportClause(parent) || ts.isImportEqualsDeclaration(parent)
      || ((ts.isVariableDeclaration(parent) || ts.isBindingElement(parent) || ts.isParameter(parent)) && (parent.name === node || (ts.isBindingElement(parent) && parent.propertyName === node)))
      || ((ts.isPropertyAccessExpression(parent) || ts.isPropertyAssignment(parent) || ts.isMethodDeclaration(parent) || ts.isPropertyDeclaration(parent)) && parent.name === node);
  }
  function permittedUse(node: ts.Expression, value: BoundValue): boolean {
    const parent = node.parent;
    if (ts.isTypeOfExpression(parent)) return true;
    if (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isTypeAssertionExpression(parent) || ts.isNonNullExpression(parent) || ts.isSatisfiesExpression(parent) || ts.isAwaitExpression(parent)) return true;
    if ((ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === node) return true;
    if (ts.isCallExpression(parent)) {
      if (parent.expression === node) return value.kind === "primitive" || value.kind === "require" || value.kind === "createRequire";
      if (parent.arguments[0] === node && expressionValue(parent.expression)?.kind === "promisify" && value.kind === "primitive") return true;
    }
    if (ts.isVariableDeclaration(parent) && parent.initializer === node) {
      const statement = parent.parent.parent;
      if (ts.isVariableStatement(statement) && statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)) return false;
      if (ts.isIdentifier(parent.name)) return true;
      return ts.isObjectBindingPattern(parent.name) && parent.name.elements.every((element) => {
        if (element.dotDotDotToken || element.initializer || !ts.isIdentifier(element.name)) return false;
        const name = propertyName(element.propertyName ?? element.name);
        const selected = member(value, name);
        return loaderValue(value) ? name !== undefined && selected?.kind !== "unknown" : selected?.kind === "primitive" || (value.kind === "namespace" && value.esmNamespace === true && name === "default");
      });
    }
    return ts.isExpressionStatement(parent) && (value.kind === "namespace" || value.kind === "global");
  }
  function visit(node: ts.Node): void {
    if (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference) && childValue(moduleValue(constantString(node.moduleReference.expression))) && node.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)) error(node, "Child_process re-export escapes discovery");
    if (ts.isTypeNode(node) || ts.isImportDeclaration(node) || ts.isImportEqualsDeclaration(node)) return;
    if (ts.isExportDeclaration(node) && !node.isTypeOnly) {
      const value = moduleValue(constantString(node.moduleSpecifier as ts.Expression | undefined), true);
      const clause = node.exportClause;
      const nativeExport = !clause || ts.isNamespaceExport(clause)
        ? watchedValue(value)
        : clause.elements.some((element) => !element.isTypeOnly && watchedValue(member(value, (element.propertyName ?? element.name).text)));
      if (nativeExport) error(node, "Child_process or native loader re-export escapes discovery");
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const value = expressionValue(node.expression);
      if (value?.kind === "primitive" && ts.isCallExpression(node)) {
        const symbol = containingSymbol(node, source);
        const callExpression = printed(source, node);
        const base = `${path}#${symbol}:${value.primitive}:${sha256(callExpression).slice(0, 16)}`;
        const occurrence = (occurrences.get(base) ?? 0) + 1;
        occurrences.set(base, occurrence);
        const argvIndex = value.primitive === "exec" || value.primitive === "execSync" ? 0 : 1;
        calls.push({ path, symbol, primitive: value.primitive, callKey: `${base}:${occurrence}`, reviewedSourceSha256: sourceFingerprint(path, text, { source, syntaxErrors }),
          line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1, callee: printed(source, node.expression),
          commandExpression: node.arguments[0] ? printed(source, node.arguments[0]) : "<omitted>",
          argvExpression: node.arguments[argvIndex] ? printed(source, node.arguments[argvIndex]) : "<omitted>", callExpression });
      } else if (childValue(value)) error(node, value?.kind === "unknown" ? value.reason : "Unsupported invocation of a child_process value");
    }
    if (ts.isExpression(node) && !(ts.isIdentifier(node) && declarationName(node))) {
      const value = expressionValue(node);
      if (value?.kind === "unknown") error(node, value.reason);
      else if (value && watchedValue(value) && !permittedUse(node, value)) error(node, `Child_process ${value.kind} value escapes an audited direct call/alias`);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return { calls, errors: [...errors].sort() };
}

// GitLab #1360: a launcher that ships as program TEXT (e.g. `node -e OBSERVER` inside a container)
// is invisible to the host AST walk above — its spawn is a string. Any string-like literal that
// loads child_process is an owned executable template: it must be one fixed literal initializing a
// named const, its text is scanned as its own source, and its calls stay out of the host count.
// 283-S1-4: and a static import of it (`import { execSync } from "node:child_process"`, `import "child_process"`).
const CHILD_LOADER = /\b(?:require|import|getBuiltinModule)\s*\(\s*(['"`])(?:node:)?child_process\1\s*\)|\b(?:from|import)\s*(['"`])(?:node:)?child_process\2/;

// GitLab #1783: the text a JavaScript string or program reads once its escapes are cooked: \xHH, \uHHHH, \u{H...}, a
// backslash before a line break (removed), and any other backslash pair (its second character). A program shipped as
// a string can spell child_process, or require, with escapes inside its own string literals and identifiers.
function cookedEscapes(text: string): string {
  return text.replace(/\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]{1,6})\}|(\r\n|[\n\r\u2028\u2029])|([\s\S]))/g, (whole, hex?: string, unit?: string, point?: string, lineBreak?: string, other?: string) => {
    if (lineBreak !== undefined) return "";
    if (other !== undefined) return other;
    const code = parseInt(hex ?? unit ?? point!, 16);
    return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
  });
}
const loadsChildProcess = (text: string): boolean => CHILD_LOADER.test(text) || CHILD_LOADER.test(cookedEscapes(text));

// A piece of a loader: a loader call whose argument starts with a quote or a part that is not static (NUL), or a piece
// of the module name. Prose such as `import(...)` or `import(s)` is neither. A construction whose static parts hold one
// is disclosed, and so is a fixed string that holds one without being a whole loader (283-R1-2): it can be joined into
// a launcher by any expression (a const name, `+=`, `.concat`, `.join`), and a fully static program can load
// child_process through an aliased require or createRequire (283-S1-4).
const LOADER_PART = /\b(?:require|import|getBuiltinModule)\s*\(\s*(?:['"`]|\0)|child_|_process\b|['"`](?:node:)?child\b/;
// The fragment test for a fixed string, which has no part that is not static: a piece that joining it to another string
// can turn into a loader. A loader call left open at the string's end (`"require('"`); the module name quoted inside
// it (`r("child_process")`, `createRequire(f)("node:child_process")`); or a piece of the name at a quoted edge, a quote
// and the name's start at the end (`"require('child_"`) or the name's end and a quote at the start (`"process')..."`).
// A require or import that already names another module (`require('next-auth/jwt')`), or `child_process` named in
// prose with no quote around it, is a whole string that joining does not turn into this loader.
const MODULE_NAMES = ["child_process", "node:child_process"];
const QUOTE = "['\"`]";
const escapeForPattern = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const NAME_STARTS = [...new Set(MODULE_NAMES.flatMap((name) => Array.from({ length: name.length }, (_, i) => name.slice(0, i + 1))))].map(escapeForPattern);
const NAME_ENDS = [...new Set(MODULE_NAMES.flatMap((name) => Array.from({ length: name.length }, (_, i) => name.slice(i))))].map(escapeForPattern);
const FIXED_FRAGMENT = new RegExp([
  String.raw`\b(?:require|import|getBuiltinModule)\s*\(\s*` + `${QUOTE}?$`,
  `${QUOTE}(?:node:)?child_process${QUOTE}`,
  `${QUOTE}(?:${NAME_STARTS.join("|")})$`,
  `^(?:${NAME_ENDS.join("|")})${QUOTE}`,
].join("|"));

// GitLab #2084: a fixed string that is itself a program and builds the module name when it runs (`require('chi' +
// 'ld_process')`, `require(['child', 'process'].join('_'))`, `import('child_' + 'process')`, a nested template) holds
// no fragment at an edge. It still names the module in pieces (a quoted `child`, or `child_` or `_process`) beside a
// loader call, which no program that loads only other modules needs to do.
const NAME_PIECE = /child_|_process\b|['"`](?:node:)?child\b/;
const LOADER_CALL = /\b(?:require|import|getBuiltinModule|createRequire)\s*\(/;

// GitLab #2084: the places where program TEXT is executed, read whatever the text spells. The fragment and piece tests
// above read what a string spells; a sink's program must instead resolve to a fixed value (bound to a template when
// it loads child_process) or be named here as unresolved, so a launcher split too finely for any text test is still
// found where it runs. Kinds: `node -e/--eval/-p/--print` argv (node, tsx, bun or deno by its command or the argv
// element before the flag), a node child with no script that reads its program from stdin, `eval`, the `Function`
// constructor, `vm` run/compile/Script/SourceTextModule, and `new Worker(program, { eval })`. Not read: a program a
// child writes to another interpreter (`sh -c`, `python -c`), and `Function` reached through a function's
// `.constructor`; both are outside this census and stated here so the bound is explicit.
type NodeArgvRead = { kind: "options" | "dash" | "eval" | "script" } | { kind: "ambiguous"; element: ts.Expression };
type SinkKind = "node-eval" | "node-stdin" | "eval" | "function-constructor" | "vm" | "worker-eval";
interface ProgramSink { path: string; line: number; kind: SinkKind; program: string; key: string }
const EVAL_FLAGS = new Set(["-e", "--eval", "-p", "--print"]);
const NODE_COMMAND = /(?:^|[\\/])(?:node|nodejs|tsx|bun|deno)(?:\.exe)?$/;
const VM_SINKS = new Set(["runInContext", "runInNewContext", "runInThisContext", "compileFunction", "Script", "SourceTextModule"]);
const STDIN_PRIMITIVES = new Set(["spawn", "spawnSync", "execFile", "execFileSync"]);
// node options known to take their value as the next argv element (312-R1-1); the module-resolution ones are those
// src/launch-diagnostics.ts admits. An option not listed here that is followed by an element other than a literal
// starting with `-` may be taking that element as its value, so the argv is unresolved (312-R2-1): a missing entry
// costs a review, never a silent pass. node never takes a `-`-led element as an option's value.
const NODE_VALUE_OPTIONS = new Set([
  "-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--input-type", "--disable-warning",
  "--env-file", "--env-file-if-exists", "--title", "--inspect-port", "--max-old-space-size", "--stack-trace-limit", "--openssl-config",
  "--redirect-warnings", "--icu-data-dir", "--diagnostic-dir", "--report-dir", "--report-directory", "--report-filename",
  "--cpu-prof-dir", "--cpu-prof-name", "--heap-prof-dir", "--heap-prof-name", "--dns-result-order", "--unhandled-rejections",
  "--watch-path", "--experimental-specifier-resolution", "--es-module-specifier-resolution", "--secure-heap", "--secure-heap-min",
  "--localstorage-file", "--trace-event-categories", "--trace-event-file-pattern",
]);
// Every production sink, resolved or not, is reviewed by key: `<file>#<kind>#<program>`, where the program is the fixed
// const it resolves to, `inline:<digest of its text>`, or `unresolved:<digest of its printed expression>`. A new sink
// fails until reviewed here, and an entry whose sink is gone fails too.
const REVIEWED_PRODUCTION_SINKS: Record<string, string | { count: number; reason: string }> = {
  "src/client-sandbox.ts#node-eval#inline:5feceb66ffc86f38": { count: 2, reason: "detectClientSandbox runs the Node binary the calling CLI itself runs with the literal program `0`, twice: once with only DYLD_PRINT_LIBRARIES set, to list the libraries it loads, and once under a Seatbelt profile holding only those with only OPENSSL_CONF=/dev/null, to prove it starts there. No client file, path or secret reaches either child (reviewed 2026-11-28, GitLab #2349, !373 373-R1-2; moved unchanged from src/scan/knip-sandbox.ts 2026-12-01, GitLab #2383)" },
  "src/port-hold.ts#worker-eval#const WORKER_SOURCE@30473d3610642ec6": "PortHolder's worker thread runs the fixed WORKER_SOURCE program in Harvey's own process: it binds and closes TCP listeners on the ports and addresses Harvey passes in workerData, one address after another, and answers through shared memory; it loads no child_process and no client file, and no secret reaches it (reviewed 2026-12-04, re-reviewed 2026-12-05 for the sequential binds, GitLab #2450, !448 448-S2-1, 448-S3-2)",
  "src/corpus-dependency-preparation.ts#node-eval#const KNIP_CONFIG_DISCOVERY_SCRIPT@8c5cee33459467f6":"fixed String.raw program run by `node --input-type=module --eval`; it reads knip's config discovery and loads no child_process (reviewed 2026-11-23, GitLab #2084)",
  "src/readiness-process-containment.ts#node-eval#template OBSERVER": "the owned OBSERVER launcher template, bound by its own templates row (reviewed 2026-11-23, GitLab #2084)",
  "src/cli/fixture-drift.ts#node-stdin#unresolved:5d9dc49565d30c75": { count: 2, reason: "execFileSync(\"node\", [builder]) twice (semgrep and gitleaks drift): builder is join(repoRoot, \"src/scan/__fixtures__/<tool>/build-corpus.mjs\"), a committed fixture builder run as a script, so node reads no program from stdin; the census reads the identifier as unresolved (312-R1-1). Reviewed 2026-11-23, GitLab #2084" },
  "src/pentest/next-auth-session.ts#node-eval#unresolved:c239e950bc2c6bd5": "mintScript(claims, cookieName): a program assembled per call from fixed lines plus JSON.stringify of the session claims and the cookie name; it loads only next-auth/jwt and writes the token to stdout, and the mint secret reaches it only through the child environment (assertNoSecretInArgv guards the argv). Reviewed 2026-11-23, GitLab #2084",
};
const reviewedSink = (error: string): boolean => Object.keys(REVIEWED_PRODUCTION_SINKS).some((key) => error.endsWith(`[sink ${key}]`));
// Sinks are compared as a multiset (312-R2-3): a reviewed key covers as many sinks as its count says (1 unless
// stated), so a further sink with the same key is a new, unreviewed one.
function sinkReviewMismatch(keys: string[], reviewed: Record<string, string | { count: number; reason: string }>): { unreviewed: string[]; stale: string[] } {
  const expected = new Map(Object.entries(reviewed).map(([key, entry]) => [key, typeof entry === "string" ? 1 : entry.count]));
  const found = new Map<string, number>();
  for (const key of keys) found.set(key, (found.get(key) ?? 0) + 1);
  const unreviewed = [...found].filter(([key, count]) => count > (expected.get(key) ?? 0)).map(([key, count]) => `${key} x${count} (reviewed x${expected.get(key) ?? 0})`);
  const stale = [...expected].filter(([key, count]) => (found.get(key) ?? 0) < count).map(([key, count]) => `${key} x${count} (found x${found.get(key) ?? 0})`);
  return { unreviewed: unreviewed.sort(), stale: stale.sort() };
}

// A production construction disclosed above is reviewed by name: its key is the file and the first 16 hex digits of the
// SHA-256 of the text it holds, so a line move keeps it and any edit to the text asks again. The production tests
// accept exactly these; a new disclosure fails until reviewed here, and an entry whose construction is gone fails too.
const REVIEWED_PRODUCTION_DISCLOSURES: Record<string, string> = {
  // Reviewed 2026-11-21 (MR !283 round 2): the calibration entry P-LIB-CMD-NAMESPACE-INJECTION's `note`, prose that
  // quotes `import * as cp from 'node:child_process'` to describe the planted fixture. It is calibration metadata read
  // by the registry, never run as a program.
  "src/scan/calibration/b3-injection.entries.ts#49e598bed967e666": "calibration note quoting a static import; documentation, never executed",
};
const disclosureKey = (path: string, text: string): string => `${path}#${sha256(text).slice(0, 16)}`;
const reviewedDisclosure = (error: string): string | undefined => Object.keys(REVIEWED_PRODUCTION_DISCLOSURES).find((key) => error.endsWith(`[disclosure ${key}]`));

function embeddedTemplates(path: string, text: string, parsed: { source: ts.SourceFile; checker: ts.TypeChecker } = parsedSource(path, text)): { templates: EmbeddedTemplate[]; sinks: ProgramSink[]; errors: string[] } {
  // Every file is walked: the source text is not a sound filter once a loader string can be escaped or built up
  // (GitLab #1783), and the walk reuses the parse the call census already made (GitLab #1672).
  const { source, checker } = parsed;
  const templates: EmbeddedTemplate[] = [];
  const errors: string[] = [];
  const at = (node: ts.Node): string => `${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const stringRaw = (node: ts.Node): node is ts.TaggedTemplateExpression => ts.isTaggedTemplateExpression(node) && printed(source, node.tag) === "String.raw";
  const plus = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
  const method = (node: ts.Node, name: string): node is ts.CallExpression & { expression: ts.PropertyAccessExpression } => ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === name;
  const variableOf = (node: ts.Identifier): ts.VariableDeclaration | undefined => {
    const declaration = checker.getSymbolAtLocation(node)?.valueDeclaration;
    return declaration && ts.isVariableDeclaration(declaration) && ts.isIdentifier(declaration.name) ? declaration : undefined;
  };
  // GitLab #2084: a `let` or `var` initialised with a fixed string and only ever extended by `name += <fixed string>`
  // statements in its own block holds a fixed value at a read in that block after them. Any other write, an append in
  // a loop or branch, or a read inside a nested function leaves it unresolved.
  const accumulations = new Map<ts.VariableDeclaration, { position: number; text: string }[] | null>();
  function accumulated(node: ts.Identifier, declaration: ts.VariableDeclaration): string | undefined {
    const statement = declaration.parent.parent;
    if (!declaration.initializer || !ts.isVariableStatement(statement)) return undefined;
    const block = statement.parent;
    let value = staticValue(declaration.initializer);
    if (value === undefined) return undefined;
    for (let parent: ts.Node | undefined = node.parent; parent && parent !== block; parent = parent.parent) if (ts.isFunctionLike(parent)) return undefined;
    let appends = accumulations.get(declaration);
    if (appends === undefined) {
      appends = appendsTo(declaration, block);
      accumulations.set(declaration, appends);
    }
    if (appends === null) return undefined;
    for (const append of appends) if (append.position < node.getStart(source)) value += append.text;
    return value;
  }
  // Whether a reference is a write: the target of an assignment, a destructuring assignment included (312-S1-2), the
  // head of a for-in or for-of, or the operand of a prefix or postfix operator. Only what is left is read as a read.
  function written(node: ts.Node): boolean {
    let child = node;
    let parent = node.parent;
    while (ts.isParenthesizedExpression(parent) || ts.isArrayLiteralExpression(parent) || ts.isObjectLiteralExpression(parent) || ts.isSpreadElement(parent) || ts.isSpreadAssignment(parent)
      || ts.isShorthandPropertyAssignment(parent) || (ts.isPropertyAssignment(parent) && parent.initializer === child)) {
      child = parent;
      parent = parent.parent;
    }
    if (ts.isBinaryExpression(parent) && parent.left === child && parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment) return true;
    if ((ts.isForInStatement(parent) || ts.isForOfStatement(parent)) && parent.initializer === child) return true;
    return (ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent)) && parent.operand === child;
  }
  // The `name += <fixed>` statements in the declaring block, in source order, or null when any other write exists.
  function appendsTo(declaration: ts.VariableDeclaration, block: ts.Node): { position: number; text: string }[] | null {
    const symbol = checker.getSymbolAtLocation(declaration.name);
    let resolved = true;
    const appends: { position: number; text: string }[] = [];
    const scan = (child: ts.Node): void => {
      if (!resolved) return;
      const shorthand = ts.isIdentifier(child) && ts.isShorthandPropertyAssignment(child.parent) && child.parent.name === child;
      const referenced = ts.isIdentifier(child) && child !== declaration.name && (shorthand ? checker.getShorthandAssignmentValueSymbol(child.parent as ts.ShorthandPropertyAssignment) : checker.getSymbolAtLocation(child)) === symbol;
      if (referenced) {
        const parent = child.parent;
        const append = ts.isBinaryExpression(parent) && parent.left === child && parent.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken;
        if (append) {
          const piece = staticValue(parent.right);
          if (piece === undefined || !ts.isExpressionStatement(parent.parent) || parent.parent.parent !== block) resolved = false;
          else appends.push({ position: parent.getStart(source), text: piece });
        } else if (written(child)) resolved = false;
      }
      ts.forEachChild(child, scan);
    };
    scan(source);
    return resolved ? appends : null;
  }
  // The value a construction holds: a literal's cooked text, a String.raw template's raw text, a `+` chain of those,
  // and (GitLab #2084) `[...fixed].join(fixed)`, `fixed.concat(...fixed)`, a const holding one of those, and a `let`
  // extended only by `+=` of fixed strings. Memoized per node: a node in progress (a const cycle) resolves to nothing.
  const values = new Map<ts.Node, string | undefined>();
  function staticValue(node: ts.Expression): string | undefined {
    if (values.has(node)) return values.get(node);
    values.set(node, undefined);
    const value = resolveValue(node);
    values.set(node, value);
    return value;
  }
  function resolveValue(node: ts.Expression): string | undefined {
    if (ts.isParenthesizedExpression(node)) return staticValue(node.expression);
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
    if (stringRaw(node) && ts.isNoSubstitutionTemplateLiteral(node.template)) return node.template.rawText ?? node.template.text;
    if (method(node, "join") && ts.isArrayLiteralExpression(node.expression.expression) && node.arguments.length <= 1) {
      const pieces = node.expression.expression.elements.map((element) => (ts.isSpreadElement(element) || ts.isOmittedExpression(element) ? undefined : staticValue(element)));
      const separator = node.arguments[0] === undefined ? "," : staticValue(node.arguments[0]);
      return separator === undefined || pieces.some((piece) => piece === undefined) ? undefined : pieces.join(separator);
    }
    if (method(node, "concat")) {
      const head = staticValue(node.expression.expression);
      const pieces = node.arguments.map((argument) => (ts.isSpreadElement(argument) ? undefined : staticValue(argument)));
      return head === undefined || pieces.some((piece) => piece === undefined) ? undefined : head + pieces.join("");
    }
    if (ts.isIdentifier(node)) {
      const declaration = variableOf(node);
      if (!declaration?.initializer) return undefined;
      return declaration.parent.flags & ts.NodeFlags.Const ? staticValue(declaration.initializer) : accumulated(node, declaration);
    }
    if (!plus(node)) return undefined;
    const left = staticValue(node.left);
    const right = left === undefined ? undefined : staticValue(node.right);
    return right === undefined ? undefined : left! + right;
  }
  // Its static text with each part that is not static as a NUL, so the parts on either side stay apart.
  function staticParts(node: ts.Expression): string {
    if (ts.isParenthesizedExpression(node)) return staticParts(node.expression);
    const value = staticValue(node);
    if (value !== undefined) return value;
    if (plus(node)) return staticParts(node.left) + staticParts(node.right);
    const template = ts.isTemplateExpression(node) ? node : stringRaw(node) && ts.isTemplateExpression(node.template) ? node.template : undefined;
    if (!template) return "\0";
    const raw = template !== node;
    const piece = (literal: ts.TemplateLiteralLikeNode): string => (raw ? literal.rawText ?? literal.text : literal.text);
    return piece(template.head) + template.templateSpans.map((span) => `\0${piece(span.literal)}`).join("");
  }
  // A join or concat call, or a read of an accumulated `let`, that resolves to a fixed value is one construction.
  const builtConstruction = (node: ts.Node): boolean => {
    if (method(node, "join") || method(node, "concat")) return staticValue(node) !== undefined;
    if (!ts.isIdentifier(node) || !ts.isVariableDeclaration(node.parent) || node.parent.initializer !== node) return false;
    const declaration = variableOf(node);
    return declaration !== undefined && !(declaration.parent.flags & ts.NodeFlags.Const) && staticValue(node) !== undefined;
  };
  function visit(node: ts.Node): void {
    let program: string | undefined;
    let unsupported: string | undefined;
    let literal: ts.Node | undefined;
    if (plus(node) && !plus(node.parent) && !(ts.isParenthesizedExpression(node.parent) && plus(node.parent.parent))) {
      program = staticValue(node);
      if (program === undefined) {
        if (LOADER_PART.test(cookedEscapes(staticParts(node)))) {
          errors.push(`${at(node)}: Unresolvable embedded launcher construction (a + chain with a part that is not a fixed string); make it one fixed String.raw or string literal so its digest can be bound`);
          return;
        }
        ts.forEachChild(node, visit);
        return;
      }
      literal = node;
    } else if (ts.isIdentifier(node) && builtConstruction(node)) { literal = node; program = staticValue(node); }
    else if (ts.isCallExpression(node) && builtConstruction(node)) { literal = node; program = staticValue(node); }
    else if (ts.isTaggedTemplateExpression(node)) {
      literal = node;
      if (!ts.isNoSubstitutionTemplateLiteral(node.template)) unsupported = "tagged template with substitutions";
      else if (printed(source, node.tag) !== "String.raw") unsupported = `template tagged ${printed(source, node.tag)}`;
      else program = node.template.rawText ?? node.template.text;
    } else if (ts.isTemplateExpression(node)) { literal = node; unsupported = "template with substitutions"; }
    else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) { literal = node; program = node.text; }
    if (!literal) { ts.forEachChild(node, visit); return; }
    // The source text as before, and the value the construction holds; a construction with substitutions is read by
    // its static parts.
    const loader = loadsChildProcess(literal.getText(source)) || (program !== undefined && loadsChildProcess(program));
    const partial = program === undefined && unsupported !== undefined && LOADER_PART.test(cookedEscapes(staticParts(literal as ts.Expression)));
    if (!loader && program !== undefined && FIXED_FRAGMENT.test(cookedEscapes(program))) {
      errors.push(`${at(literal)}: Unresolved embedded launcher fragment (a fixed string holding part of a child_process loader, not a whole one); make the launcher one fixed String.raw or string literal so its digest can be bound [disclosure ${disclosureKey(path, program)}]`);
      return;
    }
    if (!loader && program !== undefined && NAME_PIECE.test(cookedEscapes(program)) && LOADER_CALL.test(cookedEscapes(program))) {
      errors.push(`${at(literal)}: Unresolved embedded launcher program (a fixed string that names child_process in pieces beside a loader call, so it can build the name when it runs); make the launcher one fixed String.raw or string literal that loads child_process whole so its digest can be bound [disclosure ${disclosureKey(path, program)}]`);
      return;
    }
    if (!loader && !partial) {
      // A resolved + chain, join or concat that holds no loader as a whole still has its pieces read by the fragment
      // and piece tests (312-R1-2): a transform applied to the value (`.replaceAll(sep, "")`) is not resolved, and
      // without this its pieces would go unread.
      if (program === undefined || plus(literal) || ts.isCallExpression(literal)) ts.forEachChild(node, visit);
      return;
    }
    if (!loader) { errors.push(`${at(literal)}: Unresolvable embedded launcher construction (${unsupported}); make it one fixed String.raw or string literal so its digest can be bound`); return; }
    const declaration = literal.parent;
    const named = ts.isVariableDeclaration(declaration) && declaration.initializer === literal && ts.isIdentifier(declaration.name) && (declaration.parent.flags & ts.NodeFlags.Const) !== 0 && containingSymbol(declaration, source) === "<module>";
    if (unsupported || program === undefined) { errors.push(`${at(literal)}: Unsupported embedded launcher template form (${unsupported}); make it one fixed String.raw or string literal so its digest can be bound`); return; }
    if (!named) { errors.push(`${at(literal)}: Embedded launcher template must initialize a module-level named const so its consumer can be bound [disclosure ${disclosureKey(path, program)}]`); return; }
    const symbol = (declaration.name as ts.Identifier).text;
    const templateKey = `${path}#template:${symbol}`;
    const scanned = scanSource(templateKey, program);
    errors.push(...scanned.errors);
    if (scanned.calls.length === 0) errors.push(`${at(literal)}: Embedded launcher template ${symbol} loads child_process but discovery resolved no launcher call`);
    templates.push({ templateKey, path, symbol, templateSha256: sha256(program), calls: scanned.calls });
  }
  visit(source);
  return { templates, sinks: programSinks(), errors };

  // GitLab #2084: every program-execution sink, with the program it runs resolved or disclosed.
  function programSinks(): ProgramSink[] {
    const sinks: ProgramSink[] = [];
    const unbound = (node: ts.Node, name: string): boolean => ts.isIdentifier(node) && node.text === name && !checker.getSymbolAtLocation(node)?.declarations?.length;
    const globalMember = (node: ts.Expression, name: string): boolean => {
      const callee = unwrap(node);
      if (unbound(callee, name)) return true;
      if (ts.isBinaryExpression(callee) && callee.operatorToken.kind === ts.SyntaxKind.CommaToken) return globalMember(callee.right, name);
      return ts.isPropertyAccessExpression(callee) && callee.name.text === name && ["globalThis", "global", "window", "self"].some((root) => unbound(unwrap(callee.expression), root));
    };
    // How node reads the argv elements before a script: its own options (a value-taking option consumes the next
    // element whatever it is), then `-` (the program on stdin), an eval flag, a script, or an element not resolved.
    const nodeArgv = (elements: readonly ts.Expression[]): NodeArgvRead => {
      for (let k = 0; k < elements.length; k++) {
        const element = elements[k]!;
        const value = ts.isSpreadElement(element) ? undefined : staticValue(unwrap(element));
        if (value === undefined) return { kind: "ambiguous", element };
        if (value === "-") return { kind: "dash" };
        if (EVAL_FLAGS.has(value) || /^--(?:eval|print)=/.test(value)) return { kind: "eval" };
        if (!value.startsWith("-")) return { kind: "script" };
        if (NODE_VALUE_OPTIONS.has(value)) { k++; continue; }
        const next = elements[k + 1];
        if (!value.includes("=") && next !== undefined) {
          const nextValue = ts.isSpreadElement(next) ? undefined : staticValue(unwrap(next));
          if (nextValue === undefined || !nextValue.startsWith("-")) return { kind: "ambiguous", element: next };
        }
      }
      return { kind: "options" };
    };
    const nodeLike = (node: ts.Expression | undefined): boolean => {
      if (!node) return false;
      const value = staticValue(unwrap(node));
      if (value !== undefined) return NODE_COMMAND.test(value);
      const callee = unwrap(node);
      if (printed(source, callee) === "process.execPath") return true;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      return name !== undefined && /node|execpath/i.test(name);
    };
    const arrayOf = (node: ts.Expression | undefined): ts.ArrayLiteralExpression | undefined => {
      if (!node) return undefined;
      const value = unwrap(node);
      if (ts.isArrayLiteralExpression(value)) return value;
      const declaration = ts.isIdentifier(value) ? variableOf(value) : undefined;
      return declaration?.initializer && declaration.parent.flags & ts.NodeFlags.Const && ts.isArrayLiteralExpression(unwrap(declaration.initializer)) ? unwrap(declaration.initializer) as ts.ArrayLiteralExpression : undefined;
    };
    // The commands an argv array is passed with: each call it is the second argument of, directly or through a const.
    const commandsOf = (array: ts.ArrayLiteralExpression): ts.Expression[] => {
      let held: ts.Node = array;
      let parent = array.parent;
      while (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isTypeAssertionExpression(parent) || ts.isNonNullExpression(parent) || ts.isSatisfiesExpression(parent)) { held = parent; parent = parent.parent; }
      if (ts.isCallExpression(parent) && parent.arguments[1] === held) return parent.arguments[0] ? [parent.arguments[0]] : [];
      if (!ts.isVariableDeclaration(parent) || !ts.isIdentifier(parent.name)) return [];
      const symbol = checker.getSymbolAtLocation(parent.name);
      const commands: ts.Expression[] = [];
      const find = (child: ts.Node): void => {
        if (ts.isCallExpression(child) && child.arguments[0] && child.arguments[1] && ts.isIdentifier(unwrap(child.arguments[1])) && checker.getSymbolAtLocation(unwrap(child.arguments[1])) === symbol) commands.push(child.arguments[0]);
        ts.forEachChild(child, find);
      };
      find(source);
      return commands;
    };
    const calleeName = (call: ts.CallExpression | ts.NewExpression): string => {
      const callee = unwrap(call.expression);
      return ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : "";
    };
    // `ambiguous` names an argv element this census does not resolve before the flag or in place of a script: the
    // program then counts as unresolved whatever it is, because the element may change what node runs (312-R1-1).
    const addSink = (node: ts.Node, kind: SinkKind, program: ts.Expression | undefined, inline?: string, ambiguous?: ts.Expression): void => {
      let label: string;
      const value = ambiguous ? undefined : inline ?? (program ? staticValue(unwrap(program)) : undefined);
      const binding = program && ts.isIdentifier(unwrap(program)) ? variableOf(unwrap(program) as ts.Identifier) : undefined;
      const name = program && ts.isIdentifier(unwrap(program)) ? (unwrap(program) as ts.Identifier).text : undefined;
      // A fixed program's key carries a digest of its text, so a review lapses when the text changes (312-S1-2); a
      // template's text is bound by its own templates row.
      if (value !== undefined && name && loadsChildProcess(value)) label = `template ${name}`;
      else if (value !== undefined) label = name ? `${binding && !(binding.parent.flags & ts.NodeFlags.Const) ? "let" : "const"} ${name}@${sha256(value).slice(0, 16)}` : `inline:${sha256(value).slice(0, 16)}`;
      else label = `unresolved:${sha256(`${ambiguous ? `${printed(source, ambiguous)}\0` : ""}${program ? printed(source, program) : "<no program>"}`).slice(0, 16)}`;
      const key = `${path}#${kind}#${label}`;
      sinks.push({ path, line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1, kind, program: label, key });
      const why = ambiguous ? `; the argv element ${printed(source, ambiguous)} is not resolved, so what node runs is unknown` : "";
      if (value === undefined) errors.push(`${at(node)}: Unresolved program at a ${kind} sink (${program ? printed(source, program) : "no program argument"}${why}); make it one fixed module-level named const so its text is read as a template when it loads child_process, or review it [sink ${key}]`);
    };
    // Bindings of the vm and worker_threads modules, imported or required.
    const moduleBindings = new Map<ts.Symbol, { module: "vm" | "worker_threads"; member?: string }>();
    const bindingModule = (specifier: string | undefined): "vm" | "worker_threads" | undefined => {
      const name = specifier?.replace(/^node:/, "");
      return name === "vm" || name === "worker_threads" ? name : undefined;
    };
    const boundNames = new Set<string>();
    const bind = (name: ts.Identifier, module: "vm" | "worker_threads", member?: string): void => {
      boundNames.add(name.text);
      const symbol = checker.getSymbolAtLocation(name);
      if (symbol) moduleBindings.set(symbol, { module, ...(member ? { member } : {}) });
    };
    const collect = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.importClause && !node.importClause.isTypeOnly) {
        const module = bindingModule(node.moduleSpecifier.text);
        if (module) {
          if (node.importClause.name) bind(node.importClause.name, module);
          const named = node.importClause.namedBindings;
          if (named && ts.isNamespaceImport(named)) bind(named.name, module);
          else if (named) for (const element of named.elements) if (!element.isTypeOnly) bind(element.name, module, (element.propertyName ?? element.name).text);
        }
      }
      if (ts.isVariableDeclaration(node) && node.initializer) {
        const init = unwrap(node.initializer);
        const awaited = ts.isAwaitExpression(init) ? unwrap(init.expression) : init;
        const module = ts.isCallExpression(awaited) && (unbound(awaited.expression, "require") || awaited.expression.kind === ts.SyntaxKind.ImportKeyword) && awaited.arguments[0] && ts.isStringLiteralLike(awaited.arguments[0]) ? bindingModule(awaited.arguments[0].text) : undefined;
        if (module && ts.isIdentifier(node.name)) bind(node.name, module);
        else if (module && ts.isObjectBindingPattern(node.name)) for (const element of node.name.elements) if (ts.isIdentifier(element.name)) bind(element.name, module, propertyName(element.propertyName ?? element.name));
      }
      ts.forEachChild(node, collect);
    };
    collect(source);
    const memberOf = (callee: ts.Expression): { module: "vm" | "worker_threads"; member?: string } | undefined => {
      const node = unwrap(callee);
      if (ts.isIdentifier(node)) return boundNames.has(node.text) ? moduleBindings.get(checker.getSymbolAtLocation(node)!) : undefined;
      if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(unwrap(node.expression)) && boundNames.has((unwrap(node.expression) as ts.Identifier).text)) {
        const owner = moduleBindings.get(checker.getSymbolAtLocation(unwrap(node.expression))!);
        if (owner && !owner.member) return { module: owner.module, member: node.name.text };
      }
      return undefined;
    };
    // How node reads the options before the eval flag at index, or undefined when no node-like command or element runs it.
    const evalRead = (array: ts.ArrayLiteralExpression, index: number): NodeArgvRead | undefined => {
      const element = array.elements[index];
      const flag = element && ts.isStringLiteralLike(element) ? element.text : undefined;
      if (!flag || (!EVAL_FLAGS.has(flag) && !/^--(?:eval|print)=/.test(flag))) return undefined;
      let start = -1;
      for (let k = index - 1; k >= 0; k--) if (nodeLike(array.elements[k] as ts.Expression)) { start = k + 1; break; }
      if (start < 0 && commandsOf(array).some(nodeLike)) start = 0;
      return start < 0 ? undefined : nodeArgv(array.elements.slice(start, index));
    };
    const evalSink = (read: NodeArgvRead | undefined): read is NodeArgvRead => read !== undefined && read.kind !== "script" && read.kind !== "dash";
    const walk = (node: ts.Node): void => {
      if (ts.isArrayLiteralExpression(node)) {
        node.elements.forEach((element, index) => {
          const flag = ts.isStringLiteralLike(element) ? element.text : undefined;
          const joined = flag && /^--(?:eval|print)=/.test(flag) ? flag.slice(flag.indexOf("=") + 1) : undefined;
          const read = evalRead(node, index);
          if (!evalSink(read)) return;
          addSink(element, "node-eval", joined === undefined ? node.elements[index + 1] : undefined, joined, read.kind === "ambiguous" ? read.element : undefined);
        });
      }
      if (ts.isCallExpression(node) && STDIN_PRIMITIVES.has(calleeName(node)) && nodeLike(node.arguments[0])) {
        const second = node.arguments[1] ? unwrap(node.arguments[1]) : undefined;
        const argv = second && !ts.isObjectLiteralExpression(second) ? arrayOf(second) : undefined;
        const optionsArgument = second && ts.isObjectLiteralExpression(second) ? second : node.arguments[2] && ts.isObjectLiteralExpression(unwrap(node.arguments[2])) ? unwrap(node.arguments[2]) as ts.ObjectLiteralExpression : undefined;
        // No argv, node's options alone, or `-` read the program from stdin. An argv this census does not resolve, or an
        // element in it that it does not resolve, may be either, so it is a sink with an unresolved program (312-R1-1).
        const read: NodeArgvRead = second === undefined || ts.isObjectLiteralExpression(second) ? { kind: "options" } : argv === undefined ? { kind: "ambiguous", element: second } : nodeArgv(argv.elements);
        // An ambiguous argv that holds an eval flag is already an unresolved node-eval sink; one disclosure is enough.
        const evalFlag = read.kind === "ambiguous" && (argv?.elements.some((_element, index) => {
          const evalAt = evalRead(argv, index);
          return evalAt?.kind === "ambiguous" && evalAt.element === read.element;
        }) ?? false);
        if (read.kind === "options" || read.kind === "dash" || (read.kind === "ambiguous" && !evalFlag)) {
          const input = optionsArgument?.properties.find((property): property is ts.PropertyAssignment => ts.isPropertyAssignment(property) && propertyName(property.name) === "input");
          addSink(node, "node-stdin", input?.initializer, undefined, read.kind === "ambiguous" ? read.element : undefined);
        }
      }
      if (ts.isCallExpression(node) && globalMember(node.expression, "eval")) addSink(node, "eval", node.arguments[0]);
      else if ((ts.isCallExpression(node) || ts.isNewExpression(node)) && globalMember(node.expression, "Function")) addSink(node, "function-constructor", node.arguments?.[node.arguments.length - 1]);
      else if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const bound = memberOf(node.expression);
        if (bound?.module === "vm" && bound.member && VM_SINKS.has(bound.member)) addSink(node, "vm", node.arguments?.[0]);
        if (bound?.module === "worker_threads" && bound.member === "Worker" && ts.isNewExpression(node)) {
          const options = node.arguments?.[1] ? unwrap(node.arguments[1]) : undefined;
          const evalProperty = options && ts.isObjectLiteralExpression(options) ? options.properties.find((property) => propertyName(property.name) === "eval") : undefined;
          if (options && !ts.isObjectLiteralExpression(options)) addSink(node, "worker-eval", undefined);
          else if (evalProperty && !(ts.isPropertyAssignment(evalProperty) && evalProperty.initializer.kind === ts.SyntaxKind.FalseKeyword)) addSink(node, "worker-eval", node.arguments?.[0]);
        }
      }
      // A sink reached through an alias is not a direct call this census can read.
      // The reference is the bare global, or `<global root>.eval`; a property name elsewhere (`x.eval`) is not one.
      const memberName = ts.isIdentifier(node) && ts.isPropertyAccessExpression(node.parent) && node.parent.name === node;
      const reference = !ts.isIdentifier(node) || (node.text !== "eval" && node.text !== "Function") ? undefined
        : memberName ? (globalMember(node.parent as ts.PropertyAccessExpression, node.text) ? node.parent as ts.Expression : undefined)
        : ts.isShorthandPropertyAssignment(node.parent) ? (checker.getShorthandAssignmentValueSymbol(node.parent)?.declarations?.length ? undefined : node)
        : unbound(node, node.text) ? node : undefined;
      if (reference) {
        const parent = reference.parent;
        const direct = ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && unwrap(parent.expression) === reference)
          || (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.CommaToken && parent.right === reference && ts.isParenthesizedExpression(parent.parent) && ts.isCallExpression(parent.parent.parent))
          || (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword && parent.right === reference)
          || ts.isTypeOfExpression(parent);
        if (!direct) errors.push(`${at(node)}: ${(node as ts.Identifier).text} is referenced other than by a direct call, so the program it runs escapes the program-execution sink census`);
      }
      if (ts.isIdentifier(node) && boundNames.has(node.text) && !ts.isImportSpecifier(node.parent) && !ts.isNamespaceImport(node.parent) && !ts.isImportClause(node.parent) && !ts.isBindingElement(node.parent) && !(ts.isVariableDeclaration(node.parent) && node.parent.name === node)) {
        const bound = moduleBindings.get(checker.getSymbolAtLocation(node)!);
        const parent = node.parent;
        const used = bound && !bound.member && !(ts.isPropertyAccessExpression(parent) && parent.expression === node);
        if (used) errors.push(`${at(node)}: the ${bound.module} module value escapes a direct member call, so a program it runs escapes the program-execution sink census`);
      }
      ts.forEachChild(node, walk);
    };
    walk(source);
    return sinks;
  }
}

function discoverSources(sources: Record<string, string>): SpawnCensus {
  const census: SpawnCensus = { files: [], calls: [], templates: [], sinks: [], errors: [] };
  for (const [path, text] of Object.entries(sources).sort(([a], [b]) => a.localeCompare(b))) {
    census.files.push({ path, sourceSha256: sha256(text) });
    const parsed = parsedSource(path, text);
    const result = scanSource(path, text, parsed);
    census.calls.push(...result.calls);
    census.errors.push(...result.errors);
    const embedded = embeddedTemplates(path, text, parsed);
    census.templates.push(...embedded.templates);
    census.sinks.push(...embedded.sinks);
    census.errors.push(...embedded.errors);
  }
  return census;
}

function discoverProduction(root: string, paths: string[] = productionPaths(root)): SpawnCensus {
  return discoverSources(Object.fromEntries(paths.map((path) => [path, readFileSync(join(root, path), "utf8")])));
}

const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const sourcePath = (value: unknown): value is string => typeof value === "string" && value.length > 0 && !isAbsolute(value) && !value.includes("\\") && !value.split("/").some((part) => part === ".." || part === "." || part === "");

function definitions(text: string, path: string): Set<string> {
  const { source } = parsedSource(path, text);
  const symbols = new Set<string>();
  function visit(node: ts.Node): void {
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node)) symbols.add(containingSymbol(node, source, true));
    ts.forEachChild(node, visit);
  }
  visit(source);
  return symbols;
}

/** `includeConditional` admits tests under describe.skipIf/runIf — only for anchors whose row
 *  declares a non-ordinary gate, so a conditional suite is never read as ordinary-gate evidence. */
function runtimeTestNames(text: string, path: string, includeConditional = false): string[] {
  const { source, checker } = parsedSource(path, text);
  const names: string[] = [];
  function binding(node: ts.Expression, names: string[]): boolean {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "each") return binding(node.expression.expression, names);
    if (!ts.isIdentifier(node)) return false;
    const declaration = checker.getSymbolAtLocation(node)?.declarations?.find(ts.isImportSpecifier);
    return !!declaration && names.includes((declaration.propertyName ?? declaration.name).text) && ts.isStringLiteral(declaration.parent.parent.parent.moduleSpecifier) && declaration.parent.parent.parent.moduleSpecifier.text === "vitest";
  }
  function inactiveSuite(node: ts.Expression): boolean {
    const chain: string[] = [];
    while (ts.isCallExpression(node) || ts.isPropertyAccessExpression(node)) {
      if (ts.isCallExpression(node)) node = node.expression;
      else { chain.push(node.name.text); node = node.expression; }
    }
    return binding(node, ["describe", "suite"]) && chain.some((part) => part !== "each" && part !== "concurrent" && part !== "sequential");
  }
  function conditionalSuite(node: ts.Expression): boolean {
    const chain: string[] = [];
    while (ts.isCallExpression(node) || ts.isPropertyAccessExpression(node)) {
      if (ts.isCallExpression(node)) node = node.expression;
      else { chain.push(node.name.text); node = node.expression; }
    }
    return chain.every((part) => ["skipIf", "runIf", "each", "concurrent", "sequential"].includes(part));
  }
  function visit(node: ts.Node): void {
    // Conditional/skipped suites are not evidence that the anchor runs in the ordinary gate.
    if (ts.isCallExpression(node) && inactiveSuite(node.expression) && !(includeConditional && conditionalSuite(node.expression))) return;
    if (ts.isCallExpression(node) && binding(node.expression, ["it", "test"]) && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0]) && node.arguments.some((argument) => ts.isArrowFunction(argument) || ts.isFunctionExpression(argument))) names.push(node.arguments[0].text);
    ts.forEachChild(node, visit);
  }
  visit(source);
  return names;
}

function validatePolicy(census: SpawnCensus, policy: unknown, readSource: (path: string) => string): string[] {
  const errors = [...census.errors];
  if (census.files.length === 0) errors.push("Source discovery examined zero files");
  if (census.calls.length === 0) errors.push("Spawn discovery found zero calls");
  if (!record(policy) || policy.schemaVersion !== 1 || policy.sourceRoot !== "src" || !Array.isArray(policy.entries)) return [...errors, "Expected spawn policy schemaVersion=1, sourceRoot=src, entries array"];
  const discovered = new Map(census.calls.map((call) => [call.callKey, call]));
  if (discovered.size !== census.calls.length) errors.push("Duplicate discovered call keys");
  const seen = new Set<string>();
  const substantial = (value: unknown, label: string, minimum = 30): void => {
    if (typeof value !== "string" || value.trim().length < minimum || /^(?:fixed|safe|internal|toolchain|no target|no secret|reviewed|not applicable)[\w\s/-]*[.!]?$/i.test(value.trim())) errors.push(`${label}: expected a specific audited explanation`);
  };
  // A row's fingerprints are only comparable under the function that made them (GitLab #1895).
  const fingerprintVersion = (row: Record<string, unknown>, at: string): void => {
    if (row.fingerprintVersion !== FINGERPRINT_VERSION) errors.push(`${at}.fingerprintVersion: expected ${FINGERPRINT_VERSION}, found ${JSON.stringify(row.fingerprintVersion)}; re-derive this row's fingerprints with the version ${FINGERPRINT_VERSION} function (sourceFingerprint in src/secret-spawn-guard.test.ts): this row's "stale source fingerprint" errors and its "reviewedSourceSha256: does not match discovered source" error print the version ${FINGERPRINT_VERSION} values to re-stamp from`);
  };
  function anchor(value: unknown, at: string): { path: string; text: string } | undefined {
    if (!record(value) || !sourcePath(value.path) || typeof value.sourceSha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.sourceSha256)) { errors.push(`${at}: expected repository path and SHA-256 source anchor`); return; }
    try {
      const text = readSource(value.path);
      // The current value is printed so a re-stamp after review needs no separate tool to compute it.
      const current = sourceFingerprint(value.path, text);
      if (current !== value.sourceSha256) errors.push(`${at}: stale source fingerprint for ${value.path} (version ${FINGERPRINT_VERSION} fingerprint of the current file: ${current})`);
      return { path: value.path, text };
    } catch { errors.push(`${at}: source does not exist: ${value.path}`); }
  }
  for (const [index, entry] of policy.entries.entries()) {
    const at = `entries[${index}]`;
    if (!record(entry) || typeof entry.callKey !== "string") { errors.push(`${at}: expected per-call policy object`); continue; }
    if (seen.has(entry.callKey)) errors.push(`${at}: duplicate policy key ${entry.callKey}`);
    seen.add(entry.callKey);
    fingerprintVersion(entry, at);
    const call = discovered.get(entry.callKey);
    if (!call) errors.push(`${at}: stale policy key ${entry.callKey}`);
    else for (const field of ["path", "symbol", "primitive", "reviewedSourceSha256"] as const) if (entry[field] !== call[field]) errors.push(`${at}.${field}: does not match discovered source (discovered: ${call[field]})`);
    if (entry.disposition !== "guarded" && entry.disposition !== "no-target-secret") errors.push(`${at}.disposition: expected guarded or no-target-secret`);
    substantial(entry.argvSource, `${at}.argvSource`);
    substantial(entry.reason, `${at}.reason`);
    if (call) {
      let spawningSource: string | undefined;
      try { spawningSource = readSource(call.path); } catch { errors.push(`${at}: spawning source does not exist: ${call.path}`); }
      for (const field of ["argvSource", "reason"] as const) {
        const explanation = entry[field];
        const snippets = typeof explanation === "string" ? [...explanation.matchAll(/`([^`\r\n]+)`/g)].map((match) => match[1]!) : [];
        if (!snippets.some((snippet) => snippet.trim().length >= 3 && spawningSource?.includes(snippet))) errors.push(`${at}.${field}: expected a backticked snippet from the reviewed spawning source`);
      }
    }
    substantial(entry.falsifier, `${at}.falsifier`);
    if (!record(entry.provenance)) errors.push(`${at}.provenance: expected review evidence and inputs`);
    else {
      substantial(entry.provenance.reviewer, `${at}.provenance.reviewer`, 3);
      substantial(entry.provenance.evidence, `${at}.provenance.evidence`);
      if (!Array.isArray(entry.provenance.inputs)) errors.push(`${at}.provenance.inputs: expected transitive argv input anchors`);
      else {
        const inputs = new Set<string>();
        for (const [inputIndex, input] of entry.provenance.inputs.entries()) {
          const result = anchor(input, `${at}.provenance.inputs[${inputIndex}]`);
          if (result && inputs.has(result.path)) errors.push(`${at}.provenance.inputs: duplicate path ${result.path}`);
          if (result) inputs.add(result.path);
        }
      }
    }
    if (entry.disposition === "guarded") {
      const guard = anchor(entry.guard, `${at}.guard`);
      if (!record(entry.guard) || typeof entry.guard.symbol !== "string" || !guard || !guard.path.startsWith("src/") || TEST_FILE.test(guard.path) || !definitions(guard.text, guard.path).has(entry.guard.symbol)) errors.push(`${at}.guard: expected an existing production guard definition`);
      if (!Array.isArray(entry.runtimeTests) || entry.runtimeTests.length === 0) errors.push(`${at}.runtimeTests: expected owning runtime-test anchors`);
    }
    // Every anchor on every row is checked, whatever its disposition: a row that quotes a test
    // claims that test's bytes were reviewed (GitLab #1636). Only a guarded row must have one.
    if (Array.isArray(entry.runtimeTests)) {
      for (const [testIndex, test] of entry.runtimeTests.entries()) {
        const label = `${at}.runtimeTests[${testIndex}] (${entry.callKey})`;
        const found = anchor(test, label);
        if (!record(test) || typeof test.name !== "string" || !found || !TEST_FILE.test(found.path) || runtimeTestNames(found.text, found.path).filter((name) => name === test.name).length !== 1) errors.push(`${label}: expected one existing runtime test by name`);
      }
    } else if (entry.runtimeTests !== undefined) errors.push(`${at}.runtimeTests (${entry.callKey}): expected an array of runtime-test anchors`);
  }
  for (const call of census.calls) if (!seen.has(call.callKey)) errors.push(`Missing policy for ${call.callKey}`);
  // Embedded launcher templates (GitLab #1360): each binds its exact digest, embedded calls,
  // input constructor, private-input guard and the shipping consumer that wires all three.
  const templateRows = policy.templates === undefined ? [] : policy.templates;
  if (!Array.isArray(templateRows)) return [...errors, "templates: expected an array of embedded launcher template rows"];
  const discoveredTemplates = new Map(census.templates.map((template) => [template.templateKey, template]));
  const seenTemplates = new Set<string>();
  for (const [index, row] of templateRows.entries()) {
    const at = `templates[${index}]`;
    if (!record(row) || typeof row.templateKey !== "string") { errors.push(`${at}: expected embedded launcher template object`); continue; }
    if (seenTemplates.has(row.templateKey)) errors.push(`${at}: duplicate template key ${row.templateKey}`);
    seenTemplates.add(row.templateKey);
    fingerprintVersion(row, at);
    const template = discoveredTemplates.get(row.templateKey);
    if (!template) { errors.push(`${at}: stale template key ${row.templateKey}`); continue; }
    if (row.path !== template.path || row.symbol !== template.symbol) errors.push(`${at}: path/symbol does not match discovered template`);
    // The discovered digest is printed so a re-stamp takes it from the guard, as the source fingerprints are (GitLab#3133).
    if (row.templateSha256 !== template.templateSha256) errors.push(`${at}: stale template digest for ${row.templateKey} (digest of the current template: ${template.templateSha256})`);
    const discoveredCalls = template.calls.map((call) => call.callKey).sort();
    if (!Array.isArray(row.callKeys) || JSON.stringify([...row.callKeys].sort()) !== JSON.stringify(discoveredCalls)) errors.push(`${at}.callKeys: embedded launcher calls ${JSON.stringify(discoveredCalls)} do not match the registered calls`);
    substantial(row.reason, `${at}.reason`);
    substantial(row.falsifier, `${at}.falsifier`);
    const snippets = typeof row.reason === "string" ? [...row.reason.matchAll(/`([^`\r\n]+)`/g)].map((match) => match[1]!) : [];
    if (!snippets.some((snippet) => snippet.trim().length >= 3 && template.calls.some((call) => call.callExpression.includes(snippet) || snippet.includes(call.argvExpression)))) errors.push(`${at}.reason: expected a backticked snippet from the embedded launcher call`);
    if (!record(row.provenance)) errors.push(`${at}.provenance: expected review evidence`);
    else { substantial(row.provenance.reviewer, `${at}.provenance.reviewer`, 3); substantial(row.provenance.evidence, `${at}.provenance.evidence`); }
    const bound: Partial<Record<"inputConstructor" | "guard" | "consumer", string>> = {};
    for (const role of ["inputConstructor", "guard", "consumer"] as const) {
      const value = row[role];
      const found = anchor(value, `${at}.${role}`);
      if (!record(value) || typeof value.symbol !== "string" || !found || !found.path.startsWith("src/") || TEST_FILE.test(found.path) || !definitions(found.text, found.path).has(value.symbol)) errors.push(`${at}.${role}: expected an existing production definition`);
      else bound[role] = value.symbol;
    }
    if (bound.consumer && record(row.consumer) && typeof row.consumer.path === "string") {
      let consumerText: string | undefined;
      try { consumerText = readSource(row.consumer.path); } catch { /* reported by anchor() */ }
      const uses = consumerText === undefined ? undefined : symbolUses(consumerText, row.consumer.path, bound.consumer);
      if (uses && !uses.identifiers.has(template.symbol)) errors.push(`${at}.consumer: ${bound.consumer} does not ship ${template.symbol}`);
      for (const role of ["inputConstructor", "guard"] as const) {
        const name = bound[role]?.split(".").pop();
        if (uses && name && !uses.calls.has(name)) errors.push(`${at}.consumer: ${bound.consumer} does not call the bound ${role} ${name}`);
      }
    }
    if (!Array.isArray(row.runtimeTests) || row.runtimeTests.length === 0) errors.push(`${at}.runtimeTests: expected owning runtime-test anchors`);
    else for (const [testIndex, test] of row.runtimeTests.entries()) {
      const found = anchor(test, `${at}.runtimeTests[${testIndex}]`);
      const physical = record(test) && test.gate === "physical-docker";
      if (!record(test) || (test.gate !== "ordinary" && !physical) || typeof test.name !== "string" || !found || !TEST_FILE.test(found.path) || runtimeTestNames(found.text, found.path, physical).filter((name) => name === test.name).length !== 1) errors.push(`${at}.runtimeTests[${testIndex}]: expected one existing runtime test by name and gate`);
    }
  }
  for (const template of census.templates) if (!seenTemplates.has(template.templateKey)) errors.push(`Missing template policy for ${template.templateKey}`);
  return errors;
}

/** Identifiers referenced and plain/member call names inside one named function definition. */
function symbolUses(text: string, path: string, symbol: string): { identifiers: Set<string>; calls: Set<string> } | undefined {
  const { source } = parsedSource(path, text);
  let found: ts.Node | undefined;
  function locate(node: ts.Node): void {
    if (!found && (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node)) && containingSymbol(node, source, true) === symbol) found = node;
    ts.forEachChild(node, locate);
  }
  locate(source);
  if (!found) return undefined;
  const identifiers = new Set<string>(), calls = new Set<string>();
  function collect(node: ts.Node): void {
    if (ts.isIdentifier(node)) identifiers.add(node.text);
    if (ts.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      if (ts.isIdentifier(callee)) calls.add(callee.text);
      else if (ts.isPropertyAccessExpression(callee)) calls.add(callee.name.text);
    }
    ts.forEachChild(node, collect);
  }
  collect(found);
  return { identifiers, calls };
}

function repositoryReader(root: string): (path: string) => string {
  const boundary = realpathSync(root) + sep;
  return (path) => {
    if (!sourcePath(path)) throw new Error("Invalid repository path");
    const absolute = realpathSync(join(root, path));
    if (!absolute.startsWith(boundary)) throw new Error("Source anchor escapes the repository");
    return readFileSync(absolute, "utf8");
  };
}

function fixturePolicy(census: SpawnCensus): SpawnPolicy {
  return { schemaVersion: 1, sourceRoot: "src", entries: census.calls.map((call) => ({
    path: call.path, symbol: call.symbol, primitive: call.primitive, callKey: call.callKey, reviewedSourceSha256: call.reviewedSourceSha256, fingerprintVersion: FINGERPRINT_VERSION,
    argvSource: "The fixture builds argv from the literal `--version` string in this function.", disposition: "no-target-secret",
    reason: "Only the literal `--version` argument reaches this fixture call; neither parameters nor external input are read.",
    provenance: { reviewer: "fixture reviewer", evidence: "Read the complete fixture function and traced its literal command and argv construction.", inputs: [] },
    falsifier: "Add a target-supplied value to this call's argv and rerun the owning fixture to require a new audit.",
  })) };
}

describe("spawn discovery bindings (#1778)", () => {
  const defaultConsumers = [
    ["child_process", 'native.spawn("x",[]);', "spawn"],
    ["process", 'native.getBuiltinModule("child_process").spawn("x",[]);', "spawn"],
    ["module", 'native.createRequire(import.meta.url)("child_process").spawn("x",[]);', "spawn"],
    ["util", 'import {execFile} from "child_process";native.promisify(execFile)("x",[]);', "execFile"],
    ["url", 'const cp=await import(new native.URL("node:child_process").href);cp.spawn("x",[]);', "spawn"],
  ] as const;
  const defaultBindings = [
    ["default clause", (module: string) => `import native from "node:${module}";`],
    ["named default", (module: string) => `import {default as native} from "node:${module}";`],
    ["namespace default", (module: string) => `import * as ns from "node:${module}";const native=ns.default;`],
    ["computed namespace default", (module: string) => `import * as ns from "node:${module}";const key="def"+"ault";const native=ns[key];`],
    ["awaited default", (module: string) => `const native=(await import("node:${module}")).default;`],
    ["destructured default", (module: string) => `const {default:native}=await import("node:${module}");`],
  ] as const;
  it.each(defaultConsumers.flatMap(([module, consumer, primitive]) => defaultBindings.map(([form, binding]) => [module, form, binding(module) + consumer, primitive] as const)))("tracks node:%s through its %s export", (_module, _form, source, primitive) => {
    const result = scanSource("src/default-consumer.ts", source);
    expect(result.errors).toEqual([]);
    expect(result.calls.map((call) => call.primitive)).toEqual([primitive]);
  });
  it.each(defaultConsumers)("refuses a repeated default on the CommonJS node:%s value", (module, consumer) => {
    const result = scanSource("src/default-consumer.ts", `import * as ns from "node:${module}";const native=ns.default.default;${consumer}`);
    expect(result.errors.join("\n")).toContain("default");
    expect(result.calls).toEqual([]);
  });
  const defaultEscapes = [
    ["promise", 'import * as ns from "node:MODULE";Promise.resolve(ns.default).then(consume);'],
    ["array", 'import * as ns from "node:MODULE";const values=[ns.default];'],
    ["object", 'import * as ns from "node:MODULE";const values={native:ns.default};'],
    ["return", 'import * as ns from "node:MODULE";function select(){return ns.default;}'],
    ["assignment", 'import * as ns from "node:MODULE";let native;native=ns.default;'],
    ["export assignment", 'import * as ns from "node:MODULE";export default ns.default;'],
    ["exported variable", 'import * as ns from "node:MODULE";export const selected=ns.default;'],
    ["exported alias", 'import * as ns from "node:MODULE";const native=ns.default;export {native};'],
    ["default re-export", 'export {default} from "node:MODULE";'],
    ["renamed default re-export", 'export {default as selected} from "node:MODULE";'],
    ["namespace re-export", 'export * as selected from "node:MODULE";'],
  ] as const;
  it.each(["process", "module"].flatMap((module) => defaultEscapes.map(([form, source]) => [module, form, source.replace("MODULE", module)] as const)))("refuses node:%s default %s escapes", (_module, _form, source) => {
    expect(scanSource("src/default-escape.ts", source).errors.join("\n")).toContain("escapes");
  });
  it.each([
    ['import {default as native} from "node:process";function local(native:any){native.getBuiltinModule("child_process").spawn("ordinary");}'],
    ['import * as ns from "node:process";function local(ns:any){ns.default.getBuiltinModule("child_process").spawn("ordinary");}'],
    ['import {default as native} from "other-module";native.getBuiltinModule("child_process").spawn("ordinary");'],
  ])("preserves a lexical or non-native default lookalike: %s", (source) => {
    expect(scanSource("src/default-shadow.ts", source)).toEqual({ calls: [], errors: [] });
  });
  it.each(["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"])("binds native CommonJS loaders and their lexical shadows in .%s", (extension) => {
    const source = 'const {spawn:launch}=require("child_process"); launch("x",[]); function local(require){const cp=require("child_process"); cp.spawn("ordinary");}';
    const result = scanSource(`src/fixture.${extension}`, source);
    expect(result.errors).toEqual([]);
    expect(result.calls.map((call) => call.primitive)).toEqual(["spawn"]);
  });
  it.each([
    ["named aliases", 'import {spawn as launch, exec} from "node:child_process"; launch("x",[]); exec("x",()=>{});', ["spawn", "exec"]],
    ["namespace and computed literal", 'import * as cp from "child_process"; cp.execFile("x",[]); cp["spawnSync"]("x",[]);', ["execFile", "spawnSync"]],
    ["default import", 'import cp from "node:child_process"; cp.fork("worker.js",[]);', ["fork"]],
    ["required aliases", 'const cp=require("node:child_process"); const {execSync:run}=cp; const fire=cp.spawn; const again=fire; run("x"); again("x",[]);', ["execSync", "spawn"]],
    ["inline require", 'require("node:child_process").execFileSync("x",[]);', ["execFileSync"]],
    ["import equals", 'import cp = require("node:child_process"); cp.spawn("x",[]);', ["spawn"]],
    ["promisify alias", 'import {execFile as run} from "node:child_process"; import {promisify as p} from "node:util"; const asyncRun=p(run); asyncRun("x",[]);', ["execFile"]],
    ["namespace promisify", 'import cp from "child_process"; import * as util from "util"; util.promisify(cp.exec)("x");', ["exec"]],
    ["required promisify", 'const {promisify:p}=require("util"); const cp=require("child_process"); const run=p(cp.execFile); run("x",[]);', ["execFile"]],
    ["createRequire binding", 'import {createRequire as make} from "node:module"; const require=make(import.meta.url); const {spawn}=require("node:child_process"); spawn("x",[]);', ["spawn"]],
    ["awaited import", 'const cp=await import("node:child_process"); cp.spawn("x",[]);', ["spawn"]],
    ["static module expression", 'const name="node:"+"child_process"; const cp=require(name); cp.exec("x");', ["exec"]],
    ["static file URL import", 'const file=new URL("../local.ts",import.meta.url).pathname; const local=await import(file); local.spawn("ordinary");', []],
    ["dynamic file URL import", 'import {pathToFileURL as fileURL} from "node:url"; const local=await import(fileURL(filename).href); local.spawn("ordinary");', []],
    ["builtin URL import", 'import {URL as NativeURL} from "node:url"; const cp=await import(new NativeURL("node:child_process").href); cp.spawn("x",[]);', ["spawn"]],
    ["loader type inspection", 'if(typeof require!=="undefined"){require("child_process").spawn("x",[]);}', ["spawn"]],
    ["native globalThis loader", 'globalThis.process.getBuiltinModule("node:child_process").spawn("x",[]);', ["spawn"]],
    ["native bare process loader twin", 'process.getBuiltinModule("node:child_process").spawn("x",[]);', ["spawn"]],
    ["native global loader", 'global.process.getBuiltinModule("child_process").execFile("x",[]);', ["execFile"]],
    ["native global object alias", 'const root=globalThis; root.process.getBuiltinModule("child_process").fork("x",[]);', ["fork"]],
    ["native global process alias", 'const p=global.process; p.getBuiltinModule("child_process").spawnSync("x",[]);', ["spawnSync"]],
    ["native global process destructuring", 'const {process:p}=globalThis; p.getBuiltinModule("child_process").execSync("x");', ["execSync"]],
    ["native global loader destructuring", 'const {getBuiltinModule:load}=globalThis.process; load("child_process").execFileSync("x",[]);', ["execFileSync"]],
    ["native global computed members", 'const key="get"+"BuiltinModule"; globalThis["process"][key]("child_process")["spawn"]("x",[]);', ["spawn"]],
    ["native global self aliases", 'global.globalThis.global.process.getBuiltinModule("child_process").spawn("x",[]);', ["spawn"]],
    ["native global optional members", 'globalThis?.process?.getBuiltinModule?.("child_process").spawn("x",[]);', ["spawn"]],
    ["native global require member", 'globalThis.require("child_process").spawn("x",[]);', ["spawn"]],
    ["native global createRequire chain", 'globalThis.process.getBuiltinModule("module").createRequire(import.meta.url)("child_process").spawn("x",[]);', ["spawn"]],
    ["native global mainModule loader", 'globalThis.process.mainModule.require("child_process").spawn("x",[]);', ["spawn"]],
    ["awaited native process loader", 'const p=await import("node:process");p.getBuiltinModule("child_process").spawn("x",[]);', ["spawn"]],
    ["native global promisify chain", 'const p=globalThis.process; const cp=p.getBuiltinModule("child_process"); p.getBuiltinModule("util").promisify(cp.execFile)("x",[]);', ["execFile"]],
    ["native global ordinary properties", 'const root=globalThis; const {env,cwd}=root.process; root.console.log(env,cwd());', []],
    ["shadowed globalThis parameter", 'function local(globalThis:any){globalThis.process.getBuiltinModule("child_process").spawn("ordinary");}', []],
    ["shadowed global parameter", 'function local(global:any){const {process:p}=global;p.getBuiltinModule("child_process").spawn("ordinary");}', []],
    ["shadowed globalThis declaration", 'const globalThis={process:custom};globalThis.process.getBuiltinModule("child_process").spawn("ordinary");', []],
    ["shadowed global loader alias", 'const load=globalThis.process.getBuiltinModule;function local(load:any){load("child_process").spawn("ordinary");}load("child_process").spawn("native",[]);', ["spawn"]],
    ["shadowed primitive", 'import {spawn} from "child_process"; function local(spawn: Function){spawn("not native");} spawn("x",[]);', ["spawn"]],
    ["shadowed namespace", 'import * as cp from "child_process"; function local(cp:any){cp.spawn("not native");} cp.spawn("x",[]);', ["spawn"]],
    ["sibling lexical aliases", 'import {spawn,exec} from "child_process"; function a(){const run=spawn;run("x",[]);} function b(){const run=exec;run("x");}', ["spawn", "exec"]],
    ["shadowed require", 'function local(require: Function){const cp=require("child_process"); cp.spawn("not native");}', []],
    ["lookalikes and strings", 'import {spawn} from "other-module"; spawn("ordinary"); const example="execFileSync(ignored)"; // spawn("comment")', []],
    ["type-only use", 'import type {spawn} from "child_process"; type Run=typeof spawn;', []],
  ] as const)("discovers %s without binding by global text name", (_label, source, expected) => {
    const result = scanSource("src/fixture.ts", source);
    expect(result.errors).toEqual([]);
    expect(result.calls.map((call) => call.primitive)).toEqual(expected);
  });

  it.each([
    ['import * as cp from "child_process"; cp[operation]("x");', "Unknown child_process member"],
    ['import {spawn} from "child_process"; consume(spawn);', "escapes"],
    ['import {spawn} from "child_process"; export {spawn};', "escapes"],
    ['export {spawn} from "child_process";', "re-export"],
    ['export import cp = require("child_process");', "re-export"],
    ['export const cp=require("child_process");', "escapes"],
    ['import {spawn} from "child_process"; const runners=[spawn]; runners[0]("x");', "escapes"],
    ['import {spawn} from "child_process"; const run=spawn.bind(null); run("x");', "Unsupported member"],
    ['import {spawn} from "child_process"; let run=spawn; run=replacement; run("x");', "escapes"],
    ['import {execFile} from "child_process"; function local(promisify:Function){const run=promisify(execFile); run("x");}', "escapes"],
    ['const {spawn,...rest}=require("child_process");', "escapes"],
    ['const cp=await import(moduleName); cp.spawn("x");', "Unresolved dynamic module loader"],
    ['import("child_process").then(cp=>cp.spawn("x"));', "Unsupported member"],
    ['function loader(){return require;} loader()("child_process").spawn("x");', "escapes"],
    ['import {createRequire} from "node:module"; consume(createRequire);', "escapes"],
    ['function local(URL: any){const cp=await import(new URL("node:child_process").href); cp.spawn("x");}', "Unresolved dynamic module loader"],
    ['function local(pathToFileURL: any){const cp=await import(pathToFileURL(filename).href); cp.spawn("x");}', "Unresolved dynamic module loader"],
    ['globalThis.process.getBuiltinModule(name).spawn("x",[]);', "Unresolved dynamic module loader"],
    ['globalThis.process[operation]("child_process").spawn("x",[]);', "native loader"],
    ['globalThis[property].getBuiltinModule("child_process").spawn("x",[]);', "native global"],
    ['consume(globalThis);', "escapes"],
    ['consume(global.process);', "escapes"],
    ['consume(globalThis.process.getBuiltinModule);', "escapes"],
    ['function loader(){return globalThis.process.getBuiltinModule;}loader()("child_process").spawn("x",[]);', "escapes"],
    ['const {...p}=globalThis.process;p.getBuiltinModule("child_process").spawn("x",[]);', "escapes"],
    ['const {process:{getBuiltinModule:load}}=globalThis;load("child_process").spawn("x",[]);', "escapes"],
    ['function local(p=globalThis.process){p.getBuiltinModule("child_process").spawn("x",[]);}', "overridable parameter default"],
    ['export const nativeRoot=globalThis;', "escapes"],
    ['const load=global.process.getBuiltinModule.bind(global.process);load("child_process").spawn("x",[]);', "native loader"],
    ['globalThis.process.getBuiltinModule.call(globalThis.process,"child_process").spawn("x",[]);', "native loader"],
    ['globalThis.process.getBuiltinModule.apply(globalThis.process,["child_process"]).spawn("x",[]);', "native loader"],
    ['globalThis.process.getBuiltinModule("module")._load("child_process").spawn("x",[]);', "native loader"],
    ['globalThis.process.mainModule.constructor._load("child_process").spawn("x",[]);', "native loader"],
    ['import("node:process").then(p=>p.getBuiltinModule("child_process").spawn("x",[]));', "native loader promise"],
    ['const p=import("node:process");consume(p);', "escapes"],
    ['import {spawn} from "child_process"; spawn("x",[', "Unparsed source"],
  ])("refuses an unresolved or escaping child-process value: %s", (source, message) => {
    expect(scanSource("src/fixture.ts", source).errors.join("\n")).toContain(message);
  });

  it("gives repeated calls unique keys while keeping keys stable across line shifts", () => {
    const source = 'import {spawn} from "child_process"; function run(){spawn("x",[]); spawn("x",[]);}';
    const original = scanSource("src/fixture.ts", source).calls;
    expect(new Set(original.map((call) => call.callKey)).size).toBe(2);
    expect(scanSource("src/fixture.ts", "// shifted\n\n" + source).calls.map((call) => call.callKey)).toEqual(original.map((call) => call.callKey));
    expect(original.every((call) => call.symbol === "run")).toBe(true);
  });
});

describe("spawn policy conservation (#1778)", () => {
  const source = 'import {spawn} from "node:child_process"; function run(){spawn("tool",["--version"]);}';
  const sources = { "src/fixture.ts": source };
  const readSource = (path: string): string => { if (!(path in sources)) throw new Error("missing"); return sources[path as keyof typeof sources]; };
  const census = discoverSources(sources);
  it("accepts one specific audited policy per discovered call", () => { expect(validatePolicy(census, fixturePolicy(census), readSource)).toEqual([]); });
  it.each([
    ["new file", { ...sources, "src/new-module.mjs": 'import {execFile} from "child_process"; execFile("tool",[secret]);' }],
    ["same-file new call", { "src/fixture.ts": source + '\nspawn("second",[secret]);' }],
  ])("refuses an unreviewed call in a %s", (_label, changed) => {
    expect(validatePolicy(discoverSources(changed), fixturePolicy(census), readSource).join("\n")).toContain("Missing policy");
  });
  it("refuses stale rows and a narrowed walk even when its remaining call is valid", () => {
    const wider = discoverSources({ ...sources, "src/nested/second.js": source });
    expect(validatePolicy(census, fixturePolicy(wider), readSource).join("\n")).toContain("stale policy key");
  });
  it("refuses zero discovery, duplicate policies and duplicate discovered keys", () => {
    expect(validatePolicy(discoverSources({}), { schemaVersion: 1, sourceRoot: "src", entries: [] }, readSource)).toEqual(expect.arrayContaining(["Source discovery examined zero files", "Spawn discovery found zero calls"]));
    const policy = fixturePolicy(census); policy.entries.push(policy.entries[0]!);
    expect(validatePolicy(census, policy, readSource).join("\n")).toContain("duplicate policy key");
    expect(validatePolicy({ ...census, calls: [...census.calls, census.calls[0]!] }, fixturePolicy(census), readSource)).toContain("Duplicate discovered call keys");
  });
  it.each(["", "fixed toolchain binary", "No target-derived secrets are in scope", "Safe internal toolchain command with no target-derived secret"])("refuses a blank or generic reason: %j", (reason) => {
    const policy = fixturePolicy(census); policy.entries[0]!.reason = reason;
    expect(validatePolicy(census, policy, readSource).join("\n")).toContain("reason: expected a specific audited explanation");
  });
  it.each(["argvSource", "provenance", "falsifier"])("refuses missing %s", (field) => {
    const policy = fixturePolicy(census); delete (policy.entries[0]! as unknown as Record<string, unknown>)[field];
    expect(validatePolicy(census, policy, readSource).join("\n")).toContain(field);
  });
  it.each(["argvSource", "reason"] as const)("requires a real spawning-source snippet in %s in addition to prose", (field) => {
    const policy = fixturePolicy(census);
    policy.entries[0]![field] = "The argument construction is reviewed and has no source-derived inputs in this particular call.";
    expect(validatePolicy(census, policy, readSource).join("\n")).toContain(`${field}: expected a backticked snippet`);
    policy.entries[0]![field] += " The actual source reads `invented-helper-that-does-not-exist`.";
    expect(validatePolicy(census, policy, readSource).join("\n")).toContain(`${field}: expected a backticked snippet`);
  });
  it("invalidates reviewed source after an argv builder changes without changing the call key", () => {
    const before = discoverSources({ "src/fixture.ts": 'import {spawn} from "child_process"; const args=["--version"]; spawn("tool",args);' });
    const after = discoverSources({ "src/fixture.ts": 'import {spawn} from "child_process"; const args=[secret]; spawn("tool",args);' });
    expect(after.calls[0]!.callKey).toBe(before.calls[0]!.callKey);
    expect(validatePolicy(after, fixturePolicy(before), readSource).join("\n")).toContain("reviewedSourceSha256");
  });
  it("requires and validates transitive helper/data fingerprints", () => {
    const policy = fixturePolicy(census); const row = policy.entries[0]!;
    row.provenance.inputs = [{ path: "src/argv-builder.json", sourceSha256: sha256('["--version"]') }];
    const read = (path: string): string => path === "src/argv-builder.json" ? '["--version"]' : readSource(path);
    expect(validatePolicy(census, policy, read)).toEqual([]);
    expect(validatePolicy(census, policy, () => '["changed"]')).toContainEqual(expect.stringContaining("stale source fingerprint"));
    row.provenance.inputs[0]!.path = "../outside.json";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("repository path");
    delete (row.provenance as unknown as Record<string, unknown>).inputs;
    expect(validatePolicy(census, policy, read).join("\n")).toContain("transitive argv input anchors");
  });
  it("binds guarded rows to real guard definitions and live named runtime tests", () => {
    const guardPath = "src/guard.ts", testPath = "src/guard.test.ts";
    const guard = 'export function assertArgvClean(args: string[]){if(args.includes("watched")) throw new Error("refused");}';
    const test = 'import {it,expect} from "vitest"; import {assertArgvClean} from "./guard"; it("refuses watched argv",()=>expect(()=>assertArgvClean(["watched"])).toThrow());';
    const read = (path: string): string => path === guardPath ? guard : path === testPath ? test : readSource(path);
    const policy = fixturePolicy(census); const row = policy.entries[0]!; row.disposition = "guarded";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("owning runtime-test anchors");
    row.guard = { path: guardPath, symbol: "assertArgvClean", sourceSha256: sourceFingerprint(guardPath, guard) };
    row.runtimeTests = [{ path: testPath, name: "refuses watched argv", sourceSha256: sourceFingerprint(testPath, test) }];
    expect(validatePolicy(census, policy, read)).toEqual([]);
    row.guard.symbol = "nonexistent";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("production guard definition");
    row.guard.symbol = "assertArgvClean";
    row.runtimeTests[0]!.name = "does not exist";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("existing runtime test");
    row.runtimeTests[0]!.name = "refuses watched argv";
    const skipped = test.replace('it("refuses', 'it.skip("refuses'); row.runtimeTests[0]!.sourceSha256 = sourceFingerprint(testPath, skipped);
    expect(validatePolicy(census, policy, (path) => path === testPath ? skipped : read(path)).join("\n")).toContain("existing runtime test");
  });
  it("checks runtimeTests anchors on a no-target-secret row exactly as on a guarded row (#1636)", () => {
    const testPath = "src/owner.test.ts";
    const test = 'import {it,expect} from "vitest"; it("builds a fixed argv",()=>expect(1).toBe(1));';
    const read = (path: string): string => path === testPath ? test : readSource(path);
    const policy = fixturePolicy(census); const row = policy.entries[0]!;
    expect(row.disposition).toBe("no-target-secret");
    row.runtimeTests = [{ path: testPath, name: "builds a fixed argv", sourceSha256: sourceFingerprint(testPath, test) }];
    expect(validatePolicy(census, policy, read)).toEqual([]);
    const changed = `${test} it("added after review",()=>{});`;
    const stale = validatePolicy(census, policy, (path) => path === testPath ? changed : read(path)).join("\n");
    expect(stale).toContain(`stale source fingerprint for ${testPath}`);
    expect(stale).toContain(`(${row.callKey})`);
    row.runtimeTests[0]!.name = "does not exist";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("existing runtime test");
    row.runtimeTests[0]!.name = "builds a fixed argv";
    row.runtimeTests[0]!.path = "src/missing.test.ts";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("source does not exist: src/missing.test.ts");
    (row as unknown as Record<string, unknown>).runtimeTests = "src/owner.test.ts";
    expect(validatePolicy(census, policy, read).join("\n")).toContain("expected an array of runtime-test anchors");
  });
  it.each(["skip", "skipIf(true)", "runIf(false)", "todo"])("does not accept an anchor hidden in describe.%s", (modifier) => {
    const source = `import {describe as suite,it as check} from "vitest"; suite.${modifier}("inactive",()=>{check("hidden",()=>{});}); check("ordinary",()=>{});`;
    expect(runtimeTestNames(source, "src/guard.test.ts")).toEqual(["ordinary"]);
  });
});

describe("spawn policy fingerprint version 2 (GitLab #1895)", () => {
  // A comment or formatting edit must not stale an audited row; a token edit must, wherever it lands.
  const spawning = 'import {spawn} from "node:child_process"; import {ARGS} from "./argv-builder"; const extra=["--version"]; function run(){spawn("tool",[...ARGS,...extra]);}';
  const input = 'export const ARGS = ["--quiet"];';
  const rowFor = (files: Record<string, string>): { census: SpawnCensus; policy: SpawnPolicy } => {
    const census = discoverSources({ "src/fixture.ts": files["src/fixture.ts"]! });
    const policy = fixturePolicy(census);
    policy.entries[0]!.provenance.inputs = [{ path: "src/argv-builder.ts", sourceSha256: sourceFingerprint("src/argv-builder.ts", files["src/argv-builder.ts"]!) }];
    return { census, policy };
  };
  const check = (reviewed: Record<string, string>, edited: Record<string, string>): string[] => {
    const census = discoverSources({ "src/fixture.ts": edited["src/fixture.ts"]! });
    const read = (path: string): string => { const text = edited[path]; if (text === undefined) throw new Error("missing"); return text; };
    return validatePolicy(census, rowFor(reviewed).policy, read);
  };
  const reviewed = { "src/fixture.ts": spawning, "src/argv-builder.ts": input };

  it("accepts the reviewed sources unchanged", () => { expect(check(reviewed, reviewed)).toEqual([]); });

  it("keeps the row valid after a comment-only and formatting-only edit to the spawning file and its input", () => {
    const edited = {
      "src/fixture.ts": `// Launches the tool.\n\n${spawning.replace("function run(){", "/** Runs it. */ function run() { ").replace("spawn(\"tool\",", "spawn( \"tool\" , /* the binary */  ")}\n\n/* end */\n`,
      "src/argv-builder.ts": `/* reviewed argv */\nexport const ARGS = [ "--quiet" ]; // trailing note\n`,
    };
    expect(edited["src/fixture.ts"]).not.toBe(spawning);
    expect(check(reviewed, edited)).toEqual([]);
  });

  it("still stales a row when a block moves between one-line and multi-line layout (the printer keeps that choice)", () => {
    // Conservative, not a guarantee: replaying 120 merges, a full token-tree fingerprint avoided no more re-stamps.
    const relaid = spawning.replace("function run(){", "function run(){\n");
    expect(check(reviewed, { ...reviewed, "src/fixture.ts": relaid }).join("\n")).toContain("entries[0].reviewedSourceSha256: does not match discovered source");
  });

  it("makes the row stale when one token of an argv expression changes in the spawning file or in an input", () => {
    const editedSpawning = spawning.replace('const extra=["--version"]', 'const extra=["--verbose"]');
    const spawningEdit = check(reviewed, { ...reviewed, "src/fixture.ts": editedSpawning }).join("\n");
    expect(spawningEdit).toContain(`entries[0].reviewedSourceSha256: does not match discovered source (discovered: ${sourceFingerprint("src/fixture.ts", editedSpawning)})`);
    const editedInput = input.replace('"--quiet"', '"--debug"');
    const inputEdit = check(reviewed, { ...reviewed, "src/argv-builder.ts": editedInput }).join("\n");
    expect(inputEdit).toContain(`stale source fingerprint for src/argv-builder.ts (version 2 fingerprint of the current file: ${sourceFingerprint("src/argv-builder.ts", editedInput)})`);
  });

  it("keeps a `//` or `/*` inside a string or template literal in the fingerprint", () => {
    const fingerprint = (text: string): string => sourceFingerprint("src/url.ts", text);
    expect(fingerprint('const u = "https://a.example//b";')).not.toBe(fingerprint('const u = "https://a.example//c";'));
    expect(fingerprint("const u = `x//${y}/*kept*/`;")).not.toBe(fingerprint("const u = `x//${y}/*gone*/`;"));
    expect(fingerprint('const u = "https://a.example"; // b')).toBe(fingerprint('const u = "https://a.example"; // c'));
    const urlInput = 'export const ARGS = ["--url=https://a.example//x"];';
    const urlReviewed = { ...reviewed, "src/argv-builder.ts": urlInput };
    expect(check(urlReviewed, urlReviewed)).toEqual([]);
    expect(check(urlReviewed, { ...urlReviewed, "src/argv-builder.ts": urlInput.replace("//x", "//y") }).join("\n")).toContain("stale source fingerprint for src/argv-builder.ts");
  });

  it("keeps a literal's source spelling, which depends on parsedSource binding parent pointers (GitLab #1899)", () => {
    const fingerprint = (text: string): string => sourceFingerprint("src/literal.ts", text);
    expect(fingerprint("const a = 'x';")).not.toBe(fingerprint('const a = "x";'));
    expect(fingerprint("const b = 0x10;")).not.toBe(fingerprint("const b = 16;"));
  });

  it("binds the shebang, a non-source anchor and a source the parser rejects by every byte", () => {
    expect(sourceFingerprint("src/bin.mjs", "#!/usr/bin/env node\nrun();")).not.toBe(sourceFingerprint("src/bin.mjs", "#!/usr/bin/env -S node --inspect\nrun();"));
    expect(sourceFingerprint("src/args.sql", "select 1; -- a")).not.toBe(sourceFingerprint("src/args.sql", "select 1; -- b"));
    expect(sourceFingerprint("src/broken.ts", "const = ; // a")).not.toBe(sourceFingerprint("src/broken.ts", "const = ; // b"));
  });

  it("refuses a row that does not carry fingerprint version 2", () => {
    const { census, policy } = rowFor(reviewed);
    const read = (path: string): string => reviewed[path as keyof typeof reviewed];
    for (const version of [undefined, 1]) {
      (policy.entries[0] as unknown as Record<string, unknown>).fingerprintVersion = version;
      const message = validatePolicy(census, policy, read).join("\n");
      expect(message).toContain(`entries[0].fingerprintVersion: expected 2, found ${JSON.stringify(version)}`);
      expect(message).toContain("(sourceFingerprint in src/secret-spawn-guard.test.ts): this row's \"stale source fingerprint\" errors");
    }
  });
});

describe("spawn source walk (#1778)", () => {
  it.each(["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"])("requires policy for an actual new default-loader file in .%s", (extension) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-default-spawn-walk-"));
    const base = 'import {spawn} from "child_process";spawn("tool",["--version"]);';
    try {
      mkdirSync(join(root, "src"));
      writeFileSync(join(root, "src/base.ts"), base);
      const policy = fixturePolicy(discoverProduction(root));
      const path = `src/added.${extension}`;
      writeFileSync(join(root, path), 'async function run(fixtureSecret){const {default:p}=await import("node:process");p.getBuiltinModule("child_process").spawn("tool",[fixtureSecret]);}');
      const current = discoverProduction(root);
      expect(current.errors).toEqual([]);
      expect(current.calls.map((call) => call.path)).toContain(path);
      expect(validatePolicy(current, policy, repositoryReader(root)).join("\n")).toContain(`Missing policy for ${path}#`);
      writeFileSync(join(root, path), 'function local(p){p.default.getBuiltinModule("child_process").spawn("ordinary");}');
      expect(validatePolicy(discoverProduction(root), policy, repositoryReader(root))).toEqual([]);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it.each(["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"])("requires policy for an actual new native-global loader file in .%s", (extension) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-global-spawn-walk-"));
    const base = 'import {spawn} from "child_process"; spawn("tool",["--version"]);';
    try {
      mkdirSync(join(root, "src"));
      writeFileSync(join(root, "src/base.ts"), base);
      const policy = fixturePolicy(discoverProduction(root));
      const path = `src/added.${extension}`;
      writeFileSync(join(root, path), 'const cp=globalThis.process.getBuiltinModule("node:child_process"); cp.spawn("tool",[fixtureSecret]);');
      const current = discoverProduction(root);
      expect(current.errors).toEqual([]);
      expect(current.calls.map((call) => call.path)).toContain(path);
      expect(validatePolicy(current, policy, repositoryReader(root)).join("\n")).toContain(`Missing policy for ${path}#`);
      writeFileSync(join(root, path), 'function local(globalThis){globalThis.process.getBuiltinModule("child_process").spawn("ordinary");}');
      expect(validatePolicy(discoverProduction(root), policy, repositoryReader(root))).toEqual([]);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("discovers nested production files in every JS/TS extension while excluding only tests, fixtures and declarations", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-spawn-walk-"));
    const included = ["src/root.ts", "src/new/nested.tsx", "src/module.mts", "src/module.cts", "src/browser.js", "src/view.jsx", "src/heavy-test-plan.mjs", "src/legacy.cjs"];
    const excluded = ["src/example.test.ts", "src/example.spec.mjs", "src/example.test-d.ts", "src/type.d.ts", "src/type.d.mts", "src/type.d.cts", "src/__tests__/x.ts", "src/tests/x.js", "src/fixtures/x.mjs", "src/__fixtures__/x.ts", "src/test-fixtures/x.cts", "src/node_modules/x.js", "src/readme.md"];
    try {
      for (const path of [...included, ...excluded]) { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), 'import {spawn} from "child_process"; spawn("tool",["--version"]);'); }
      expect(productionPaths(root)).toEqual([...included].sort());
      const census = discoverProduction(root);
      expect(census.errors).toEqual([]);
      expect(census.calls.map((call) => call.path).sort()).toEqual([...included].sort());
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});

describe("embedded launcher templates (GitLab #1360)", () => {
  const host = [
    'const OWNED = String.raw`const cp=require("node:child_process");process.stdin.on("end",()=>{cp.spawn(r.bin,r.args,{env:r.env});});`;',
    "function guardArgv(request){if(request.args.includes(request.env.TOKEN))throw Error('refused');}",
    "function payload(request){return JSON.stringify({request});}",
    "function ship(request){guardArgv(request);const bytes=payload(request);return [\"node\",\"-e\",OWNED,bytes];}",
  ].join("\n");
  const testText = 'import {describe,it} from "vitest"; const docker=process.env.D; describe.skipIf(!docker)("physical",()=>{it("runs the owned launcher",()=>{});}); it("ordinary guard",()=>{});';
  const sources = { "src/owned.ts": host };
  const read = (text: string) => (path: string): string => path === "src/owned.ts" ? text : path === "src/owned.test.ts" ? testText : (() => { throw new Error("missing"); })();
  const rowFor = (census: SpawnCensus, text = host): TemplatePolicyEntry => {
    const template = census.templates[0]!;
    const anchorTo = (symbol: string): SymbolAnchor => ({ path: "src/owned.ts", symbol, sourceSha256: sourceFingerprint("src/owned.ts", text) });
    return {
      templateKey: template.templateKey, path: template.path, symbol: template.symbol, templateSha256: template.templateSha256, fingerprintVersion: FINGERPRINT_VERSION, callKeys: template.calls.map((call) => call.callKey),
      inputConstructor: anchorTo("payload"), guard: anchorTo("guardArgv"), consumer: anchorTo("ship"),
      reason: "The owned template launches only the admitted request through `cp.spawn(r.bin,r.args` after the parent guard ran.",
      provenance: { reviewer: "fixture reviewer", evidence: "Read the complete fixture template, its payload constructor and the shipping consumer." },
      falsifier: "Append an environment value to the template argv and rerun this fixture to require a new audit.",
      runtimeTests: [{ path: "src/owned.test.ts", name: "runs the owned launcher", sourceSha256: sourceFingerprint("src/owned.test.ts", testText), gate: "physical-docker" }],
    };
  };
  const census = discoverSources(sources);
  const policyWith = (row?: TemplatePolicyEntry): SpawnPolicy => ({ schemaVersion: 1, sourceRoot: "src", entries: [], ...(row ? { templates: [row] } : {}) });
  const templateErrors = (errors: string[]) => errors.filter((error) => error !== "Spawn discovery found zero calls");

  it("discovers an embedded launcher separately from host-source call counts", () => {
    expect(census.errors).toEqual([]);
    expect(census.calls).toEqual([]);
    expect(census.templates).toHaveLength(1);
    expect(census.templates[0]).toMatchObject({ templateKey: "src/owned.ts#template:OWNED", symbol: "OWNED" });
    expect(census.templates[0]!.calls.map((call) => call.argvExpression)).toEqual(["r.args"]);
    expect(templateErrors(validatePolicy(census, policyWith(rowFor(census)), read(host)))).toEqual([]);
  });

  it("refuses a discovered template with no registry row, and a row whose template is gone", () => {
    expect(validatePolicy(census, policyWith(), read(host))).toContain("Missing template policy for src/owned.ts#template:OWNED");
    const gone = discoverSources({ "src/owned.ts": host.replace('require("node:child_process")', "{}") });
    expect(validatePolicy(gone, policyWith(rowFor(census)), read(host)).join("\n")).toContain("stale template key");
  });

  it("fails the exact argv mutation before execution: digest and call key both move", () => {
    const mutated = host.replace("cp.spawn(r.bin,r.args,", "cp.spawn(r.bin,[...r.args,r.env.APP_TOKEN],");
    expect(mutated).not.toBe(host);
    const errors = templateErrors(validatePolicy(discoverSources({ "src/owned.ts": mutated }), policyWith(rowFor(census)), read(mutated))).join("\n");
    expect(errors).toContain("stale template digest");
    expect(errors).toContain("callKeys: embedded launcher calls");
  });

  it("refuses a changed guard binding and a consumer that stops calling the guard or shipping the template", () => {
    const row = rowFor(census); row.guard = { ...row.guard, symbol: "missingGuard" };
    expect(validatePolicy(census, policyWith(row), read(host)).join("\n")).toContain("guard: expected an existing production definition");
    const unguarded = host.replace("guardArgv(request);const bytes", "const bytes");
    const unguardedCensus = discoverSources({ "src/owned.ts": unguarded });
    expect(validatePolicy(unguardedCensus, policyWith(rowFor(unguardedCensus, unguarded)), read(unguarded)).join("\n")).toContain("does not call the bound guard guardArgv");
    const unshipped = host.replace('"-e",OWNED,', '"-e","",');
    const unshippedCensus = discoverSources({ "src/owned.ts": unshipped });
    expect(validatePolicy(unshippedCensus, policyWith(rowFor(unshippedCensus, unshipped)), read(unshipped)).join("\n")).toContain("ship does not ship OWNED");
  });

  it("does not read a conditional suite as ordinary-gate evidence", () => {
    const row = rowFor(census); row.runtimeTests[0]!.gate = "ordinary";
    expect(validatePolicy(census, policyWith(row), read(host)).join("\n")).toContain("expected one existing runtime test by name and gate");
    row.runtimeTests[0] = { ...row.runtimeTests[0]!, name: "ordinary guard" };
    expect(templateErrors(validatePolicy(census, policyWith(row), read(host)))).toEqual([]);
  });

  it.each([
    ["a template with substitutions", 'const OWNED = `require("child_process").spawn(${bin})`;', "Unsupported embedded launcher template form (template with substitutions)"],
    ["a non-raw tagged template", 'const OWNED = dedent`require("child_process").spawn("x")`;', "Unsupported embedded launcher template form (template tagged dedent)"],
    ["an unnamed literal", 'run(["-e", "require(\'node:child_process\').spawn(\'x\')"]);', "must initialize a module-level named const"],
    ["a template whose launcher discovery cannot resolve", 'const OWNED = "const c=require(\'child_process\');";', "loads child_process but discovery resolved no launcher call"],
  ])("gives actionable unresolved disclosure for %s", (_label, text, message) => {
    expect(discoverSources({ "src/owned.ts": text }).errors.join("\n")).toContain(message);
  });

  const BS = String.fromCharCode(92);
  const U = `${BS}u`;
  // GitLab #1783: the census read a literal's source text, so a launcher whose loader string is escaped or built up
  // was missed. Each shape is the acceptance verifier's probe of MR !177, or its kin; every one is either found as a
  // template (its calls discovered) or disclosed by name, never silently passed.
  it.each([
    ["a \\x escape in a string literal", String.raw`export const T = "require('child\x5fprocess').execSync('id')";`],
    // `U` keeps the backslash-u escapes below out of this file's own text, where an editor or tool could cook them.
    ["a \\u escape in a template literal", "export const T = `require(\"child" + U + "005fprocess\").execSync(\"id\")`;"],
    ["a \\u{} escape in a string literal", String.raw`export const T = "require('child\u{5f}process').execSync('id')";`],
    ["an identity escape in a string literal", String.raw`export const T = "require('child\_process').execSync('id')";`],
    ["a line continuation in a string literal", "export const T = \"require('child_\\\nprocess').execSync('id')\";"],
    ["String.raw holding a \\u escape the program reads", "export const T = String.raw`require(\"child" + U + "005fprocess\").execSync(\"id\")`;"],
    ["String.raw holding an escaped require", "export const T = String.raw`requ" + U + "0069re(\"child_process\").execSync(\"id\")`;"],
    ["String.raw holding an identity escape the program reads", "export const T = String.raw`require(\"child" + BS + "_process\").execSync(\"id\")`;"],
    ["String.raw holding a line continuation the program reads", "export const T = String.raw`require(\"child_" + BS + "\nprocess\").execSync(\"id\")`;"],
    ["a concatenation of string literals", `export const T = "require('child_" + "process').execSync('id')";`],
    ["a concatenation across a template and String.raw", "export const T = `require('child_` + String.raw`process').execSync('id')`;"],
    ["a parenthesized concatenation", `export const T = ("require('chi" + ("ld_pro" + "cess')")) + ".execSync('id')";`],
    // GitLab #2084: a const piece, .concat and [...].join of fixed strings now resolve, so the launcher is bound as a
    // template (its digest and calls) instead of disclosed. Until #2084 each was disclosed by a fragment test.
    ["a concatenation with a const in it", "const mod = 'process'; export const T = \"require('child_\" + mod + \"').execSync('id')\";"],
    [".concat of fixed strings", "export const T = \"require('child_\".concat(\"process').execSync('id')\");"],
    ["[...].join of fixed strings", "export const T = [\"require('child_\", \"process').execSync('id')\"].join(\"\");"],
    ["[...].join with the module name whole", "export const T = [\"require('\", \"child_process\", \"').execSync('id')\"].join(\"\");"],
  ])("finds a launcher hidden by %s (GitLab #1783)", (_label, text) => {
    const found = discoverSources({ "src/x.ts": text });
    expect(found.errors).toEqual([]);
    expect(found.templates.map((template) => template.templateKey)).toEqual(["src/x.ts#template:T"]);
    expect(found.templates[0]!.calls.map((call) => call.primitive)).toEqual(["execSync"]);
  });

  it.each([
    ["a template whose substitution completes the module name", "const mod = 'process'; export const T = `require('child_${mod}').execSync('id')`;"],
    ["a template whose substitution is the whole module name", "export const T = (mod) => `require(\"${mod}\").execSync('id')`;"],
    ["String.raw with a substitution", "const mod = 'child_process'; export const T = String.raw`require(\"${mod}\")`;"],
    // 283-R1-2: the fixed parts joined by an expression other than + (each a probe of the round-1 review or confirm pass).
    ["a const name holding the loader's start", "const A = \"require('child_\"; export const T = A + \"process').execSync('id')\";"],
    ["+= onto the program string", "let s = \"require('child_\"; s += \"process').execSync('id')\"; export const T = s;"],
    ["let T then += onto it", "let T = \"require('child_\"; T += \"process').execSync('id')\";"],
    ["a name split mid-word inside quotes", "export const T = [\"x = r('chi\", \"ld_process')\"].join(\"\");"],
    ["a name's end joined to a computed start", "export const T = [start(), \"ld_process').execSync('id')\"].join(\"\");"],
    ["a name's start joined to a computed end", "export const T = [\"x = r('child_\", end()].join(\"\");"],
    // 283-S1-4: a fully static program that loads child_process another way than a require call.
    ["an aliased require in a static program", "export const T = 'const r = require; r(\"child_process\").execSync(\"id\")';"],
    ["createRequire in a static program", "export const T = 'require(\"node:module\").createRequire(__filename)(\"child_process\").execSync(\"id\")';"],
  ])("discloses %s by name instead of passing it (GitLab #1783)", (_label, text) => {
    const found = discoverSources({ "src/x.ts": text });
    expect(found.errors.join("\n")).toMatch(/^src\/x\.ts:1: (?:Unresolvable embedded launcher construction|Unsupported embedded launcher template form|Unresolved embedded launcher fragment)/m);
  });

  // 283-S1-4: a static import of child_process in a string program is a loader, so its program is scanned as a template.
  it.each([
    ["a named static import", "export const T = 'import { execSync } from \"node:child_process\"; execSync(\"id\");';"],
    ["a namespace static import", "export const T = 'import * as cp from \"child_process\"; cp.execSync(\"id\");';"],
  ])("finds a launcher loaded by %s (283-S1-4)", (_label, text) => {
    const found = discoverSources({ "src/x.ts": text });
    expect(found.templates.map((template) => template.templateKey)).toEqual(["src/x.ts#template:T"]);
    expect(found.templates[0]!.calls.map((call) => call.primitive)).toEqual(["execSync"]);
  });

  it.each([
    ["a concatenation that loads nothing", `export const T = "chi" + "ld";`],
    ["prose naming a child process", "export const T = `the ${tool} child process exited`;"],
    ["prose naming a dynamic import", "export const T = `load ${lib} with \\`React.lazy(() => import(...))\\``;"],
    ["prose naming unlisted imports", "export const T = `Unlisted import(s) in ${file}`;"],
    // 283-R1-2: whole strings that joining does not turn into this loader (production texts of this shape exist).
    ["a require that names another module", "export const T = \"const { encode } = require('next-auth/jwt');\";"],
    ["child_process named in prose", "export const T = \"Restart Harvey with Node child_process and stream debug logging disabled\";"],
    ["the module name alone", "export const T = \"node:child_process\";"],
    ["arithmetic", "export const T = 1 + 2 + n;"],
  ])("passes %s (GitLab #1783)", (_label, text) => {
    expect(discoverSources({ "src/x.ts": text })).toMatchObject({ templates: [], errors: [] });
  });

  // GitLab #2084 (shape 8 of the 283-R2-3 review, and kin): pieces too small to hold a fragment (no quote edge, no loader
  // call) joined by an all-static expression resolve to one program, so the launcher is a template with its calls bound.
  // On the code of MR !283 each gave no template and no error.
  it.each([
    ["[...fixed].join(\"\") of fragment-free pieces (shape 8)", "export const T = [\"req\", \"uire(\\\"\", \"child_\", \"proc\", \"ess\", \"\\\").execSync('id')\"].join(\"\");"],
    ["[...fixed].join(separator)", "export const T = [\"require(\\\"child\", \"process\\\").execSync('id')\"].join(\"_\");"],
    ["fixed.concat(...fixed) of fragment-free pieces", "export const T = \"req\".concat(\"uire(\\\"\", \"child_\", \"proc\", \"ess\", \"\\\").execSync('id')\");"],
    ["+= of fragment-free pieces onto a let initialised with a fixed string", "let s = \"req\"; s += \"uire(\\\"\"; s += \"child_\"; s += \"proc\"; s += \"ess\"; s += \"\\\").execSync('id')\"; export const T = s;"],
    ["a join nested in a + chain", "export const T = [\"req\", \"uire(\\\"\"].join(\"\") + [\"child_\", \"proc\", \"ess\"].join(\"\") + \"\\\").execSync('id')\";"],
  ])("binds a launcher split by %s as a template (GitLab #2084)", (_label, text) => {
    const found = discoverSources({ "src/x.ts": text });
    expect(found.errors).toEqual([]);
    expect(found.templates.map((template) => template.templateKey)).toEqual(["src/x.ts#template:T"]);
    expect(found.templates[0]!.calls.map((call) => call.primitive)).toEqual(["execSync"]);
  });

  it.each([
    ["a += inside a loop", "let s = \"req\"; for (const p of PIECES) s += p; export const T = s;"],
    ["a plain reassignment", "let s = \"req\"; s = other(); s += \"uire\"; export const T = s;"],
    ["a join of a computed piece", "export const T = [\"req\", piece()].join(\"\");"],
    ["a read inside a nested function", "let s = \"req\"; const f = () => s; s += \"uire\"; export const T = f;"],
  ])("does not resolve %s to a fixed value", (_label, text) => {
    expect(discoverSources({ "src/x.ts": text })).toMatchObject({ templates: [], errors: [] });
  });

  // GitLab #2084 (shapes 1-7 of the 283-R2-3 review): a fixed string that is itself a program and builds the module name
  // when it runs. Each names the module in pieces beside a loader call; on the code of MR !283 each passed silently.
  const BT = "`";
  it.each([
    ["a + inside the program (shape 1)", "export const T = \"require('chi' + 'ld_process').execSync('id')\";"],
    ["a join inside the program (shape 2)", "export const T = \"require(['child', 'process'].join('_')).execSync('id')\";"],
    ["a name assembled in a const inside the program (shape 3)", "export const T = \"const n = 'child_' + 'process'; require(n).execSync('id')\";"],
    ["a dynamic import inside the program (shape 4)", "export const T = \"import('child_' + 'process').then((m) => m.execSync('id'))\";"],
    ["a nested template inside the program (shape 5)", `export const T = "require(${BT}child_\${'process'}${BT}).execSync('id')";`],
    ["the node: prefix assembled inside the program (shape 6)", "export const T = \"require('node:' + 'child_' + 'process').execSync('id')\";"],
    ["getBuiltinModule inside the program (shape 7)", "export const T = \"process.getBuiltinModule('child_' + 'process').execSync('ls')\";"],
    ["concat inside the program (shape 7)", "export const T = \"require('child'.concat('_process')).execSync('id')\";"],
  ])("discloses %s by content key (GitLab #2084)", (_label, text) => {
    expect(discoverSources({ "src/x.ts": text }).errors.join("\n")).toMatch(/^src\/x\.ts:1: Unresolved embedded launcher program \(a fixed string that names child_process in pieces beside a loader call.*\[disclosure src\/x\.ts#[0-9a-f]{16}\]$/m);
  });

  // GitLab #2084 criteria 1 and 2: each program-execution sink kind, reached by a split launcher whose pieces hold no
  // fragment. A fixed split resolves to the template it runs; a computed one is named as an unresolved program. On the
  // code of MR !283 every row gave no template, no sink and no error.
  const SINK_USES: [SinkKind, string, string][] = [
    ["node-eval", "spawnSync with process.execPath and -e", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["-e", P]);'],
    ["node-eval", "an argv whose node element precedes --eval", 'export const ARGV = ["node", "--input-type=module", "--eval", P];'],
    ["node-eval", "an argv const passed to a node command", 'import { execFileSync } from "node:child_process"; const argv = ["-p", P]; execFileSync("node", argv);'],
    ["node-eval", "a tsx argv run through a wrapper", 'export const run = (sh) => sh("pnpm", ["exec", "tsx", "-e", P]);'],
    ["node-stdin", "a node child with no script and the program as input", 'import { spawnSync } from "node:child_process"; spawnSync("node", [], { input: P });'],
    ["node-stdin", "a node child reading - with the program as input", 'import { execFileSync } from "node:child_process"; execFileSync(process.execPath, ["-"], { input: P });'],
    ["eval", "a direct eval", "eval(P);"],
    ["eval", "globalThis.eval", "globalThis.eval(P);"],
    ["eval", "an indirect (0, eval)", "(0, eval)(P);"],
    ["function-constructor", "new Function", "new Function(P)();"],
    ["function-constructor", "Function with parameters", 'Function("a", P)(1);'],
    ["vm", "a default-imported vm", 'import vm from "node:vm"; vm.runInNewContext(P);'],
    ["vm", "a named vm Script", 'import { Script } from "vm"; new Script(P).runInThisContext();'],
    ["vm", "a required vm namespace", 'const vm = require("node:vm"); vm.runInThisContext(P);'],
    ["vm", "a namespace-imported compileFunction", 'import * as vm from "node:vm"; vm.compileFunction(P)();'],
    ["worker-eval", "a Worker with eval: true", 'import { Worker } from "node:worker_threads"; new Worker(P, { eval: true });'],
    // 312-R1-1: node's value-taking options before the flag, and a const that resolves to an option.
    ["node-eval", "--import with its value before -e", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--import", "./loader.mjs", "-e", P]);'],
    ["node-eval", "-r with its value before -e", 'import { spawnSync } from "node:child_process"; spawnSync("node", ["-r", "ts-node/register", "-e", P]);'],
    ["node-eval", "a const flag before -e", 'import { spawnSync } from "node:child_process"; const LOADER = "--import=tsx"; spawnSync(process.execPath, [LOADER, "-e", P]);'],
    ["node-stdin", "a node child with --import and its value, reading stdin", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--import", "tsx"], { input: P });'],
  ];
  // 312-R2-1: an unlisted option followed by an element that is not a `-`-led literal may be taking it as its value.
  it.each([
    ["--allow-fs-read and its value before -e", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--permission", "--allow-fs-read", "/tmp", "-e", P]);', "node-eval", "/tmp"],
    ["--test-reporter and its value before -e", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--test-reporter", "spec", "-e", P]);', "node-eval", "spec"],
    ["--test-reporter and its value, reading stdin", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--test-reporter", "spec"], { input: P });', "node-stdin", "spec"],
    ["an unlisted option then a script, the fail-closed cost", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--no-warnings", "build.mjs", "-e", "x"]);', "node-eval", "build.mjs"],
  ])("reads %s as an unresolved sink", (_label, text, kind, element) => {
    const found = discoverSources({ "src/x.ts": `${FIXED_SPLIT}\n${text}` });
    expect(found.sinks.map((sink) => sink.kind)).toEqual([kind]);
    expect(found.errors.join("\n")).toContain(`Unresolved program at a ${kind} sink`);
    expect(found.errors.join("\n")).toContain(`the argv element "${element}" is not resolved`);
  });

  it("keeps the stdin sink when an eval flag follows - as an argument of the stdin program", () => {
    const found = discoverSources({ "src/x.ts": `${COMPUTED_SPLIT}\nimport { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["-", "-e"], { input: P });` });
    expect(found.sinks.map((sink) => sink.kind)).toEqual(["node-stdin"]);
  });

  // GitLab #2167 (312-R3-1, 312-S3-1): an argv wrapped in parentheses, `as`, `as const` or `satisfies`, and a node-like
  // element before a script or `-`, each still give exactly one unresolved sink.
  const IMPORT_SPAWN = 'import { spawnSync } from "node:child_process";';
  it.each([
    ["a node-like parameter, a script and -e, reading stdin", `${IMPORT_SPAWN} export function run(nodeFlag) { spawnSync(process.execPath, [nodeFlag, "x.mjs", "-e"], { input: P }); }`],
    ["a node-like parameter, - and -e, reading stdin", `${IMPORT_SPAWN} export function run(nodeFlag) { spawnSync(process.execPath, [nodeFlag, "-", "-e"], { input: P }); }`],
    ["an argv cast with as", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "-e", P] as string[]);`],
    ["a parenthesised argv, reading stdin", `${IMPORT_SPAWN} spawnSync(process.execPath, ([X, "-", "-e"]), { input: P });`],
    ["an argv const checked with satisfies", `${IMPORT_SPAWN} const ARGV = [X, "-e", P] satisfies string[]; spawnSync(process.execPath, ARGV);`],
    ["a node literal after - before a script, reading stdin", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "-", "node", "x", "-e"], { input: P });`],
    ["an as const argv const with an unlisted option", `${IMPORT_SPAWN} const ARGV = ["--test-reporter", "spec", "-e", P] as const; spawnSync(process.execPath, ARGV);`],
    ["an as const argv", `${IMPORT_SPAWN} spawnSync(process.execPath, ["-e", P] as const);`],
  ])("reads %s as one unresolved sink (GitLab #2167)", (_label, text) => {
    const found = discoverSources({ "src/x.ts": `${COMPUTED_SPLIT}\n${text}` });
    expect(found.sinks).toHaveLength(1);
    expect(found.errors.filter((error) => error.includes("Unresolved program"))).toHaveLength(1);
  });

  // GitLab #2167 note (round 5): an outer unresolved element before a node-like element keeps its own node-stdin sink;
  // the eval sink recorded for the inner node does not stand in for it.
  it.each([
    ["an unresolved element before a node literal", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "node", "-e", "1"], { input: P });`, ["node-eval", "node-stdin"], "X"],
    ["an unresolved element before process.execPath", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, process.execPath, "-e", "1"], { input: P });`, ["node-eval", "node-stdin"], "X"],
    ["an as const argv with --eval=", `${IMPORT_SPAWN} const ARGV = [X, "node", "--eval=1"] as const; spawnSync(process.execPath, ARGV, { input: P });`, ["node-eval", "node-stdin"], "X"],
    ["an unresolved element before a node literal, no input", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "node", "-e", "1"]);`, ["node-eval", "node-stdin"], "X"],
    ["two unresolved elements around a node literal", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "node", Y, "-e", "1"], { input: P });`, ["node-eval", "node-stdin"], "X"],
    ["a node-like parameter before -e, reading stdin", `${IMPORT_SPAWN} export function run(nodeFlag) { spawnSync(process.execPath, [nodeFlag, "-e", P], { input: P }); }`, ["node-eval", "node-stdin"], "nodeFlag"],
  ] as const)("keeps the outer node-stdin sink for %s (GitLab #2167)", (_label, text, kinds, element) => {
    const found = discoverSources({ "src/x.ts": `${COMPUTED_SPLIT}\n${text}` });
    expect(found.sinks.map((sink) => sink.kind).sort()).toEqual([...kinds]);
    expect(found.errors.some((error) => error.includes("Unresolved program at a node-stdin sink") && error.includes(`the argv element ${element} is not resolved`))).toBe(true);
  });

  // The controls for the change above: an argv whose ambiguity the node-eval sink already discloses gives one sink.
  it.each([
    ["an unresolved element before -e, reading stdin", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "-e", P], { input: P });`],
    ["an unresolved element before -e, no input", `${IMPORT_SPAWN} spawnSync(process.execPath, [X, "-e", P]);`],
    ["the same argv held in a const", `${IMPORT_SPAWN} const ARGV = [X, "-e", P]; spawnSync(process.execPath, ARGV, { input: P });`],
    ["an unlisted option and its value, reading stdin", `${IMPORT_SPAWN} spawnSync(process.execPath, ["--test-reporter", "spec", "-e", P], { input: P });`],
    ["an unlisted option before an unresolved element", `${IMPORT_SPAWN} spawnSync(process.execPath, ["--foo", X, "-e", P], { input: P });`],
  ])("still reads %s as one sink (GitLab #2167)", (_label, text) => {
    expect(discoverSources({ "src/x.ts": `${COMPUTED_SPLIT}\n${text}` }).sinks).toHaveLength(1);
  });

  // 312-R2-3: two sinks with one key need a review that covers both.
  it("refuses a second identical sink when the review covers one occurrence", () => {
    const keys = discoverSources({ "src/x.ts": "eval(code);\neval(code);" }).sinks.map((sink) => sink.key);
    expect(keys).toHaveLength(2);
    expect(new Set(keys).size).toBe(1);
    expect(sinkReviewMismatch(keys, { [keys[0]!]: "one reviewed occurrence" }).unreviewed).toEqual([`${keys[0]} x2 (reviewed x1)`]);
    expect(sinkReviewMismatch(keys, { [keys[0]!]: { count: 2, reason: "both reviewed" } })).toEqual({ unreviewed: [], stale: [] });
    expect(sinkReviewMismatch(keys.slice(1), { [keys[0]!]: { count: 2, reason: "both reviewed" } }).stale).toEqual([`${keys[0]} x2 (found x1)`]);
  });
  const FIXED_SPLIT = "const P = [\"req\", \"uire(\\\"\", \"child_\", \"proc\", \"ess\", \"\\\").execSync('id')\"].join(\"\");";
  const COMPUTED_SPLIT = "const P = PIECES.map((piece) => piece).join(\"\");";
  it.each(SINK_USES)("resolves a fixed split launcher at a %s sink (%s) to its template", (kind, _label, use) => {
    const found = discoverSources({ "src/x.ts": `${FIXED_SPLIT}\n${use}` });
    expect(found.errors).toEqual([]);
    expect(found.templates.map((template) => template.templateKey)).toEqual(["src/x.ts#template:P"]);
    expect(found.sinks.map((sink) => [sink.kind, sink.program])).toEqual([[kind, "template P"]]);
  });
  it.each(SINK_USES)("names a computed split launcher at a %s sink (%s) as an unresolved program", (kind, _label, use) => {
    const found = discoverSources({ "src/x.ts": `${COMPUTED_SPLIT}\n${use}` });
    expect(found.templates).toEqual([]);
    expect(found.sinks.map((sink) => sink.kind)).toEqual([kind]);
    expect(found.errors.join("\n")).toMatch(new RegExp(`^src/x\\.ts:2: Unresolved program at a ${kind} sink \\(P\\);.*\\[sink src/x\\.ts#${kind}#unresolved:[0-9a-f]{16}\\]$`, "m"));
  });

  it.each([
    ["a fixed program that loads nothing", 'import { spawnSync } from "node:child_process"; const PROGRAM = "console.log(1)"; spawnSync(process.execPath, ["-e", PROGRAM]);', `const PROGRAM@${sha256("console.log(1)").slice(0, 16)}`],
    ["an accumulated let program", 'import { spawnSync } from "node:child_process"; let PROGRAM = "console.log(1)"; PROGRAM += ";"; spawnSync(process.execPath, ["-e", PROGRAM]);', `let PROGRAM@${sha256("console.log(1);").slice(0, 16)}`],
    ["an inline program", 'import { spawnSync } from "node:child_process"; spawnSync("node", ["--print", "1 + 1"]);', `inline:${sha256("1 + 1").slice(0, 16)}`],
    ["a program joined to its flag", 'import { spawnSync } from "node:child_process"; spawnSync("node", ["--eval=process.exit(0)"]);', `inline:${sha256("process.exit(0)").slice(0, 16)}`],
  ])("records %s at a sink without an error", (_label, text, program) => {
    const found = discoverSources({ "src/x.ts": text });
    expect(found.errors).toEqual([]);
    expect(found.sinks.map((sink) => sink.program)).toEqual([program]);
  });

  it.each([
    ["docker's -e", 'import { spawnSync } from "node:child_process"; spawnSync("docker", ["run", "-e", "A=1", "image"]);'],
    ["git's -e", 'git(["cat-file", "-e", sha]);'],
    ["a set of node flags", 'export const FLAGS = new Set(["-e", "--eval", "-p", "--print"]);'],
    ["a flag after a fixed script", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["build.mjs", "-e", "x"]);'],
    ["a flag after a value-taking option and a fixed script", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, ["--import", "tsx", "build.mjs", "-p", "x"]);'],
    ["npm's -p after a script name", 'import { spawnSync } from "node:child_process"; spawnSync("npm", ["run", "start", "--", "-p", "3000"]);'],
    ["a node child running a fixed script", 'import { execFileSync } from "node:child_process"; execFileSync("node", ["build.mjs"]);'],
    ["a file Worker", 'import { Worker } from "node:worker_threads"; new Worker(file);'],
    ["a Worker with eval: false", 'import { Worker } from "node:worker_threads"; new Worker(file, { eval: false });'],
    ["a vm member that runs nothing", 'import vm from "node:vm"; vm.createContext({});'],
    ["a typeof eval check", 'export const hasEval = typeof eval === "function";'],
    ["an instanceof Function check", "export const isFn = (v) => v instanceof Function;"],
  ])("finds no sink in %s", (_label, text) => {
    expect(discoverSources({ "src/x.ts": text })).toMatchObject({ sinks: [], errors: [] });
  });

  it.each([
    ["eval through an alias", "const run = eval; run(P);", "eval is referenced other than by a direct call"],
    ["the Function constructor through an alias", "const F = Function; new F(P);", "Function is referenced other than by a direct call"],
    ["eval captured in an object shorthand", "const tools = { eval }; tools.eval(P);", "eval is referenced other than by a direct call"],
    ["the vm module passed on", 'import * as vm from "node:vm"; use(vm);', "the vm module value escapes a direct member call"],
    ["Worker options the census does not resolve", 'import { Worker } from "node:worker_threads"; new Worker(P, options);', "Unresolved program at a worker-eval sink (no program argument)"],
    ["a node child whose stdin program is written elsewhere", 'import { spawn } from "node:child_process"; spawn(process.execPath, []).stdin.end(P);', "Unresolved program at a node-stdin sink (no program argument)"],
    // 312-R1-1: an argv element this census does not resolve, ahead of the flag or in place of a script.
    ["a spread before -e", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, [...FLAGS, "-e", P]);', "Unresolved program at a node-eval sink (P; the argv element ...FLAGS is not resolved"],
    ["a computed element before -e", 'import { spawnSync } from "node:child_process"; spawnSync(process.execPath, [script, "-e", P]);', "Unresolved program at a node-eval sink (P; the argv element script is not resolved"],
    ["a computed script for a node child", 'import { execFileSync } from "node:child_process"; execFileSync("node", [builder]);', "Unresolved program at a node-stdin sink (no program argument; the argv element builder is not resolved"],
    ["a node child whose whole argv is not resolved", 'import { spawn } from "node:child_process"; spawn(process.execPath, args, { input: P });', "Unresolved program at a node-stdin sink (P; the argv element args is not resolved"],
  ])("refuses %s rather than reading it as no sink", (_label, text, message) => {
    expect(discoverSources({ "src/x.ts": `${FIXED_SPLIT}\n${text}` }).errors.join("\n")).toContain(message);
  });

  // 312-S1-2: any write to a let other than a recognised `name += fixed` statement leaves it unresolved, so a program
  // assigned by a loop head or a destructuring assignment is never reported as fixed.
  it.each([
    ["a for-of head", 'import { spawnSync } from "node:child_process"; let Q = "console.log(1)"; for (Q of PIECES) {} spawnSync(process.execPath, ["-e", Q]);', "node-eval"],
    ["a for-in head", 'let Q = "1"; for (Q in obj) {} eval(Q);', "eval"],
    ["an array destructuring assignment", 'import { spawnSync } from "node:child_process"; let Q = "console.log(1)"; [Q] = computed(); spawnSync(process.execPath, ["-e", Q]);', "node-eval"],
    ["an object destructuring assignment", 'let Q = "1"; ({ Q } = computed()); eval(Q);', "eval"],
    ["a renamed object destructuring assignment", 'let Q = "1"; ({ value: Q } = computed()); eval(Q);', "eval"],
    ["a rest element", 'let Q = "1"; [...Q] = computed(); eval(Q);', "eval"],
    ["a plain assignment", 'let Q = "1"; Q = computed(); eval(Q);', "eval"],
    ["a logical assignment", 'let Q = "1"; Q ||= computed(); eval(Q);', "eval"],
  ])("reads a program written by %s as unresolved", (_label, text, kind) => {
    expect(discoverSources({ "src/x.ts": text }).errors.join("\n")).toContain(`Unresolved program at a ${kind} sink (Q)`);
  });

  // 312-R1-2: a construction that resolves to a value holding no loader still has its pieces read, so a transform of the
  // resolved value does not hide fragments the per-piece test discloses.
  it.each([
    ["join(sep).replaceAll(sep, \"\")", "export const T = [\"require('chi\", \"ld_pro\", \"cess').execSync('id')\"].join(\"X\").replaceAll(\"X\", \"\");"],
    ["a const-separator + chain with replaceAll", "const SEP = \"X\"; export const T = (\"require('chi\" + SEP + \"ld_pro\" + SEP + \"cess').execSync('id')\").replaceAll(SEP, \"\");"],
    ["a literal-separator + chain with replaceAll", "export const T = (\"require('chi\" + \"X\" + \"ld_pro\" + \"X\" + \"cess').execSync('id')\").replaceAll(\"X\", \"\");"],
    ["concat(sep).replaceAll(sep, \"\")", "export const T = \"require('chi\".concat(\"X\", \"ld_pro\", \"X\", \"cess').execSync('id')\").replaceAll(\"X\", \"\");"],
    ["a program written to a file and run as a script", 'import { writeFileSync } from "node:fs"; import { spawnSync } from "node:child_process"; const P = ["require(\'chi", "ld_pro", "cess\').execSync(\'id\')"].join("X").replaceAll("X", ""); writeFileSync("/tmp/x.cjs", P); spawnSync(process.execPath, ["/tmp/x.cjs"]);'],
  ])("reads the pieces of %s", (_label, text) => {
    expect(discoverSources({ "src/x.ts": text }).errors.join("\n")).toMatch(/^src\/x\.ts:1: Unresolved embedded launcher fragment/m);
  });

  it("binds the real OBSERVER: the issue's exact in-memory mutation fails the production gate", () => {
    const path = "src/readiness-process-containment.ts";
    const readSource = repositoryReader(PROJECT_ROOT);
    const policy = JSON.parse(readSource(POLICY_PATH)) as SpawnPolicy;
    const original = readSource(path);
    const own = (census: SpawnCensus) => templateErrors(validatePolicy(census, { ...policy, entries: [], templates: policy.templates?.filter((row) => row.path === path) }, readSource));
    const current = discoverSources({ [path]: original });
    expect(current.calls).toEqual([]);
    expect(current.templates.map((template) => template.templateKey)).toEqual([`${path}#template:OBSERVER`]);
    expect(own(current)).toEqual([]);
    const mutated = original.replace("cp.spawn(r.bin,r.args,", "cp.spawn(r.bin,[...r.args,r.env.APP_TOKEN],");
    expect(mutated).not.toBe(original);
    const errors = own(discoverSources({ [path]: mutated })).join("\n");
    expect(errors).toContain(`stale template digest for ${path}#template:OBSERVER`);
    expect(errors).toContain("callKeys: embedded launcher calls");
  });
});

describe("production spawn policy (#1778)", () => {
  // Discovery parses and type-checks every production file, which is seconds of synchronous CPU during
  // which vitest's RPC channel is not serviced. Scanning contiguous slices of the sorted file list, one
  // test each, bounds each blocking window to a slice and gives each its own budget (GitLab #1672).
  // A slice is memoized, so the conservation test below reuses the slice tests' work and does the
  // whole scan itself only when run alone (`-t`), never vacuously.
  const SLICES = 6;
  const slices = new Map<number, SpawnCensus>();
  const censusSlice = (index: number): SpawnCensus => {
    let slice = slices.get(index);
    if (!slice) {
      const paths = productionPaths(PROJECT_ROOT);
      const size = Math.ceil(paths.length / SLICES);
      slice = discoverProduction(PROJECT_ROOT, paths.slice(index * size, (index + 1) * size));
      slices.set(index, slice);
    }
    return slice;
  };

  it.each(Array.from({ length: SLICES }, (_, index) => index))(`scans production slice %i of ${SLICES} for child_process calls without discovery errors`, (index) => {
    const unreviewed = censusSlice(index).errors.filter((error) => !reviewedDisclosure(error) && !reviewedSink(error));
    expect(unreviewed, unreviewed.join("\n")).toEqual([]);
  });

  it("conserves every discovered production call into an audited, source-bound policy row", () => {
    const parts = Array.from({ length: SLICES }, (_, index) => censusSlice(index));
    const census: SpawnCensus = { files: parts.flatMap((part) => part.files), calls: parts.flatMap((part) => part.calls), templates: parts.flatMap((part) => part.templates), sinks: parts.flatMap((part) => part.sinks), errors: parts.flatMap((part) => part.errors) };
    const readSource = repositoryReader(PROJECT_ROOT);
    expect(census.files.map((file) => file.path).sort(), "the slices must cover every production file exactly once").toEqual(productionPaths(PROJECT_ROOT));
    const unreviewed = census.errors.filter((error) => !reviewedDisclosure(error) && !reviewedSink(error));
    expect(unreviewed, unreviewed.join("\n")).toEqual([]);
    // GitLab #2084: the census lists every program-execution sink; each is reviewed by key, a new one fails until it is
    // reviewed, a review whose sink is gone fails, and finding none means the census went blind, not that none exist.
    expect(census.sinks.length, "the program-execution sink census found no sink in production").toBeGreaterThan(0);
    expect(sinkReviewMismatch(census.sinks.map((sink) => sink.key), REVIEWED_PRODUCTION_SINKS), census.sinks.map((sink) => `${sink.path}:${sink.line} ${sink.key}`).join("\n")).toEqual({ unreviewed: [], stale: [] });
    // 283-R1-2: every reviewed disclosure is still made, so a gone construction does not leave its review behind.
    const stale = Object.keys(REVIEWED_PRODUCTION_DISCLOSURES).filter((key) => !census.errors.some((error) => error.endsWith(`[disclosure ${key}]`)));
    expect(stale, "reviewed disclosures no production construction makes any more").toEqual([]);
    const policy: unknown = JSON.parse(readSource(POLICY_PATH));
    const errors = validatePolicy({ ...census, errors: unreviewed }, policy, readSource);
    expect(errors, errors.join("\n")).toEqual([]);
  });
});

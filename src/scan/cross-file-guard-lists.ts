// Cross-file pre-scans for rules Semgrep reads one file at a time. Two readers share the import
// resolution below: the guard-list reader (GitLab #1678) and the path-builder reader (GitLab #1746).
//
// GitLab #1678: harvey-jsx-prop-allowlist-admits-type clears a spread whose `type` is guarded by a
// fixed literal list, and reads "fixed" off one file. A list this file exports and another module
// widens (`FIELD_TYPES.add("image")`) therefore still clears. Semgrep reads one file at a time, so this
// is the export-aware pre-scan: it finds, over every source file of the scan, each exported list that an
// importing file mutates. src/scan/semgrep.ts re-runs the rule on the exporting file with a synthetic
// mutation of that list appended, which is the rule's own "not a fixed list" arm.
//
// Read off the text, not the meaning, and deliberately narrow: a list is `export const NAME = [...]` or
// `new Set([...])`; the importer names it in `import { NAME }`, `import { NAME as Alias }` or through
// `import * as ns`; the mutation is add/push/unshift/splice/fill/copyWithin, an index assignment or
// Object.assign onto it, directly, through optional chaining or through a non-null assertion. A list
// re-exported through a barrel, required with `require`, or handed by the importer to another function
// is not followed (the rule's own in-file "passed to a function" arm has no cross-file twin here).

import ts from "typescript";
import { parseFresh } from "../detectors/common.js";

export interface GuardListSource {
  /** Path relative to the scan root, POSIX separators. */
  path: string;
  text: string;
}

const EXPORT_LIST = /\bexport\s+const\s+([A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*(?:new\s+(?:Set|Array)\s*(?:<[^>()]*>)?\s*\(\s*)?\[/g;
const NAMED_IMPORT = /\bimport\s+(?:type\s+)?(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^}]*)\}\s*from\s*["']([^"']+)["']/g;
const NAMESPACE_IMPORT = /\bimport\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\s*["']([^"']+)["']/g;
const COMMENTS = /\/\*[\s\S]*?\*\/|(?<![:"'`])\/\/[^\n]*/g;
const MUTATING_METHODS = "add|push|unshift|splice|fill|copyWithin";

const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const stripExtension = (path: string): string => path.replace(/\.(?:[cm]?[jt]sx?)$/, "");

function dirnameOf(path: string): string {
  const slash = path.lastIndexOf("/");
  return slash < 0 ? "" : path.slice(0, slash);
}

function normalizeSegments(path: string): string {
  const out: string[] = [];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") out.pop();
    else out.push(segment);
  }
  return out.join("/");
}

/** Whether import `specifier`, written in `importer`, can name the module at `exporter`. */
function specifierNames(specifier: string, importer: string, exporter: string): boolean {
  const target = stripExtension(exporter);
  if (specifier.startsWith(".")) {
    const resolved = stripExtension(normalizeSegments(`${dirnameOf(importer)}/${specifier}`));
    return resolved === target || `${resolved}/index` === target;
  }
  // An alias (`@/lib/types`, `~/lib/types`, a baseUrl-relative path) is not resolvable without the
  // project's tsconfig, so it counts when its tail names the exporter's path. For the guard-list reader a
  // bare package name that happens to end the same way is a precision cost only: the rule still has to fire
  // on the scratch copy. For the builder reader a wrong match clears a finding, so it narrows this match
  // (PathBuilderResolver.reachable, GitLab #1891).
  const tail = stripExtension(normalizeSegments(specifier.replace(/^[@~]\//, "")));
  return tail !== "" && (target === tail || target.endsWith(`/${tail}`) || `${tail}/index` === target || target.endsWith(`/${tail}/index`));
}

interface ImportedName { specifier: string; name: string; local: string }

function importsOf(text: string): { references: ImportedName[]; namespaces: { local: string; specifier: string }[] } {
  const references: ImportedName[] = [];
  for (const match of text.matchAll(NAMED_IMPORT)) {
    for (const part of match[1]!.split(",")) {
      const [name, local] = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/);
      if (name && /^[A-Za-z_$][\w$]*$/.test(name)) references.push({ specifier: match[2]!, name, local: local?.trim() || name });
    }
  }
  const namespaces = [...text.matchAll(NAMESPACE_IMPORT)].map((match) => ({ local: match[1]!, specifier: match[2]! }));
  return { references, namespaces };
}

function mutates(text: string, reference: string): boolean {
  const ref = escapeRegExp(reference);
  return new RegExp(`\\b${ref}\\s*(?:!\\s*)?(?:\\?\\s*)?\\.\\s*(?:${MUTATING_METHODS})\\s*\\(`).test(text)
    || new RegExp(`\\b${ref}\\s*!?\\s*\\[[^\\]]*\\]\\s*=(?!=)`).test(text)
    || new RegExp(`Object\\s*\\.\\s*assign\\s*\\(\\s*${ref}\\b`).test(text);
}

/**
 * Exported list names, by exporting file, that at least one OTHER file imports and mutates. Empty when
 * the scan has no such pair, so the common case costs one regex pass and no Semgrep run.
 */
export function crossFileMutatedGuardLists(files: readonly GuardListSource[]): Map<string, string[]> {
  const exported = new Map<string, string[]>();
  for (const file of files) {
    const names = [...file.text.matchAll(EXPORT_LIST)].map((match) => match[1]!);
    if (names.length > 0) exported.set(file.path, names);
  }
  const affected = new Map<string, Set<string>>();
  if (exported.size === 0) return new Map();
  for (const importer of files) {
    const text = importer.text.replace(COMMENTS, "");
    const { references, namespaces } = importsOf(text);
    for (const [exporter, names] of exported) {
      if (exporter === importer.path) continue;
      for (const name of names) {
        const direct = references.some((ref) => ref.name === name && specifierNames(ref.specifier, importer.path, exporter) && mutates(text, ref.local));
        const viaNamespace = namespaces.some((ns) => specifierNames(ns.specifier, importer.path, exporter) && mutates(text, `${ns.local}.${name}`));
        if (direct || viaNamespace) {
          if (!affected.has(exporter)) affected.set(exporter, new Set());
          affected.get(exporter)!.add(name);
        }
      }
    }
  }
  return new Map([...affected].map(([path, names]) => [path, [...names].sort()]));
}

// GitLab #1746: harvey-open-redirect clears a destination written in the file with a fixed leading path
// segment, but a path builder defined in another module (carbon's `path.to.stockTransfer(id)`) is out
// of reach of Semgrep's one-file taint. This reader resolves each builder an importing file names to its
// definition and classifies what it returns: a "path" head is a literal `/` plus an unreserved path
// character (a path-absolute reference, which stays on the origin whatever follows it), a "local"
// head is a literal `?` or `#` (a query or fragment of the current page). src/scan/semgrep.ts re-runs the
// rule on the importing file with each classified builder added as a sanitizer.
//
// Read, through the TypeScript parser and deliberately narrow: an import written `import { NAME }`,
// `import { NAME as Alias }` or `import * as ns`; a builder that is a member of an `export const NAME =
// { ... }` object literal (nested, arrow function, function expression, method or string value), an
// `export function NAME` or an `export const NAME = (...) => ...`; a returned template, string literal or
// `+` concatenation whose leading characters are literal, written directly, through a module-level
// `const`, through a function-local binding every write to which is visible (GitLab #1875), through a
// conditional both of whose branches have a head, through `generatePath(...)` imported from React Router
// or Remix (path heads only), or through another builder this reader resolves. A function is a builder
// only when EVERY return has such a head.
// Not read, so the redirect stays reported: a computed key (`path.to[k]`), an object holding a spread, a
// getter, a re-export through a barrel file or `export { NAME }`, a default export, `require`, a builder
// module outside the scan or over the size cap (GitLab #1891: a bare module name, a relative path above
// the scan root, an import that could name a file skipped for size, and an alias none of whose files sits
// in the importer's project), an import whose path alias names several files of the scan that disagree (a
// file whose object lacks the key, or holds a non-callable literal there, is not a candidate: carbon's four
// apps each export a `path`), a builder or head object some file writes through (GitLab #1891), a chain
// whose reading runs out of PREFIX_STEP_BUDGET (MR !287, 287-S1-1), and a head that is not literal
// (`${target}/x`, `/${id}`). Still read although they should not be (GitLab #2094): another app's builder
// when the alias maps to the app root (`@/*` to `./*`), and when the importer's own module re-exports.

/** How a builder's output begins: a path-absolute reference, or a query or fragment of the current page. */
type HeadClass = "path" | "local";
type Prefix = { text: string; complete: boolean } | { head: HeadClass };
// "absent": the chain names a key an object literal (no spread, no computed key) does not have, so this
// module is not the one the importer reaches; a candidate that resolves "absent" is not a candidate.
type Resolution = HeadClass | "absent" | undefined;
const isHead = (resolution: Resolution): resolution is HeadClass => resolution === "path" || resolution === "local";

const PATH_HEAD = /^\/[A-Za-z0-9_.~-]/;
const LOCAL_HEAD = /^[?#]/;
const PATH_GENERATOR_MODULES = /^(?:react-router(?:-dom)?|@remix-run\/(?:router|react))$/;
const MAX_RESOLUTION_DEPTH = 12;
// MR !287 fix round 2 (287-S1-1(a)): the prefix steps one chain query may take. Reading function-local bindings
// re-walks a binding each time another binding reads it, so a sub-kilobyte builder of locals that read locals
// grew as writes^levels (MEASURED by the security review: 37 s at 720 bytes). Past the budget a prefix is unknown,
// which leaves the builder unresolved and the redirect REPORTED, the conservative direction; the rule message
// names the bound.
const PREFIX_STEP_BUDGET = 20_000;
const IDENTIFIER_TOKEN = /[A-Za-z_$][\w$]*/g;

interface ModuleIndex {
  path: string;
  consts: Map<string, ts.Expression>;
  functions: Map<string, ts.FunctionDeclaration>;
  exported: Set<string>;
  imports: Map<string, { specifier: string; name: string }>;
  namespaces: Map<string, string>;
  /** Names this module writes through (`name.a = ...`, `delete name.a`, `Object.assign(name, ...)`), aliases included. */
  mutated: Set<string>;
}

const hasExport = (node: ts.Node): boolean =>
  ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword);

// GitLab #1891: a builder object or head object written through after its declaration may no longer hold
// what its literal says (`cfg.base = next`, `path.to.a = (t) => t`), so a chain rooted at it is not read.
const MUTATING_CALLS = new Set(["Object.assign", "Object.defineProperty", "Object.defineProperties", "Object.setPrototypeOf", "Reflect.set", "Reflect.defineProperty", "Reflect.deleteProperty", "Reflect.setPrototypeOf"]);

function rootOf(node: ts.Expression): string | undefined {
  let current = unwrap(node);
  while (ts.isPropertyAccessExpression(current) || ts.isElementAccessExpression(current)) current = unwrap(current.expression);
  return ts.isIdentifier(current) ? current.text : undefined;
}

/**
 * Every name the file writes through, anywhere in it (nested functions included), and every name such a
 * written name aliases: `const to = path.to; to.a = x` writes through `path`. An alias is followed only when
 * it is a plain chain; a builder handed to a function, or held by another object, is not followed.
 */
function mutatedRoots(sourceFile: ts.SourceFile): Set<string> {
  const roots = new Set<string>();
  const aliases = new Map<string, Set<string>>();
  const writeTarget = (node: ts.Expression): void => {
    const target = unwrap(node);
    if (ts.isArrayLiteralExpression(target)) for (const element of target.elements) writeTarget(ts.isSpreadElement(element) ? element.expression : element);
    else if (ts.isObjectLiteralExpression(target)) {
      for (const property of target.properties) {
        if (ts.isPropertyAssignment(property)) writeTarget(property.initializer);
        else if (ts.isSpreadAssignment(property)) writeTarget(property.expression);
      }
    } else if (ts.isBinaryExpression(target) && target.operatorToken.kind === ts.SyntaxKind.EqualsToken) writeTarget(target.left);
    else if (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target)) {
      const root = rootOf(target);
      if (root) roots.add(root);
    }
  };
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) writeTarget(node.left);
    else if (ts.isDeleteExpression(node)) writeTarget(node.expression);
    else if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) && (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) writeTarget(node.operand);
    else if ((ts.isForOfStatement(node) || ts.isForInStatement(node)) && !ts.isVariableDeclarationList(node.initializer)) writeTarget(node.initializer);
    else if (ts.isCallExpression(node)) {
      const callee = chainOf(node.expression)?.join(".");
      const root = callee && MUTATING_CALLS.has(callee) && node.arguments[0] ? rootOf(node.arguments[0]) : undefined;
      if (root) roots.add(root);
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const aliased = chainOf(node.initializer)?.[0];
      if (aliased) aliases.set(node.name.text, (aliases.get(node.name.text) ?? new Set()).add(aliased));
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  for (const pending = [...roots]; pending.length > 0;) {
    for (const aliased of aliases.get(pending.pop()!) ?? []) {
      if (!roots.has(aliased)) {
        roots.add(aliased);
        pending.push(aliased);
      }
    }
  }
  return roots;
}

function indexModule(path: string, text: string): ModuleIndex {
  const sourceFile = parseFresh(path, text);
  const index: ModuleIndex = { path, consts: new Map(), functions: new Map(), exported: new Set(), imports: new Map(), namespaces: new Map(), mutated: mutatedRoots(sourceFile) };
  for (const statement of sourceFile.statements) {
    if (ts.isVariableStatement(statement) && (statement.declarationList.flags & ts.NodeFlags.Const) !== 0) {
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        index.consts.set(declaration.name.text, declaration.initializer);
        if (hasExport(statement)) index.exported.add(declaration.name.text);
      }
    } else if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) {
      index.functions.set(statement.name.text, statement);
      if (hasExport(statement)) index.exported.add(statement.name.text);
    } else if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier) && statement.importClause && !statement.importClause.isTypeOnly) {
      const specifier = statement.moduleSpecifier.text;
      const bindings = statement.importClause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) index.namespaces.set(bindings.name.text, specifier);
      else if (bindings) for (const element of bindings.elements) index.imports.set(element.name.text, { specifier, name: (element.propertyName ?? element.name).text });
    }
  }
  return index;
}

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isSatisfiesExpression(current) || ts.isNonNullExpression(current) || ts.isTypeAssertionExpression(current)) current = current.expression;
  return current;
}

/** `a.b.c` as ["a", "b", "c"]; undefined for anything with a computed, optional or private step. */
function chainOf(node: ts.Expression): string[] | undefined {
  const target = unwrap(node);
  if (ts.isIdentifier(target)) return [target.text];
  if (ts.isPropertyAccessExpression(target) && !target.questionDotToken && ts.isIdentifier(target.name)) {
    const head = chainOf(target.expression);
    return head ? [...head, target.name.text] : undefined;
  }
  return undefined;
}

function classOf(prefix: Prefix): HeadClass | undefined {
  if ("head" in prefix) return prefix.head;
  if (PATH_HEAD.test(prefix.text)) return "path";
  return LOCAL_HEAD.test(prefix.text) ? "local" : undefined;
}

/** Every name bound inside `node` (parameters, locals, nested functions), which shadow a module-level name. */
function boundNames(node: ts.Node): Set<string> {
  const names = new Set<string>();
  const addBinding = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) names.add(name.text);
    else for (const element of name.elements) if (!ts.isOmittedExpression(element)) addBinding(element.name);
  };
  const visit = (child: ts.Node): void => {
    if ((ts.isParameter(child) || ts.isVariableDeclaration(child) || ts.isBindingElement(child)) && child.name) addBinding(child.name);
    if ((ts.isFunctionDeclaration(child) || ts.isClassDeclaration(child) || ts.isFunctionExpression(child)) && child.name) names.add(child.name.text);
    ts.forEachChild(child, visit);
  };
  visit(node);
  return names;
}

// GitLab #1891: for the builder reader a wrong module match CLEARS a finding, so the shared tail match is
// narrowed here. Only a relative specifier and a `~/` or `@/` alias are resolved; a bare name (`utils/path`,
// `@scope/pkg`) may be a package outside the scan and is not read.
const BUILDER_ALIAS = /^[@~]\//;

/** Whether a relative specifier climbs above the scan root, where the module it names is outside the scan. */
function climbsAboveRoot(importer: string, specifier: string): boolean {
  let depth = 0;
  for (const segment of `${dirnameOf(importer)}/${specifier}`.split("/")) {
    if (segment === "..") depth -= 1;
    else if (segment !== "" && segment !== ".") depth += 1;
    if (depth < 0) return true;
  }
  return false;
}

/**
 * Whether `importer` can sit in the project whose alias maps onto `exporter`. The alias names a directory R
 * (the exporter's path with the alias's tail removed: `apps/erp/app` for `~/utils/path`); an importer outside
 * R's parent (`apps/erp`) is in another project, whose own aliased module is not in the scan.
 */
function aliasReaches(importer: string, specifier: string, exporter: string): boolean {
  const tail = stripExtension(normalizeSegments(specifier.replace(BUILDER_ALIAS, "")));
  const target = stripExtension(exporter);
  const base = [tail, `${tail}/index`].map((name) => target === name ? "" : target.endsWith(`/${name}`) ? target.slice(0, -name.length - 1) : undefined).find((root) => root !== undefined);
  if (base === undefined) return false;
  const project = dirnameOf(base);
  return project === "" || importer.startsWith(`${project}/`);
}

/** A function-local binding a builder's returns may read: every value written to it, and whether `+=` appends. */
interface LocalBinding { values: ts.Expression[]; appended: boolean }
const NO_LOCALS: ReadonlyMap<string, LocalBinding> = new Map();

/**
 * GitLab #1875: the function-local bindings of a builder body whose every write is visible. A name qualifies
 * when it is declared once, at the top level of the body, with an initializer, and nothing else in the
 * function binds it (a parameter, a nested declaration, a catch variable, a function or class name). Its
 * writes may be `name = v` and the logical assignments (each `v` becomes a value) or `name += v`. Any other
 * write disqualifies it: another compound operator, `++`/`--`, a destructuring or loop-head write, or any
 * write inside a nested function. A body that calls `eval` has none.
 */
function functionLocals(fn: ts.FunctionLikeDeclaration, body: ts.Block): Map<string, LocalBinding> {
  const topLevel = new Map<string, ts.Expression>();
  const declared = new Map<string, number>();
  const other = new Set<string>();
  const values = new Map<string, ts.Expression[]>();
  const appended = new Set<string>();
  const unreadable = new Set<string>();
  let evaluates = false;
  const names = (node: ts.Node, into: Set<string>): void => {
    if (ts.isIdentifier(node)) into.add(node.text);
    ts.forEachChild(node, (child) => names(child, into));
  };
  for (const parameter of fn.parameters) names(parameter.name, other);
  for (const statement of body.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const declaration of statement.declarationList.declarations) if (ts.isIdentifier(declaration.name) && declaration.initializer) topLevel.set(declaration.name.text, declaration.initializer);
  }
  const visit = (node: ts.Node, nested: boolean): void => {
    if (ts.isFunctionLike(node)) {
      if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) && node.name) other.add(node.name.text);
      ts.forEachChild(node, (child) => visit(child, true));
      return;
    }
    if (ts.isVariableDeclaration(node)) {
      if (ts.isIdentifier(node.name)) declared.set(node.name.text, (declared.get(node.name.text) ?? 0) + (nested ? 2 : 1));
      else names(node.name, other);
    } else if (ts.isCatchClause(node) && node.variableDeclaration) names(node.variableDeclaration.name, other);
    else if ((ts.isClassDeclaration(node) || ts.isClassExpression(node)) && node.name) other.add(node.name.text);
    else if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      const left = unwrap(node.left);
      const operator = node.operatorToken.kind;
      // A property write (`url.x = v`) changes no string binding; a destructuring write is not followed.
      if (ts.isIdentifier(left)) {
        if (nested) unreadable.add(left.text);
        else if (operator === ts.SyntaxKind.PlusEqualsToken) appended.add(left.text);
        else if (operator === ts.SyntaxKind.EqualsToken || operator === ts.SyntaxKind.QuestionQuestionEqualsToken || operator === ts.SyntaxKind.BarBarEqualsToken || operator === ts.SyntaxKind.AmpersandAmpersandEqualsToken) values.set(left.text, [...(values.get(left.text) ?? []), node.right]);
        else unreadable.add(left.text);
      } else if (!ts.isPropertyAccessExpression(left) && !ts.isElementAccessExpression(left)) names(left, unreadable);
    } else if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) && (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) names(node.operand, unreadable);
    else if ((ts.isForOfStatement(node) || ts.isForInStatement(node)) && !ts.isVariableDeclarationList(node.initializer)) names(node.initializer, unreadable);
    else if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "eval") evaluates = true;
    ts.forEachChild(node, (child) => visit(child, nested));
  };
  ts.forEachChild(body, (child) => visit(child, false));
  const out = new Map<string, LocalBinding>();
  if (evaluates) return out;
  for (const [name, initializer] of topLevel) {
    if (declared.get(name) !== 1 || other.has(name) || unreadable.has(name)) continue;
    out.set(name, { values: [initializer, ...(values.get(name) ?? [])], appended: appended.has(name) });
  }
  return out;
}

class PathBuilderResolver {
  private readonly modules = new Map<string, ModuleIndex | undefined>();
  private readonly memo = new Map<string, Resolution>();
  private readonly active = new Set<string>();
  private readonly exporterMemo = new Map<string, ModuleIndex[]>();
  private readonly mutationMemo = new Map<string, boolean>();
  private tokenIndex?: Map<string, string[]>;
  private readonly activeLocals = new Set<LocalBinding>();
  private steps = 0;
  /** Set when the current query ran out of prefix steps (PREFIX_STEP_BUDGET). */
  exhausted = false;

  constructor(private readonly files: ReadonlyMap<string, string>, private readonly skipped: readonly string[] = []) {}

  /** Start a top-level chain query with a fresh step budget. */
  startQuery(): void {
    this.steps = 0;
    this.exhausted = false;
  }

  module(path: string): ModuleIndex | undefined {
    if (!this.modules.has(path)) {
      const text = this.files.get(path);
      this.modules.set(path, text === undefined ? undefined : indexModule(path, text));
    }
    return this.modules.get(path);
  }

  /** The modules of the scan an import specifier can name, that export `name` directly. */
  private exporters(importer: string, specifier: string, name: string): ModuleIndex[] {
    // Only a relative specifier depends on where the importer sits; an alias or package name is shared.
    const key = `${specifier.startsWith(".") ? importer : ""}\0${specifier}\0${name}`;
    const known = this.exporterMemo.get(key);
    if (known) return known;
    const out: ModuleIndex[] = [];
    this.exporterMemo.set(key, out);
    const declares = new RegExp(`\\bexport\\s+(?:async\\s+)?(?:const|function)\\s+${escapeRegExp(name)}\\b`);
    for (const [path, text] of this.files) {
      if (path === importer || !specifierNames(specifier, importer, path) || !declares.test(text)) continue;
      const index = this.module(path);
      if (index?.exported.has(name)) out.push(index);
    }
    return out;
  }

  /**
   * GitLab #1891: the exporters, or none (unresolved) when the module the specifier names may be one the scan
   * did not read: a bare name, a relative path above the scan root, a file of the scan skipped for its size
   * that the specifier could name, or an export another file writes through.
   */
  private reachable(importer: string, specifier: string, name: string): ModuleIndex[] {
    const relative = specifier.startsWith(".");
    if (relative ? climbsAboveRoot(importer, specifier) : !BUILDER_ALIAS.test(specifier)) return [];
    if (this.skipped.some((path) => specifierNames(specifier, importer, path))) return [];
    const out = this.exporters(importer, specifier, name);
    return out.some((target) => this.mutatedElsewhere(target.path, name)) ? [] : out;
  }

  /** Whether a file other than `exporter` imports `name` from it and writes through it. */
  private mutatedElsewhere(exporter: string, name: string): boolean {
    const key = `${exporter}\0${name}`;
    const known = this.mutationMemo.get(key);
    if (known !== undefined) return known;
    // MR !287 fix rounds 2 and 3 (287-S1-1(c)): a file that never spells the name as an identifier has no write
    // through it (a namespace write `ns.name.a = v` spells it too). Round 2 tested `text.includes(name)` on every
    // file for every name, names x repository bytes; round 3 looks the name up in an identifier index built once.
    // The parsed imports below decide, as before.
    let verdict = false;
    for (const path of this.filesNaming(name)) {
      if (path === exporter) continue;
      const index = this.module(path);
      if (!index || index.mutated.size === 0) continue;
      const named = [...index.imports].some(([local, imported]) => imported.name === name && index.mutated.has(local) && specifierNames(imported.specifier, path, exporter));
      if (named || [...index.namespaces].some(([local, specifier]) => index.mutated.has(local) && specifierNames(specifier, path, exporter))) {
        verdict = true;
        break;
      }
    }
    this.mutationMemo.set(key, verdict);
    return verdict;
  }

  /** Every file of the scan whose text holds `name` as an identifier token, from an index built once (287-S1-1(c)). */
  private filesNaming(name: string): readonly string[] {
    if (!this.tokenIndex) {
      this.tokenIndex = new Map();
      for (const [path, text] of this.files) {
        for (const token of new Set(text.match(IDENTIFIER_TOKEN))) {
          const paths = this.tokenIndex.get(token);
          if (paths) paths.push(path);
          else this.tokenIndex.set(token, [path]);
        }
      }
    }
    return this.tokenIndex.get(name) ?? [];
  }

  /** The verdict through an import: every module it can name, with an alias also needing one in the importer's project. */
  private imported(mod: ModuleIndex, specifier: string, name: string, members: readonly string[], call: boolean, depth: number): Resolution {
    const targets = this.reachable(mod.path, specifier, name);
    const verdicts = targets.map((target) => this.chain(target, name, members, call, depth + 1));
    const present = targets.filter((_, index) => verdicts[index] !== "absent");
    if (!specifier.startsWith(".") && present.length > 0 && !present.some((target) => aliasReaches(mod.path, specifier, target.path))) return undefined;
    return this.candidates(verdicts);
  }

  /** The head class of `root.members...`, called when `call`, as module `mod` sees it. Undefined when unresolved. */
  chain(mod: ModuleIndex, root: string, members: readonly string[], call: boolean, depth = 0): Resolution {
    const key = `${mod.path}\0${root}\0${members.join(".")}\0${call}`;
    if (this.memo.has(key)) return this.memo.get(key);
    if (this.active.has(key) || depth > MAX_RESOLUTION_DEPTH) return undefined;
    this.active.add(key);
    let verdict: Resolution;
    try {
      verdict = this.resolveChain(mod, root, members, call, depth);
    } finally {
      this.active.delete(key);
    }
    this.memo.set(key, verdict);
    return verdict;
  }

  private resolveChain(mod: ModuleIndex, root: string, members: readonly string[], call: boolean, depth: number): Resolution {
    if (mod.mutated.has(root)) return undefined;
    const namespace = mod.namespaces.get(root);
    if (namespace !== undefined) {
      const [name, ...rest] = members;
      return name === undefined ? undefined : this.imported(mod, namespace, name, rest, call, depth);
    }
    const imported = mod.imports.get(root);
    if (imported) return this.imported(mod, imported.specifier, imported.name, members, call, depth);
    const fn = mod.functions.get(root);
    if (fn) return members.length === 0 && call ? this.functionHead(mod, fn, depth) : undefined;
    const init = mod.consts.get(root);
    return init ? this.member(mod, init, members, call, depth) : undefined;
  }

  /**
   * The modules an import can name: one that lacks the key is not the target and drops out; every other
   * one must resolve to a head. With none left the chain is absent, with none at all it is unresolved.
   */
  private candidates(verdicts: Resolution[]): Resolution {
    const present = verdicts.filter((verdict) => verdict !== "absent");
    if (present.length === 0) return verdicts.length === 0 ? undefined : "absent";
    return this.agree(present);
  }

  /** Every verdict must be a head; the weaker class wins when they differ. */
  private agree(verdicts: Resolution[]): HeadClass | undefined {
    if (verdicts.length === 0 || !verdicts.every(isHead)) return undefined;
    return verdicts.every((verdict) => verdict === "path") ? "path" : "local";
  }

  private member(mod: ModuleIndex, node: ts.Expression, members: readonly string[], call: boolean, depth: number): Resolution {
    const target = unwrap(node);
    // A string, number, object or array literal is never callable, and a string or number has no key outside
    // its prototype, so a module whose builder is one of these is not the module a call or a deeper key reaches.
    const scalar = ts.isStringLiteral(target) || ts.isNoSubstitutionTemplateLiteral(target) || ts.isTemplateExpression(target) || ts.isNumericLiteral(target);
    if (call && members.length === 0 && (scalar || ts.isObjectLiteralExpression(target) || ts.isArrayLiteralExpression(target))) return "absent";
    if (scalar && members.length > 0) return members[0]! in String.prototype || members[0]! in Number.prototype ? undefined : "absent";
    if (members.length === 0) {
      if (ts.isArrowFunction(target) || ts.isFunctionExpression(target)) return call ? this.functionHead(mod, target, depth) : undefined;
      const chain = chainOf(target);
      if (chain) return this.chain(mod, chain[0]!, chain.slice(1), call, depth + 1);
      return call ? undefined : this.valueHead(mod, target, new Set(), depth);
    }
    const chain = chainOf(target);
    if (chain) return this.chain(mod, chain[0]!, [...chain.slice(1), ...members], call, depth + 1);
    if (!ts.isObjectLiteralExpression(target) || target.properties.some((property) => ts.isSpreadAssignment(property))) return undefined;
    const [name, ...rest] = members;
    const named = target.properties.filter((property) => property.name && (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) && property.name.text === name);
    const property = named[0];
    if (!property) return target.properties.some((candidate) => candidate.name && ts.isComputedPropertyName(candidate.name)) ? undefined : "absent";
    if (named.length !== 1) return undefined;
    if (ts.isPropertyAssignment(property)) return this.member(mod, property.initializer, rest, call, depth);
    if (ts.isShorthandPropertyAssignment(property)) return this.chain(mod, property.name.text, rest, call, depth + 1);
    if (ts.isMethodDeclaration(property) && rest.length === 0 && call && property.body) return this.functionHead(mod, property, depth);
    return undefined;
  }

  private functionHead(mod: ModuleIndex, fn: ts.FunctionLikeDeclaration, depth: number): HeadClass | undefined {
    if (!fn.body) return undefined;
    const shadow = boundNames(fn);
    if (!ts.isBlock(fn.body)) return this.valueHead(mod, fn.body, shadow, depth);
    const locals = functionLocals(fn, fn.body);
    const returns: ts.ReturnStatement[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isFunctionLike(node)) return;
      if (ts.isReturnStatement(node)) returns.push(node);
      ts.forEachChild(node, visit);
    };
    ts.forEachChild(fn.body, visit);
    if (returns.length === 0) return undefined;
    return this.agree(returns.map((statement) => statement.expression ? this.valueHead(mod, statement.expression, shadow, depth, locals) : undefined));
  }

  private valueHead(mod: ModuleIndex, node: ts.Expression, shadow: ReadonlySet<string>, depth: number, locals: ReadonlyMap<string, LocalBinding> = NO_LOCALS): HeadClass | undefined {
    return classOf(this.prefix(mod, node, shadow, depth, locals));
  }

  /** The literal characters `node` is known to begin with, or the head class of a resolved builder it begins with. */
  private prefix(mod: ModuleIndex, node: ts.Expression, shadow: ReadonlySet<string>, depth: number, locals: ReadonlyMap<string, LocalBinding> = NO_LOCALS): Prefix {
    const unknown: Prefix = { text: "", complete: false };
    if (depth > MAX_RESOLUTION_DEPTH) return unknown;
    if (++this.steps > PREFIX_STEP_BUDGET) {
      this.exhausted = true;
      return unknown;
    }
    const target = unwrap(node);
    if (ts.isStringLiteral(target) || ts.isNoSubstitutionTemplateLiteral(target)) return { text: target.text, complete: true };
    if (ts.isTemplateExpression(target)) {
      const parts = [target.head.text, ...target.templateSpans.flatMap((span) => [span.expression, span.literal.text])];
      return this.sequence(mod, parts, shadow, depth, locals);
    }
    if (ts.isBinaryExpression(target) && target.operatorToken.kind === ts.SyntaxKind.PlusToken) return this.sequence(mod, [target.left, target.right], shadow, depth, locals);
    // GitLab #1875: `q ? `${url}?${q}` : url` has a head when both branches have one; the weaker class wins.
    if (ts.isConditionalExpression(target)) {
      const head = this.agree([target.whenTrue, target.whenFalse].map((branch) => classOf(this.prefix(mod, branch, shadow, depth + 1, locals))));
      return head ? { head } : unknown;
    }
    if (ts.isCallExpression(target)) {
      const callee = chainOf(target.expression);
      if (!callee || shadow.has(callee[0]!)) return unknown;
      const imported = callee.length === 1 ? mod.imports.get(callee[0]!) : undefined;
      if (imported?.name === "generatePath" && PATH_GENERATOR_MODULES.test(imported.specifier)) {
        // React Router's generatePath keeps a leading `/` and the first segment's leading characters (it
        // splits on runs of `/` and drops empty segments), so only a path head survives it.
        const [first] = target.arguments;
        return first && classOf(this.prefix(mod, first, shadow, depth + 1, locals)) === "path" ? { head: "path" } : unknown;
      }
      const head = this.chain(mod, callee[0]!, callee.slice(1), true, depth + 1);
      return isHead(head) ? { head } : unknown;
    }
    const chain = chainOf(target);
    const binding = chain?.length === 1 ? locals.get(chain[0]!) : undefined;
    if (binding) return this.localPrefix(mod, binding, shadow, depth, locals);
    if (!chain || shadow.has(chain[0]!)) return unknown;
    // A module-level string const is read for its characters, not only its class (`${x}/y` with `const x = "/"`).
    const local = chain.length === 1 && !mod.imports.has(chain[0]!) ? mod.consts.get(chain[0]!) : undefined;
    if (local) return this.prefix(mod, local, new Set(), depth + 1);
    const head = this.chain(mod, chain[0]!, chain.slice(1), false, depth + 1);
    return isHead(head) ? { head } : unknown;
  }

  /**
   * GitLab #1875: a function-local binding. One value and no `+=` reads as that value's characters; otherwise
   * every value must have a head and `+=` keeps it (`"/f" + x` still begins `/f`), so the binding reads as the
   * agreed class. A binding met again while it is being read (`url = `${url}/x``) is unknown.
   */
  private localPrefix(mod: ModuleIndex, binding: LocalBinding, shadow: ReadonlySet<string>, depth: number, locals: ReadonlyMap<string, LocalBinding>): Prefix {
    const unknown: Prefix = { text: "", complete: false };
    if (this.activeLocals.has(binding)) return unknown;
    this.activeLocals.add(binding);
    try {
      const pieces = binding.values.map((value) => this.prefix(mod, value, shadow, depth + 1, locals));
      if (pieces.length === 1 && !binding.appended) return pieces[0]!;
      const head = this.agree(pieces.map(classOf));
      return head ? { head } : unknown;
    } finally {
      this.activeLocals.delete(binding);
    }
  }

  /** The prefix of a concatenation: literal characters accumulate until a piece is unknown or a builder. */
  private sequence(mod: ModuleIndex, parts: readonly (ts.Expression | string)[], shadow: ReadonlySet<string>, depth: number, locals: ReadonlyMap<string, LocalBinding> = NO_LOCALS): Prefix {
    let text = "";
    for (const part of parts) {
      const piece: Prefix = typeof part === "string" ? { text: part, complete: true } : this.prefix(mod, part, shadow, depth + 1, locals);
      // A builder's head decides the class only when nothing precedes it: "/" + "/x" is "//x", another host.
      if ("head" in piece) return text === "" ? piece : { text, complete: false };
      text += piece.text;
      if (!piece.complete) return { text, complete: false };
    }
    return { text, complete: true };
  }
}

/**
 * For each importing file named, every call and member chain it uses (`call:path.to.stockTransfer`,
 * `value:path.to.list`) mapped to whether it is a builder that resolves to a same-origin head. Only a
 * chain rooted at an import can be true, and never one rooted at an imported name the file rebinds
 * anywhere (a parameter or local of the same name would make the chain mean something else there).
 * `skipped` names the files of the scan that were not read (over the size cap): an import that could name
 * one of them is unresolved. A chain whose reading runs out of its step budget (PREFIX_STEP_BUDGET) is
 * unresolved too, and `onExhausted` is told which.
 */
export function crossFilePathBuilders(files: readonly GuardListSource[], importers: readonly string[], skipped: readonly string[] = [], onExhausted?: (importer: string, chain: string) => void): Map<string, Map<string, boolean>> {
  const resolver = new PathBuilderResolver(new Map(files.map((file) => [file.path, file.text])), skipped);
  const out = new Map<string, Map<string, boolean>>();
  for (const importer of importers) {
    const text = files.find((file) => file.path === importer)?.text;
    const mod = resolver.module(importer);
    if (!mod || text === undefined) continue;
    const sourceFile = parseFresh(importer, text);
    const rebound = new Set<string>();
    for (const statement of sourceFile.statements) if (!ts.isImportDeclaration(statement)) for (const name of boundNames(statement)) rebound.add(name);
    const roots = new Set([...mod.imports.keys(), ...mod.namespaces.keys()].filter((name) => !rebound.has(name)));
    const verdicts = new Map<string, boolean>();
    const visit = (node: ts.Node): void => {
      const call = ts.isCallExpression(node);
      const outermost = ts.isPropertyAccessExpression(node) && !ts.isPropertyAccessExpression(node.parent) && !(ts.isCallExpression(node.parent) && node.parent.expression === node);
      const chain = call ? chainOf(node.expression) : outermost ? chainOf(node) : undefined;
      // Every chain is recorded, resolved or not, so a caller that pools files can see a chain one file
      // clears and another uses with a different meaning (a local `path`, another module's builder).
      if (chain && (call || chain.length > 1)) {
        const key = `${call ? "call" : "value"}:${chain.join(".")}`;
        if (!verdicts.has(key)) {
          let sameOrigin = false;
          if (roots.has(chain[0]!)) {
            resolver.startQuery();
            const head = resolver.chain(mod, chain[0]!, chain.slice(1), call);
            if (resolver.exhausted) onExhausted?.(importer, key);
            sameOrigin = !resolver.exhausted && isHead(head);
          }
          verdicts.set(key, sameOrigin);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
    if (verdicts.size > 0) out.set(importer, verdicts);
  }
  return out;
}

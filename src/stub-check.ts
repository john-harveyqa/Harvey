// M8 stub-check (#373) — the cheap "would this test survive the implementation being deleted?"
// pre-Stryker instrument. Whole-function deletion is a single-mutant special case of mutation
// testing: O(exported functions) suite runs instead of O(all mutants), so it works as a fast
// triage pass (or fallback) where full Stryker setup isn't available. It only proves the WORST
// case — the suite passes with the body gone entirely; partial mutant survival stays Stryker's
// ground truth (#319).
//
// Pure transforms live here (stub generation, covering-test resolution, verdict → Finding);
// the test-runner side effect is injected (StubTestRunner) so the logic is testable without a
// child process — src/cli/mutation-scan.ts --stub-check wires the real one (write stub, run
// the target's test command, restore).

import { isBuiltin } from "node:module";
import { posix } from "node:path";
import ts from "typescript";
import type { Finding } from "./findings.js";
import type { CommandTerminalState } from "./producer-execution-receipt.js";
import { parse, type SourceInput } from "./detectors/common.js";
import { isTestFile, resolveModule } from "./detectors/test-intent.js";
import { encodedNames } from "./mutation-sandbox.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";

const PARSEABLE = /\.([cm]?[jt]s|[jt]sx)$/;

function stripExt(p: string): string {
  return p.replace(/\.([cm]?[jt]s|[jt]sx)$/, "");
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

// Not exported (mirrors mutation-scan.ts's convention): callers get these shapes as the
// fully-typed inferred returns of stubExportedFunctions/runStubCheck.
interface StubVariant {
  exportName: string;
  line: number;
  // The whole file with ONLY this export's body replaced by `return undefined` — the
  // "implementation deleted" variant the covering suite is re-run against.
  stubbedText: string;
}

// GitLab #3451: the stubs a file yields, and whether it exports anything that may run code and got none.
export function stubExportedFunctions(file: SourceInput): { variants: StubVariant[]; unread: boolean } {
  const sf = parse(file.path, file.text);
  const out: (StubVariant & { commonJs: boolean; local: string | undefined })[] = [];
  const splice = (start: number, end: number, replacement: string) => file.text.slice(0, start) + replacement + file.text.slice(end);
  const stubbed = new Set<ts.Node>();
  const stub: CommonJsStub = (exportName, at, fn, local) => {
    const body = fn.body;
    if (!body || stubbed.has(body)) return;
    stubbed.add(body);
    out.push({ exportName, line: lineOf(sf, at), stubbedText: splice(body.getStart(sf), body.end, ts.isBlock(body) ? "{ return undefined; }" : "(undefined)"), commonJs: true, local });
  };
  let unread = false;
  // The names this loop stubs, so `export default name` and `export { name }` of one of them are read.
  const stubbedNames = new Set<string>();
  for (const stmt of sf.statements) {
    const modifiers = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
    if (!modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) || modifiers.some((m) => m.kind === ts.SyntaxKind.DeclareKeyword)) continue;
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
      stubbedNames.add(stmt.name.text);
      stubbed.add(stmt.body);
      out.push({ exportName: stmt.name.text, line: lineOf(sf, stmt), stubbedText: splice(stmt.body.getStart(sf), stmt.body.end, "{ return undefined; }"), commonJs: false, local: stmt.name.text });
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        const init = decl.initializer;
        if (!init) continue;
        if (!ts.isIdentifier(decl.name) || (!ts.isArrowFunction(init) && !ts.isFunctionExpression(init))) {
          unread ||= !isData(init);
          continue;
        }
        stubbedNames.add(decl.name.text);
        const replacement = ts.isBlock(init.body) ? "{ return undefined; }" : "(undefined)";
        stubbed.add(init.body);
        out.push({ exportName: decl.name.text, line: lineOf(sf, decl), stubbedText: splice(init.body.getStart(sf), init.body.end, replacement), commonJs: false, local: decl.name.text });
      }
    } else if (ts.isClassDeclaration(stmt) || ts.isModuleDeclaration(stmt) || ts.isImportEqualsDeclaration(stmt) || (ts.isFunctionDeclaration(stmt) && stmt.body)) unread = true;
  }
  const isStubbedName = (e: ts.ModuleExportName | ts.Expression): boolean => ts.isIdentifier(e) && stubbedNames.has(e.text);
  for (const stmt of sf.statements) {
    if (ts.isExportAssignment(stmt)) unread ||= !isData(stmt.expression) && !isStubbedName(stmt.expression);
    if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly) continue;
    const clause = stmt.exportClause;
    unread ||= !clause || !ts.isNamedExports(clause) || clause.elements.some((e) => !e.isTypeOnly && (stmt.moduleSpecifier !== undefined || !isStubbedName(e.propertyName ?? e.name)));
  }
  const index = indexOf(sf);
  const commonJs = stubCommonJsExports(sf, index, stub);
  // Deleting a body that is not the live one passes the suite and reads as a survival, so such a body is not stubbed.
  const declarations = declaredAtTop(sf);
  // A write to a shadowing local of the same name leaves the export as it was.
  let bindsTop: ((use: ts.Identifier) => boolean) | undefined;
  const rebound = (name: string): boolean => (declarations.get(name) ?? 0) > 1 || (index.names.get(name) ?? []).some((use) => isAssigned(use) && (bindsTop ??= topBindingTest(sf))(use));
  const variants = out.filter((v) => !(v.local !== undefined && rebound(v.local)) && !(v.commonJs && commonJs.dead(v.exportName)));
  return { variants: variants.map(({ exportName, line, stubbedText }) => ({ exportName, line, stubbedText })), unread: unread || commonJs.unread || variants.length < out.length };
}

// A value that holds no code: literals, and arrays and objects of them.
function isData(e: ts.Expression): boolean {
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e)) return isData(e.expression);
  if (ts.isPrefixUnaryExpression(e)) return isData(e.operand);
  if (ts.isArrayLiteralExpression(e)) return e.elements.every(isData);
  if (ts.isObjectLiteralExpression(e)) return e.properties.every((p) => ts.isPropertyAssignment(p) && isData(p.initializer));
  return ts.isLiteralExpression(e) || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === "undefined");
}

// GitLab #3311: an export is named only by an identifier, or a string literal that spells one; a computed key, or any
// other, is the project's free text and is not stubbed under it.
const IDENTIFIER = /^[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d]*$/u;
const exportKey = (key: ts.PropertyName | undefined): string | undefined =>
  key && (ts.isIdentifier(key) || ts.isStringLiteral(key)) && IDENTIFIER.test(key.text) ? key.text : undefined;

const isModuleExports = (e: ts.Expression): boolean => ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "module" && e.name.text === "exports";

const isExportsRoot = (e: ts.Node): boolean =>
  (ts.isPropertyAccessExpression(e) && isModuleExports(e)) || (ts.isIdentifier(e) && e.text === "exports" && !(ts.isPropertyAccessExpression(e.parent) && e.parent.name === e) && !(ts.isPropertyAssignment(e.parent) && e.parent.name === e));

const isAssignment = (kind: ts.SyntaxKind): boolean => kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment;

// Whether `e` is written to: assigned, stepped, a loop's target, or part of a destructuring target.
function isAssigned(e: ts.Node): boolean {
  for (let node = e; ; node = node.parent) {
    const parent = node.parent;
    if (ts.isBinaryExpression(parent)) return parent.left === node && isAssignment(parent.operatorToken.kind);
    if (ts.isPrefixUnaryExpression(parent) || ts.isPostfixUnaryExpression(parent)) return parent.operator === ts.SyntaxKind.PlusPlusToken || parent.operator === ts.SyntaxKind.MinusMinusToken;
    if (ts.isForOfStatement(parent) || ts.isForInStatement(parent)) return parent.initializer === node;
    const pattern = ts.isArrayLiteralExpression(parent) || ts.isObjectLiteralExpression(parent) || ts.isSpreadElement(parent) || ts.isSpreadAssignment(parent) || ts.isShorthandPropertyAssignment(parent) || (ts.isPropertyAssignment(parent) && parent.initializer === node);
    if (!pattern) return false;
  }
}

// The longest `a.b["c"]` member chain that starts at `e`.
function memberChain(e: ts.Node): ts.Node {
  let top = e;
  while ((ts.isPropertyAccessExpression(top.parent) || ts.isElementAccessExpression(top.parent)) && top.parent.expression === top) top = top.parent;
  return top;
}

const writesMember = (e: ts.Node): boolean => {
  const top = memberChain(e);
  return top !== e && (isAssigned(top) || ts.isDeleteExpression(top.parent));
};

// A member read, a call or `typeof` leaves the value as it was declared.
const onlyReads = (e: ts.Node): boolean =>
  ts.isTypeOfExpression(e.parent) || (ts.isCallExpression(e.parent) && e.parent.expression === e) || (memberChain(e) !== e && !writesMember(e));

// Every node in source order, with an explicit stack: a very long expression nests deeper than the call stack holds.
function walk(root: ts.Node, visit: (node: ts.Node) => void): void {
  const stack: ts.Node[] = [root];
  for (let node = stack.pop(); node; node = stack.pop()) {
    visit(node);
    const children: ts.Node[] = [];
    node.forEachChild((child) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
  }
}

// What the reader asks about a whole file, gathered in one walk.
interface SourceIndex {
  names: Map<string, ts.Identifier[]>;
  exportsRoots: ts.Node[];
  // `this.name` written outside a class, where `this` may be the exports object.
  thisWrites: string[];
  // `module` used other than by a member named in the source, so it may hand `exports` on.
  moduleHandedOn: boolean;
}

function indexOf(sf: ts.SourceFile): SourceIndex {
  const index: SourceIndex = { names: new Map(), exportsRoots: [], thisWrites: [], moduleHandedOn: false };
  const compares = new Set([ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken]);
  const thisWrites: ts.PropertyAccessExpression[] = [];
  walk(sf, (node) => {
    if (isExportsRoot(node)) index.exportsRoots.push(node);
    if (ts.isPropertyAccessExpression(node) && node.expression.kind === ts.SyntaxKind.ThisKeyword && isAssigned(node) && !ts.findAncestor(node, ts.isClassLike)) thisWrites.push(node);
    if (!ts.isIdentifier(node)) return;
    const uses = index.names.get(node.text);
    if (uses) uses.push(node);
    else index.names.set(node.text, [node]);
    if (node.text !== "module") return;
    const parent = node.parent;
    const named = (ts.isPropertyAccessExpression(parent) && (parent.expression === node || parent.name === node)) || (ts.isPropertyAssignment(parent) && parent.name === node);
    index.moduleHandedOn ||= !named && !ts.isTypeOfExpression(parent) && !(ts.isBinaryExpression(parent) && compares.has(parent.operatorToken.kind));
  });
  index.thisWrites = thisWrites.filter((write) => !inConstructor(write, index.names)).map((write) => write.name.text);
  return index;
}

// Whether a use names a top-level function or variable, by the compiler's own scoping. A use it resolves to nothing counts.
function topBindingTest(sf: ts.SourceFile): (use: ts.Identifier) => boolean {
  const host: ts.CompilerHost = {
    getSourceFile: () => sf,
    getDefaultLibFileName: () => "lib.d.ts",
    writeFile: () => {},
    getCurrentDirectory: () => "",
    getCanonicalFileName: (name) => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => "\n",
    fileExists: () => true,
    readFile: () => sf.text,
  };
  const checker = ts.createProgram([sf.fileName], { allowJs: true, noLib: true, noResolve: true, target: ts.ScriptTarget.Latest }, host).getTypeChecker();
  const topLevel = (node: ts.Declaration): boolean => (ts.isFunctionDeclaration(node) && node.parent === sf) || (ts.isVariableDeclaration(node) && ts.isVariableStatement(node.parent.parent) && node.parent.parent.parent === sf);
  return (use) => {
    const symbol = ts.isShorthandPropertyAssignment(use.parent) ? checker.getShorthandAssignmentValueSymbol(use.parent) : checker.getSymbolAtLocation(use);
    return symbol?.declarations?.some(topLevel) ?? true;
  };
}

// Whether `this` in this place belongs to a function the file constructs, so it is not the exports object.
function inConstructor(node: ts.Node, names: Map<string, ts.Identifier[]>): boolean {
  const fn = ts.findAncestor(node, (up) => ts.isFunctionLike(up) && !ts.isArrowFunction(up));
  if (!fn || !(ts.isFunctionDeclaration(fn) || ts.isFunctionExpression(fn))) return false;
  const name = fn.name?.text ?? (ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name) ? fn.parent.name.text : undefined);
  if (name === undefined) return false;
  return /^\p{Lu}/u.test(name) || (names.get(name) ?? []).some((use) => (ts.isNewExpression(use.parent) && use.parent.expression === use) || (ts.isPropertyAccessExpression(use.parent) && use.parent.expression === use && use.parent.name.text === "prototype"));
}

// How often each name is declared by a top-level function or variable.
function declaredAtTop(sf: ts.SourceFile): Map<string, number> {
  const counts = new Map<string, number>();
  const count = (name: ts.Node | undefined): void => {
    if (name && ts.isIdentifier(name)) counts.set(name.text, (counts.get(name.text) ?? 0) + 1);
  };
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.body) count(stmt.name);
    if (ts.isVariableStatement(stmt)) for (const decl of stmt.declarationList.declarations) if (decl.initializer) count(decl.name);
  }
  return counts;
}

type CommonJsStub = (exportName: string, at: ts.Node, fn: ts.FunctionLikeDeclaration, local?: string) => void;

const literalKey = (e: ts.Expression): string | undefined => (ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) ? e.text : undefined);

// GitLab #3311: the CommonJS export shapes, at the top level of a file: `module.exports = { ... }`, `module.exports = fn`
// and `module.exports.name =` / `exports.name =`, each holding a function or naming one the file declares; #3451:
// `module.exports = name` of an object literal too. Returns whether some use of `exports` may export code with no stub, and
// which export names have no body that is provably the live one.
function stubCommonJsExports(sf: ts.SourceFile, index: SourceIndex, stub: CommonJsStub): { unread: boolean; dead: (exportName: string) => boolean } {
  const local = new Map<string, { at: ts.Node; fn: ts.FunctionLikeDeclaration }>();
  const objects = new Map<string, ts.ObjectLiteralExpression>();
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name) local.set(stmt.name.text, { at: stmt, fn: stmt });
    if (!ts.isVariableStatement(stmt)) continue;
    for (const decl of stmt.declarationList.declarations) {
      const init = decl.initializer;
      if (!ts.isIdentifier(decl.name) || !init) continue;
      if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) local.set(decl.name.text, { at: decl, fn: init });
      else if (ts.isObjectLiteralExpression(init)) objects.set(decl.name.text, init);
    }
  }
  const chains = sf.statements.flatMap((stmt) => {
    // `const api = module.exports = { ... }` and `exports = module.exports = { ... }` assign in a chain.
    const declaration = ts.isVariableStatement(stmt) ? stmt.declarationList.declarations[0] : undefined;
    let value: ts.Expression | undefined = ts.isExpressionStatement(stmt) ? stmt.expression : declaration?.initializer;
    const targets: ts.Expression[] = [];
    while (value && ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      targets.push(value.left);
      value = value.right;
    }
    return value && targets.length ? [{ targets, value, alias: declaration && ts.isIdentifier(declaration.name) ? declaration.name.text : undefined }] : [];
  });
  const wholeWrites = index.exportsRoots.filter((node) => ts.isPropertyAccessExpression(node) && isAssigned(node));
  const usesOf = (name: string): ts.Identifier[] => index.names.get(name) ?? [];
  // Asked once per name: a file can export one local under thousands of names.
  const remembered = (answer: (name: string) => boolean): ((name: string) => boolean) => {
    const answers = new Map<string, boolean>();
    return (name) => answers.get(name) ?? answers.set(name, answer(name)).get(name)!;
  };
  const memberWritten = remembered((name) => usesOf(name).some(writesMember));
  // Whether every use of a local name leaves what it holds as it was declared.
  const unchanged = remembered((name) =>
    usesOf(name).every((node) => {
      const parent = node.parent;
      if ((ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent)) && parent.name === node) return true;
      if ((ts.isPropertyAccessExpression(parent) && parent.name === node) || (ts.isPropertyAssignment(parent) && parent.name === node)) return true;
      return onlyReads(node) || (ts.isBinaryExpression(parent) && parent.right === node && isExportsRoot(ts.isPropertyAccessExpression(parent.left) && !isModuleExports(parent.left) ? parent.left.expression : parent.left));
    }));
  let unread = false;
  // Set when no CommonJS body in the file can be proven the live one.
  let unproven = false;
  // How often each export name is given a value, by a literal's key or an assignment.
  const writes = new Map<string, number>();
  const written = (name: string): void => {
    writes.set(name, (writes.get(name) ?? 0) + 1);
  };
  const exportObject = (object: ts.ObjectLiteralExpression): void => {
    const computed = (p: ts.ObjectLiteralElementLike): boolean => p.name !== undefined && ts.isComputedPropertyName(p.name) && literalKey(p.name.expression) === undefined;
    // A later spread or computed key can replace any property before it.
    const replaceable = object.properties.reduce((last, p, i) => (ts.isSpreadAssignment(p) || computed(p) ? i : last), -1);
    for (const [at, property] of object.properties.entries()) {
      const key = property.name && ts.isComputedPropertyName(property.name) ? literalKey(property.name.expression) : exportKey(property.name);
      if (key !== undefined) written(key);
      const name = exportKey(property.name);
      if (at < replaceable) unread = true;
      else if (name !== undefined && ts.isMethodDeclaration(property)) stub(name, property, property);
      else if (name !== undefined && ts.isPropertyAssignment(property)) exportValue(name, property.initializer);
      else if (name !== undefined && ts.isShorthandPropertyAssignment(property)) exportValue(name, property.name);
      else unread ||= !(ts.isPropertyAssignment(property) && isData(property.initializer));
    }
  };
  const exportValue = (name: string, value: ts.Expression): void => {
    if (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) stub(name, value, value);
    else if (ts.isIdentifier(value) && local.has(value.text)) {
      const declared = local.get(value.text)!;
      stub(name, declared.at, declared.fn, value.text);
      unread ||= memberWritten(value.text);
    } else unread ||= !isData(value);
  };
  const read = new Set<ts.Node>();
  for (const { targets, value, alias } of chains) {
    const whole = targets.some(isModuleExports);
    const named = targets.flatMap((target) => (ts.isPropertyAccessExpression(target) && isExportsRoot(target.expression) ? [target] : []));
    if (!whole && named.length === 0) continue;
    targets.filter(isExportsRoot).forEach((target) => read.add(target));
    named.forEach((target) => read.add(target.expression));
    if (alias !== undefined && !unchanged(alias)) unread = unproven = true;
    if (whole) {
      const object = ts.isIdentifier(value) ? objects.get(value.text) : undefined;
      if (ts.isObjectLiteralExpression(value)) exportObject(value);
      // A second assignment, or a change to the object after it is declared, can replace what the literal holds.
      else if (object && wholeWrites.length === 1 && unchanged((value as ts.Identifier).text)) exportObject(object);
      else exportValue(ts.isFunctionExpression(value) && value.name ? value.name.text : "module.exports", value);
    }
    for (const target of named) exportValue(target.name.text, value);
  }
  // The one `module.exports = ...`, and whether the same statement rebinds the bare `exports` to the new object.
  const whole = wholeWrites[0];
  let rebinds = false;
  for (let up = whole?.parent; up && ts.isBinaryExpression(up); up = up.parent) rebinds ||= ts.isIdentifier(up.left) && up.left.text === "exports";
  for (let right: ts.Node | undefined = whole?.parent; right && ts.isBinaryExpression(right); right = right.right) rebinds ||= ts.isIdentifier(right.left) && right.left.text === "exports";
  unproven ||= wholeWrites.length > 1 || index.moduleHandedOn;
  const replaced = new Set<string>();
  if (index.exportsRoots.filter((root) => ts.isIdentifier(root) && isAssigned(root)).length > (rebinds ? 1 : 0)) unproven = true;
  for (const root of index.exportsRoots) {
    const bare = ts.isIdentifier(root);
    // A rebound `exports` no longer is what the module hands out; counted above.
    if (isAssigned(root)) continue;
    const member = root.parent;
    if (writesMember(root) && (ts.isPropertyAccessExpression(member) || ts.isElementAccessExpression(member)) && member.expression === root) {
      // A write deeper than the member changes what it holds, not which function it names.
      if (memberChain(root) !== member) continue;
      const name = ts.isPropertyAccessExpression(member) ? member.name.text : literalKey(member.argumentExpression);
      if (name === undefined) unproven = true;
      else {
        written(name);
        // Replaced by the whole assignment: written before it, or on an `exports` it left behind.
        if (whole && (member.pos < whole.pos || (bare && !rebinds))) replaced.add(name);
      }
    } else if (!read.has(root) && !onlyReads(root)) {
      // Handed on, where any member can be replaced.
      unread = unproven = true;
    }
  }
  index.thisWrites.forEach(written);
  return { unread: unread || index.exportsRoots.some((node) => !read.has(node) && !onlyReads(node)), dead: (name) => unproven || replaced.has(name) || (writes.get(name) ?? 0) > 1 };
}

// The specifier of each `require("...")` anywhere in a file, inside a test body too.
function requiredSpecifiers(sf: ts.SourceFile): string[] {
  const found: string[] = [];
  walk(sf, (node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require") {
      const argument = node.arguments[0];
      if (argument && ts.isStringLiteralLike(argument)) found.push(argument.text);
    }
  });
  return found;
}

// resolveModule, and the CommonJS files a `require` path can name.
function resolveSource(fromPath: string, specifier: string, byPath: ReadonlyMap<string, SourceInput>): SourceInput | undefined {
  const hit = resolveModule(fromPath, specifier, byPath);
  if (hit || !specifier.startsWith(".")) return hit;
  const base = posix.join(posix.dirname(fromPath), specifier);
  return [`${base}.cjs`, posix.join(base, "index.js"), posix.join(base, "index.cjs"), posix.join(base, "index.mjs")].map((path) => byPath.get(path)).find(Boolean);
}

// Which test files cover a subject: co-located `foo.test.ts` next to `foo.ts`, plus any test
// file whose imports resolve to the subject — the coarse equivalent of Stryker's `coveredBy`
// when per-test coverage isn't wired.
export function coveringTests(subjectPath: string, files: SourceInput[]): string[] {
  const byPath: ReadonlyMap<string, SourceInput> = new Map(files.filter((f) => PARSEABLE.test(f.path)).map((f) => [f.path, f]));
  const subjectBase = stripExt(posix.basename(subjectPath));
  const out: string[] = [];
  for (const f of files) {
    if (!isTestFile(f.path) || !PARSEABLE.test(f.path)) continue;
    const testBase = stripExt(posix.basename(f.path)).replace(/\.(test|spec)$/, "");
    if (posix.dirname(f.path) === posix.dirname(subjectPath) && testBase === subjectBase) {
      out.push(f.path);
      continue;
    }
    const sf = parse(f.path, f.text);
    const specifiers = sf.statements
      .filter(ts.isImportDeclaration)
      .map((s) => s.moduleSpecifier)
      .filter(ts.isStringLiteralLike)
      .map((s) => s.text)
      .concat(requiredSpecifiers(sf));
    if (specifiers.some((spec) => resolveSource(f.path, spec, byPath)?.path === subjectPath)) out.push(f.path);
  }
  return out;
}

// #1357: the stubbed child's native terminal receipt. Before this, the runner returned a bare
// boolean (`true` only on exit 0), so a child killed by a signal, timed out, or cut off at the
// output limit collapsed into "the suite failed" — which stubSurvivalFindings reads as "the test
// caught the deletion". A SIGKILL mid-run then printed FULL deletion coverage having measured
// nothing (reproduced on #2215's acceptance review). Only `exited` is a completed test run.
export interface StubRunReceipt {
  state: CommandTerminalState;
  exitCode: number | null;
  signal: string | null;
  errorCode?: string;
  // The first line that names an error and the last few lines of each stream the child wrote to — the client-legible
  // "what did it say".
  stderrTail?: string;
  stdoutTail?: string;
}

// survived = the covering suite completed AND passed with the body deleted (the M8-01 verdict);
// caught = it completed and failed (the deletion was noticed); interrupted = it never finished,
// which proves nothing either way and must not be counted on either side.
// GitLab #3316: unresolved = it passed, but may have run the original code through a link to source the copy left out.
type StubRunVerdict = "survived" | "caught" | "interrupted" | "unresolved";

export function stubRunVerdict(receipt: StubRunReceipt): StubRunVerdict {
  if (receipt.state !== "exited" || receipt.exitCode === null) return "interrupted";
  return receipt.exitCode === 0 ? "survived" : "caught";
}

// GitLab #3331: node:test prints its closing summary last, so the line that names the cause is above the last four.
const ERROR_LINE = /\b(?:[A-Z][A-Za-z]*)?Error(?::| \[)|\bERR_[A-Z_]+|\bCannot find (?:module|package)\b|\bMODULE_NOT_FOUND\b/;

export const STDOUT_NOT_QUOTED = "(the suite wrote to stdout, but the end of it is not quoted: a line too long to quote, or part of a key block)";

/**
 * 239-S1-1: the text of the window read from the end of a suite's stdout file. `cutAtStart`: the window does not start at
 * the file's first byte, so its first line is a fragment whose credential label, or the start of a held value, may be
 * before the cut where no redactor can find it. That fragment is dropped, and so are the lines of a key block whose
 * BEGIN line is before the cut, through its END line. 239-R2-4: when nothing is left, a fixed sentence says output
 * existed, so the receipt never reads as "no output" for a suite that printed.
 */
export function stdoutWindowText(window: Buffer, cutAtStart: boolean): string {
  const text = window.toString("utf8");
  if (!cutAtStart) return text;
  const firstBreak = text.indexOf("\n");
  let rest = firstBreak < 0 ? "" : text.slice(firstBreak + 1);
  const end = rest.indexOf("-----END ");
  const begin = rest.indexOf("-----BEGIN ");
  if (end >= 0 && (begin < 0 || end < begin)) {
    const afterEnd = rest.indexOf("\n", end);
    rest = afterEnd < 0 ? "" : rest.slice(afterEnd + 1);
  }
  return rest.trim() ? rest : STDOUT_NOT_QUOTED;
}

// Classifies a spawnSync result the way the Stryker rung classifies its child (src/cli/mutation-scan.ts):
// an error code names the parent-side interruption; otherwise a numeric status is a completed run
// and a signal is not.
export function stubRunReceipt(child: { status: number | null; signal: string | null; error?: NodeJS.ErrnoException; stderr?: string | Buffer | null; stdout?: string | Buffer | null }): StubRunReceipt {
  const errorCode = child.error?.code;
  // #1357 review: redacted here, before the tail reaches the receipt, the CLI artifact or the M8
  // note — the same redactor as the Stryker rung's diagnostics. Redacted while still newline-joined
  // so a credential label and its value on adjacent lines are still recognised as a pair.
  // 239-S1-1, 239-S2-1: the whole text goes through the full redactor first and is cut second, so a credential whose
  // label is above the last four lines or before the length cap, a quoted or assigned value among them, and a key block
  // longer than four lines are found whole. redactSecretsThen is not used: it reads quoted values after its cut, which
  // is safe only for a cut that keeps the start of the text.
  const tailOf = (text: string | Buffer | null | undefined): string => {
    const raw = text?.toString() ?? "";
    if (!raw.trim()) return "";
    const lines = redactSecrets(raw, heldCredentials()).trim().split("\n").filter(Boolean);
    const named = lines.slice(0, -4).find((line) => ERROR_LINE.test(line))?.slice(0, 1_024);
    const last = lines.slice(-4).join("\n").slice(named === undefined ? -4_096 : named.length + 1 - 4_096);
    return [...(named === undefined ? [] : [named]), ...last.split("\n")].join(" | ");
  };
  const tail = tailOf(child.stderr);
  // GitLab #3307: node:test and npm report a failing suite on stdout. #3331: a warning on stderr does not hide it.
  const outTail = tailOf(child.stdout);
  const stderrTail = { ...(tail ? { stderrTail: tail } : {}), ...(outTail ? { stdoutTail: outTail } : {}) };
  if (errorCode === "ENOBUFS") return { state: "output-limit-exceeded", exitCode: null, signal: child.signal, errorCode, ...stderrTail };
  if (errorCode === "ETIMEDOUT") return { state: "timed-out", exitCode: null, signal: child.signal, errorCode, ...stderrTail };
  if (child.error) return { state: "spawn-failed", exitCode: null, signal: child.signal, ...(errorCode ? { errorCode } : {}), ...stderrTail };
  if (child.status !== null) return { state: "exited", exitCode: child.status, signal: null, ...stderrTail };
  if (child.signal) return { state: "signaled", exitCode: null, signal: child.signal, ...stderrTail };
  return { state: "unknown-exit", exitCode: null, signal: null, ...stderrTail };
}

interface StubCheckRun {
  file: string;
  exportName: string;
  line: number;
  coveringTests: string[];
  receipt: StubRunReceipt;
  verdict: StubRunVerdict;
  // GitLab #3316: the left-out member links a covering test can reach, on a run whose suite passed with the body deleted.
  unresolvedLinks?: string[];
  // true = the covering suite COMPLETED and still passed with the body deleted — the survival
  // verdict. Kept alongside `verdict` because retained artifacts and their readers key on it.
  suitePassed: boolean;
}

export type StubTestRunner = (stub: { file: string; exportName: string; stubbedText: string }, coveringTests: string[]) => StubRunReceipt | Promise<StubRunReceipt>;

// GitLab #3451: a covered file the check did not examine in full. `stubbed` counts the functions it did stub.
interface UncheckedFile {
  file: string;
  stubbed: number;
}

// Every covered exported function is stubbed and re-run — a file with NO covering tests is
// skipped, not failed: "nothing covers this" is the mutation scan's NoCoverage / #224 signal,
// while this instrument's question is "the covering tests exist; do they notice deletion?".
// All runs are returned (not just survivals) so the caller can account for what was checked.
// A throw while reading one file marks that file unread, so it is named and the other files are still checked.
function readOrUnread(file: SourceInput): ReturnType<typeof stubExportedFunctions> {
  try {
    return stubExportedFunctions(file);
  } catch {
    return { variants: [], unread: true };
  }
}

export async function runStubCheck(files: SourceInput[], runTests: StubTestRunner, linksReachedBy: (tests: string[]) => string[] = () => []): Promise<{ runs: StubCheckRun[]; unchecked: UncheckedFile[] }> {
  const runs: StubCheckRun[] = [];
  const unchecked: UncheckedFile[] = [];
  const reached = new Map<string, string[]>();
  const linksOf = (tests: string[]): string[] => {
    const key = tests.join("\n");
    const links = reached.get(key) ?? linksReachedBy(tests);
    reached.set(key, links);
    return links;
  };
  for (const file of files) {
    if (!PARSEABLE.test(file.path) || isTestFile(file.path)) continue;
    const tests = coveringTests(file.path, files);
    if (tests.length === 0) continue;
    const { variants, unread } = readOrUnread(file);
    if (variants.length === 0 || unread) unchecked.push({ file: file.path, stubbed: variants.length });
    for (const v of variants) {
      const receipt = await runTests({ file: file.path, exportName: v.exportName, stubbedText: v.stubbedText }, tests);
      const completed = stubRunVerdict(receipt);
      const links = completed === "survived" ? linksOf(tests) : [];
      const verdict = links.length ? "unresolved" : completed;
      runs.push({ file: file.path, exportName: v.exportName, line: v.line, coveringTests: tests, receipt, verdict, suitePassed: verdict === "survived", ...(links.length ? { unresolvedLinks: links } : {}) });
    }
  }
  return { runs, unchecked };
}

// GitLab #3451: M8's partial record for covered files with no deletion check, or with only part of one.
export function stubCheckUncheckedModuleRecord(unchecked: UncheckedFile[], testCmd: string): { status: "partial"; note: string } | undefined {
  if (unchecked.length === 0) return undefined;
  const none = unchecked.filter((u) => u.stubbed === 0).map((u) => u.file);
  const some = unchecked.filter((u) => u.stubbed > 0).map((u) => u.file);
  const named = [
    ...(none.length ? [`${none.length} with no function stubbed (${encodedNames(none)})`] : []),
    ...(some.length ? [`${some.length} with only part of their exports stubbed (${encodedNames(some)})`] : []),
  ].join("; ");
  return {
    status: "partial",
    note: `M8 stub-check is PARTIAL: ${unchecked.length} source file(s) that a test file imports or sits beside were not checked in full: ${named}. The check deletes a function's body only where the file exports it in a form the check reads, so it says nothing about whether the tests would notice the rest of these files being deleted. [MEASURED by reading the export statements of each covered file; falsifier: export what these files hold as function declarations or const-bound functions, re-run \`pnpm mutation-scan <target> --stub-check --test-cmd "${testCmd}"\` and observe none of them named here.]`,
  };
}

function describeReceipt(receipt: StubRunReceipt): string {
  return [
    `state ${receipt.state}`,
    `exit ${receipt.exitCode ?? "null"}`,
    `signal ${receipt.signal ?? "null"}`,
    ...(receipt.errorCode ? [`error ${receipt.errorCode}`] : []),
    ...(receipt.stderrTail ? [`stderr: ${receipt.stderrTail}`] : []),
    ...(receipt.stdoutTail ? [`stdout: ${receipt.stdoutTail}`] : []),
  ].join(", ");
}

// #1357: the stub-check tier's not-assessed record for interrupted children. The baseline phase
// (`phase: "baseline"`) voids the whole measurement, exactly like a baseline that completed red
// (#1067, stubCheckBaselineModuleRecord) — but the wording must not claim the suite FAILED when it
// never finished. The stubbed phase keeps the completed runs' verdicts and names the ones that
// prove nothing. Undefined when every stubbed run completed.
export function stubCheckInterruptedModuleRecord(
  input: { phase: "baseline"; receipt: StubRunReceipt; testCmd: string } | { phase: "stubbed"; runs: StubCheckRun[]; testCmd: string },
): { status: "partial"; note: string } | undefined {
  const provenance = `[MEASURED from the test child's native exit receipt (state/exit/signal) under \`${input.testCmd}\`; falsifier: re-run \`pnpm mutation-scan <target> --stub-check --test-cmd "${input.testCmd}"\` and observe every run end in state \`exited\` with a numeric status — then this record is not emitted.]`;
  if (input.phase === "baseline") {
    return {
      status: "partial",
      note: `M8 stub-check did not run: the target suite's UNMUTATED baseline under \`${input.testCmd}\` was INTERRUPTED (${describeReceipt(input.receipt)}) — it neither passed nor failed, so no deletion-survival result is reported. ${provenance}`,
    };
  }
  const interrupted = input.runs.filter((r) => r.verdict === "interrupted");
  if (interrupted.length === 0) return undefined;
  const caught = input.runs.filter((r) => r.verdict === "caught").length;
  const survived = input.runs.filter((r) => r.verdict === "survived").length;
  const named = interrupted.slice(0, 5).map((r) => `\`${r.exportName}\` (${r.file}:${r.line}: ${describeReceipt(r.receipt)})`).join("; ");
  const more = interrupted.length > 5 ? `; +${interrupted.length - 5} more` : "";
  return {
    status: "partial",
    note: `M8 stub-check is PARTIAL: ${interrupted.length} of ${input.runs.length} stubbed run(s) did not complete — the test child was interrupted instead of finishing: ${named}${more}. An interrupted run proves nothing about whether the covering tests would have caught the deletion, so these are reported as not assessed, NOT as caught. Of the completed runs, ${caught} failed their covering tests (deletion caught) and ${survived} still passed (M8-01 findings). ${provenance}`,
  };
}

// GitLab #3316: M8's partial record for runs that passed but are not findings. Undefined when there are none.
export function stubCheckUnresolvedModuleRecord(runs: StubCheckRun[], testCmd: string): { status: "partial"; note: string } | undefined {
  const unresolved = runs.filter((r) => r.verdict === "unresolved");
  if (unresolved.length === 0) return undefined;
  const named = unresolved.slice(0, 5).map((r) => `\`${r.exportName}\` (${encodedTargetPath(r.file)}:${r.line})`).join("; ");
  const more = unresolved.length > 5 ? `; +${unresolved.length - 5} more` : "";
  const links = encodedNames([...new Set(unresolved.flatMap((r) => r.unresolvedLinks ?? []))]);
  return {
    status: "partial",
    note: `M8 stub-check is PARTIAL: ${unresolved.length} of ${runs.length} stubbed run(s) passed their covering tests and are reported as unresolved, not as M8-01 findings: ${named}${more}. The disposable copy leaves out the source a workspace member's node_modules link leads to (${links}), and Harvey could not rule out from the test command and the covering tests' imports that the suite reached it, so it may have run the original code in place of the stub. [MEASURED that the copy leaves the linked source out; reach is not measured: a run is counted as unable to reach it only when the test command and every import followed from its covering tests are of a form Harvey reads in full; falsifier: point the link at source the copy holds, or remove it, re-run \`pnpm mutation-scan <target> --stub-check --test-cmd "${testCmd}"\` and observe no run reported unresolved.]`,
  };
}

// GitLab #3316: "not reached" has to be proven. Everything below is what Harvey reads in full; any other command, import
// or way of loading counts every left-out link as reached.
const SAFE_BUILTIN = /^(?:node:)?(?:assert|assert\/strict|test|path|util|events|url|os|buffer|crypto|querystring|string_decoder|timers|stream|fs|fs\/promises)$/;
const SAFE_PACKAGES = new Set(["chai"]);
// An import of one of these is data.
const ASSET = /\.(?:json|css|s[ac]ss|less|svg|png|jpe?g|gif|webp|txt|md)$/i;
const SOURCE_SUFFIXES = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"];
const PROCESS_DATA = new Set(["env", "argv", "cwd", "platform", "nextTick"]);

interface ReachProject {
  // The test command's words, the program first.
  testCommand: string[];
  // Every file of the target outside node_modules, by its path from the root.
  paths: string[];
  // Whether the package of this name, as resolved from this folder, is an installed third-party package.
  thirdParty: (fromFolder: string, packageName: string) => boolean;
}

// Only `node` run directly is proven to read no settings file that adds a load. A package manager, a script and another
// runner each read settings (GitLab #3316: pnpm's workspace file can preload a module into every script).
const startsNodeAlone = ([program, ...args]: string[]): boolean => program === "node" && args.every((arg) => arg === "--test");

/** Whether every file the tests load is read, and no load in them is of a form that is not followed. */
function loadsOnlyReadCode(tests: string[], files: SourceInput[], project: ReachProject): boolean {
  const byPath: ReadonlyMap<string, SourceInput> = new Map(files.filter((f) => PARSEABLE.test(f.path)).map((f) => [f.path, f]));
  const manifests = new Set(project.paths.filter((path) => posix.basename(path) === "package.json").map((path) => posix.dirname(path)));
  const queue = [...tests];
  const seen = new Set<string>();
  let proven = true;
  const follow = (from: string, specifier: string): void => {
    if (isBuiltin(specifier)) {
      proven &&= SAFE_BUILTIN.test(specifier);
      return;
    }
    if (!/^\.\.?(?:\/|$)/.test(specifier)) {
      const packageName = specifier.split("/").slice(0, specifier.startsWith("@") ? 2 : 1).join("/");
      proven &&= SAFE_PACKAGES.has(packageName) && project.thirdParty(posix.dirname(from), packageName);
      return;
    }
    const base = posix.join(posix.dirname(from), specifier).replace(/\/$/, "");
    const typed = base.replace(/\.([cm]?)js(x?)$/, ".$1ts$2");
    const candidates = [base, typed, ...SOURCE_SUFFIXES.flatMap((suffix) => [`${base}${suffix}`, posix.join(base, `index${suffix}`)])];
    const hits = [...new Set(candidates)].filter((path) => byPath.has(path));
    // A folder with its own manifest can name any file as its entry.
    if (specifier.split("/").includes("node_modules") || manifests.has(base) || (hits.length === 0 && !ASSET.test(specifier))) proven = false;
    queue.push(...hits);
  };
  const literal = (from: string, argument: ts.Node | undefined): void => {
    if (argument && ts.isStringLiteralLike(argument)) follow(from, argument.text);
    else proven = false;
  };
  const visit = (from: string, node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) literal(from, node.moduleSpecifier);
    if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) literal(from, node.moduleReference.expression);
    if (ts.isMetaProperty(node)) proven = false;
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) literal(from, node.arguments[0]);
    if (ts.isIdentifier(node)) {
      const parent = node.parent;
      const member = ts.isPropertyAccessExpression(parent) && parent.expression === node ? parent : undefined;
      // node:test's `run` starts files in processes of their own.
      if (node.text === "run" && (ts.isImportSpecifier(parent) || ts.isBindingElement(parent) || ts.isPropertyAccessExpression(parent)) && /["'](?:node:)?test["']/.test(node.getSourceFile().text)) proven = false;
      const call = (callee: ts.Node): ts.CallExpression | undefined => ts.isCallExpression(callee.parent) && callee.parent.expression === callee ? callee.parent : undefined;
      if (node.text === "require") {
        const load = call(node) ?? (member?.name.text === "resolve" ? call(member) : undefined);
        literal(from, load?.arguments[0]);
      } else if (node.text === "module") proven &&= member?.name.text === "exports";
      else if (node.text === "process") proven &&= member !== undefined && PROCESS_DATA.has(member.name.text);
      else if (/^(?:eval|Function|global|globalThis)$/.test(node.text)) proven = false;
    }
  };
  for (let path = queue.pop(); proven && path !== undefined; path = queue.pop()) {
    if (seen.has(path)) continue;
    seen.add(path);
    const file = byPath.get(path);
    if (!file || /@(?:jest|vitest)-environment/.test(file.text)) return false;
    walk(parse(file.path, file.text), (node) => visit(path, node));
  }
  return proven;
}

/**
 * GitLab #3316: which of `links` (workspace members' node_modules links to source the copy leaves out) a run of `tests`
 * may reach. None only when that is proven from the test command and every import followed from the tests; otherwise all
 * of them.
 */
export function linksReachedByTests(tests: string[], files: SourceInput[], links: string[], project: ReachProject): string[] {
  return startsNodeAlone(project.testCommand) && loadsOnlyReadCode(tests, files, project) ? [] : links;
}

// GitLab #3316: M8-01 is published beside a left-out link on a reading of the source, and the record says so.
export function stubCheckReachLimitModuleRecord(runs: StubCheckRun[], links: string[]): { status: "partial"; note: string } | undefined {
  const survived = runs.filter((r) => r.verdict === "survived").length;
  if (survived === 0 || links.length === 0) return undefined;
  return {
    status: "partial",
    note: `M8 stub-check reports ${survived} M8-01 finding(s) although the disposable copy leaves out the source of ${links.length} workspace member link(s) (${encodedNames(links)}). The suite was judged unable to reach them by reading the test command and the covering tests' imports, not by watching what it loaded: a setting or loader outside what that reading covers, for example a loader set in the environment, could have run the original code in place of the stub. [MEASURED that the copy leaves the linked source out; reach is read from source, not measured; falsifier: point the links at source the copy holds, or remove them, re-run the stub check and observe the same M8-01 findings.]`,
  };
}

// Distinct taxonomy/id family from a genuine Stryker survived-mutant (M8-00 is #224's
// no-suite finding): M8-01-* marks a dynamically PROVEN deletion survival.
export function stubSurvivalFindings(runs: StubCheckRun[]): Finding[] {
  let n = 0;
  return runs
    .filter((r) => r.verdict === "survived")
    .map((r) => ({
      id: `M8-01-${String(++n).padStart(2, "0")}`,
      status: "Open",
      category: "Test quality",
      title: `Covering tests pass with \`${r.exportName}\` deleted`,
      severity: "Medium" as const,
      confidence: "Confirmed" as const,
      taxonomy: "M8 — Survives implementation deletion",
      location: `${r.file}:${r.line}`,
      evidence: `With \`${r.exportName}\`'s body replaced by \`return undefined\`, its covering test file(s) — ${r.coveringTests.join(", ")} — still passed. Executed, not inferred.`,
      impact: "The most extreme form of false test confidence: the function's entire behavior can vanish and the suite stays green, so no regression in it will ever be caught.",
      fix: "Assert on the function's observable output/effects in the covering tests; confirm the fix by re-running the stub check (and Stryker, where configured).",
      value: 4,
      ease: 3,
      safety: 5,
    }));
}

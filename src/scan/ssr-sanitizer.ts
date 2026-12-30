// #1239 P-OWASP-REACT-SSR-SANITIZER — a BROWSER-ONLY HTML sanitizer called in a server-rendered
// module. OWASP React Security CS (draft), SSR Security: "Use a Server-Compatible Sanitization
// Library for SSR HTML". `dompurify` needs a browser DOM; on the server it throws, or — behind a
// `window` shim or a permissive build — hands the input back untouched.
//
// The reason this was silent is the point. Every dangerouslySetInnerHTML rule we have EXCLUDES an
// import-bound sanitizer wrap (N-XSS-IMPORT-SANITIZE pins that exclusion deliberately, and it is
// correct in a browser), so a DOMPurify call in a Server Component is read as protection by exactly
// the rules that would otherwise fire on the line. That is #1066's no-op-sanitizer lesson reached
// through a different mechanism: there the sanitizer was locally defined and fake, here it is a
// genuine, well-regarded library running where it cannot work. Unsanitized HTML injected during SSR
// renders BEFORE hydration and before any client-side guard, which is what makes the server-side
// layer the more critical of the two.
//
// Deliberate precision boundaries — each is the correct form and must stay silent:
//   - `isomorphic-dompurify` / `sanitize-html` — the specifier must be exactly `dompurify`;
//   - a module that supplies its own DOM (`createDOMPurify(new JSDOM("").window)`) — the documented
//     server recipe, cleared by the jsdom/happy-dom/linkedom import;
//   - a `'use client'` module — DOMPurify's home, never a finding.
// SERVER-RENDERED is asserted from positive evidence, never from the absence of 'use client' (a
// Vite SPA emits no directive at all and its DOMPurify calls are fine): a 'use server' module, a
// `server-only` import, an App Router server route file, or an ASYNC component — React has no async
// Client Components, so an async function returning JSX renders on the server by construction.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { leadingDirective, loc, parse, type SourceInput } from "../detectors/common.js";
import { mechanicalFinding } from "./common.js";
import { redactedPath, redactedSourceText } from "./evidence-label.js";

const BROWSER_ONLY_PACKAGE = "dompurify";
// A server DOM package, or one that registers a DOM on the globals (GitLab !260 260-R1-5), after
// which the global `window` the default export and a `createDOMPurify(window)` instance use exists.
const SERVER_DOM_PACKAGE = /^(jsdom|happy-dom|linkedom|@happy-dom\/global-registrator|global-jsdom(\/register)?|jsdom-global(\/register)?)$/;
const SERVER_ROUTE_FILE = /(^|\/)(page|layout|template|route|default|middleware)\.[cm]?[jt]sx?$/;

type FunctionLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;

// GitLab #2003: a recursive visitor overflows the stack on a long member chain or concatenation, which
// the parser builds as a tree thousands deep without any bracket nesting. Every walk here is this
// iterative pre-order one over the descendants of `root`; `enter` returning false skips that subtree.
function walk(root: ts.Node, enter: (node: ts.Node) => boolean | void): void {
  const stack: ts.Node[] = [];
  const push = (node: ts.Node) => {
    const children: ts.Node[] = [];
    ts.forEachChild(node, (child) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
  };
  push(root);
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    if (enter(node) !== false) push(node);
  }
}

function importedFrom(sf: ts.SourceFile, matches: (specifier: string) => boolean): ts.ImportDeclaration[] {
  return sf.statements.filter(
    (s): s is ts.ImportDeclaration => ts.isImportDeclaration(s) && ts.isStringLiteral(s.moduleSpecifier) && matches(s.moduleSpecifier.text),
  );
}

interface SanitizerBindings {
  /** `DOMPurify` in `DOMPurify.sanitize(html)` — default or namespace import. */
  objects: Set<string>;
  /** `sanitize` in `sanitize(html)` — the named export, imported directly. */
  calls: Set<string>;
}

const GLOBAL_WINDOW_NAMES = new Set(["window", "self"]);

// GitLab !260 260-R3-1: `window` or `self` at the factory call is the global unless a binding of that
// name is in scope AT THE CALL: an import or declaration of the module, or a parameter or local of a
// function, block or catch clause that encloses the call. A binding in a scope that does not enclose
// the call (another function's parameter, a method's `const self = this`) is not that identifier.
// An ambient declaration (`declare const window: any`, anything inside `declare global { … }`)
// describes the global rather than replacing it, so it does not count. Syntactic only: no type
// checker, no other file. Where this model is unsure, the name reads as the global, which reports.
function boundAtCall(id: ts.Identifier): boolean {
  for (let scope: ts.Node | undefined = id.parent; scope; scope = scope.parent) {
    if (declaresInScope(scope, id.text)) return true;
  }
  return false;
}

function isFunctionScope(node: ts.Node): node is ts.SignatureDeclaration | ts.ClassStaticBlockDeclaration {
  return ts.isFunctionLike(node) || ts.isClassStaticBlockDeclaration(node);
}

function bindsName(name: ts.BindingName, wanted: string): boolean {
  if (ts.isIdentifier(name)) return name.text === wanted;
  return name.elements.some((el) => !ts.isOmittedExpression(el) && bindsName(el.name, wanted));
}

// GitLab #2003: what a scope binds is a fact of that scope node and the name alone, and every factory
// call below it asks again, so the answer is kept per (scope node, name). The key is the scope node
// itself, never its text or kind: two scopes that look alike are still two entries.
const scopeBinds = new WeakMap<ts.Node, Map<string, boolean>>();

function declaresInScope(scope: ts.Node, name: string): boolean {
  let byName = scopeBinds.get(scope);
  if (byName === undefined) scopeBinds.set(scope, (byName = new Map()));
  let known = byName.get(name);
  if (known === undefined) byName.set(name, (known = computeDeclaresInScope(scope, name)));
  return known;
}

function computeDeclaresInScope(scope: ts.Node, name: string): boolean {
  if (ts.isSourceFile(scope) || ts.isBlock(scope) || ts.isModuleBlock(scope)) {
    if (scope.statements.some((s) => declaresInStatement(s, name))) return true;
  }
  if (ts.isCaseBlock(scope) && scope.clauses.some((c) => c.statements.some((s) => declaresInStatement(s, name)))) return true;
  if (ts.isCatchClause(scope)) return scope.variableDeclaration !== undefined && bindsName(scope.variableDeclaration.name, name);
  if ((ts.isForStatement(scope) || ts.isForInStatement(scope) || ts.isForOfStatement(scope)) && scope.initializer !== undefined && ts.isVariableDeclarationList(scope.initializer)) {
    return scope.initializer.declarations.some((d) => bindsName(d.name, name));
  }
  if (ts.isClassExpression(scope) || (ts.isFunctionExpression(scope) && scope.name !== undefined)) {
    if (scope.name?.text === name) return true;
  }
  if (ts.isFunctionLike(scope) && scope.parameters.some((p) => bindsName(p.name, name))) return true;
  return (ts.isSourceFile(scope) || isFunctionScope(scope)) && hoistsVar(scope, name);
}

// A `var` anywhere in a function body (or the module), outside a nested function or namespace, is
// bound in the whole function. The walk never enters a namespace or `declare global` block, so the
// only ambient `var` it meets is a `declare var` statement.
function hoistsVar(scope: ts.Node, name: string): boolean {
  let found = false;
  walk(scope, (node) => {
    if (found || isFunctionScope(node) || ts.isModuleDeclaration(node) || isDeclare(node)) return false;
    if (ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.BlockScoped) === 0 && node.declarations.some((d) => bindsName(d.name, name))) {
      found = true;
      return false;
    }
    return true;
  });
  return found;
}

function isDeclare(node: ts.Node): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DeclareKeyword) ?? false);
}

// A statement that binds `name` in the block holding it. A `declare global { … }` or other ambient
// module block is a module declaration, never one of these, so its contents are not read.
function declaresInStatement(stmt: ts.Statement, name: string): boolean {
  if (isDeclare(stmt)) return false;
  if (ts.isVariableStatement(stmt)) return stmt.declarationList.declarations.some((d) => bindsName(d.name, name));
  if (ts.isFunctionDeclaration(stmt)) return stmt.body !== undefined && stmt.name?.text === name;
  if (ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt)) return stmt.name?.text === name;
  if (ts.isImportEqualsDeclaration(stmt)) return !stmt.isTypeOnly && stmt.name.text === name;
  if (!ts.isImportDeclaration(stmt) || stmt.importClause === undefined || stmt.importClause.isTypeOnly) return false;
  const clause = stmt.importClause;
  if (clause.name?.text === name) return true;
  const named = clause.namedBindings;
  if (named === undefined) return false;
  if (ts.isNamespaceImport(named)) return named.name.text === name;
  return named.elements.some((el) => !el.isTypeOnly && el.name.text === name);
}

// `import x = require("pkg")`, not type-only: a module load binding `x` to the package's exports.
// `import x = Some.Namespace` is an alias, not a module load.
function requiredBy(stmt: ts.Statement, matches: (specifier: string) => boolean): stmt is ts.ImportEqualsDeclaration {
  return ts.isImportEqualsDeclaration(stmt) && !stmt.isTypeOnly && ts.isExternalModuleReference(stmt.moduleReference)
    && ts.isStringLiteralLike(stmt.moduleReference.expression) && matches(stmt.moduleReference.expression.text);
}

function domPurifyBindings(sf: ts.SourceFile): SanitizerBindings {
  const objects = new Set<string>();
  const calls = new Set<string>();
  // GitLab #2040: dompurify's CommonJS export is the default instance, so `import DOMPurify =
  // require("dompurify")` binds what the default import binds.
  for (const stmt of sf.statements) if (requiredBy(stmt, (spec) => spec === BROWSER_ONLY_PACKAGE)) objects.add(stmt.name.text);
  for (const decl of importedFrom(sf, (spec) => spec === BROWSER_ONLY_PACKAGE)) {
    const clause = decl.importClause;
    if (!clause) continue;
    if (clause.name) objects.add(clause.name.text);
    if (clause.namedBindings) {
      if (ts.isNamespaceImport(clause.namedBindings)) objects.add(clause.namedBindings.name.text);
      else for (const el of clause.namedBindings.elements) {
        const exported = (el.propertyName ?? el.name).text;
        if (exported === "sanitize") calls.add(el.name.text);
      }
    }
  }
  return { objects, calls };
}

// GitLab #1766: DOMPurify's own setup calls the default export to build an INSTANCE
// (`createDOMPurify(window)`, or `ns.default(window)` through a namespace import), and the fix text
// below recommends that form. The instance is followed when it is a `const` initialised by that call,
// because a `let` may be reassigned to something else later; the inline
// `createDOMPurify(window).sanitize(html)` is followed directly.
//
// GitLab !260 260-R1-5: the instance's DOM is the factory's ARGUMENT. Only an instance built over no
// argument or over the global `window`, `globalThis.window` or `self` is followed, and then the
// module's server-DOM or global-registrator import decides, as for the direct form. An instance built
// over anything else (`serverWindow` from a helper module, `new JSDOM().window` written in place) has
// a DOM the scan did not trace, so it is not reported.
function isFactoryCall(expr: ts.Expression, bindings: SanitizerBindings): expr is ts.CallExpression {
  if (!ts.isCallExpression(expr)) return false;
  const callee = expr.expression;
  const factory = ts.isIdentifier(callee)
    ? bindings.objects.has(callee.text)
    : ts.isPropertyAccessExpression(callee) && callee.name.text === "default" && ts.isIdentifier(callee.expression) && bindings.objects.has(callee.expression.text);
  return factory && builtOnTheGlobals(expr);
}

// GitLab !260 260-R2-5: a TypeScript cast or a non-null assertion does not change which window it is
// (`createDOMPurify(window as any)`), so it is unwrapped first; and `window` or `self` is the global
// only when no binding of that name is in scope at the call (`import { window } from "./server-dom"`).
function unwrapCast(expr: ts.Expression): ts.Expression {
  let cur = expr;
  while (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur) || ts.isNonNullExpression(cur)) cur = cur.expression;
  return cur;
}

// GitLab #1995: the global window named through the global object, with the receiver unwrapped like
// the argument (`(globalThis as any).window`, `(<any>globalThis).window`, `globalThis!.window`) and the
// property written either way (`globalThis["window"]`). A `globalThis` bound in scope at the call is a
// local, not the global object.
function isGlobalThisWindow(arg: ts.Expression): boolean {
  let receiver: ts.Expression;
  if (ts.isPropertyAccessExpression(arg) && arg.name.text === "window") receiver = arg.expression;
  else if (ts.isElementAccessExpression(arg) && ts.isStringLiteralLike(arg.argumentExpression) && arg.argumentExpression.text === "window") receiver = arg.expression;
  else return false;
  const object = unwrapCast(receiver);
  return ts.isIdentifier(object) && object.text === "globalThis" && !boundAtCall(object);
}

function builtOnTheGlobals(call: ts.CallExpression): boolean {
  const [first] = call.arguments;
  if (first === undefined) return true;
  const arg = unwrapCast(first);
  if (ts.isIdentifier(arg)) return GLOBAL_WINDOW_NAMES.has(arg.text) && !boundAtCall(arg);
  return isGlobalThisWindow(arg);
}

// The const names bound to an instance, and the names a `const { sanitize } = DOMPurify` destructure
// binds to the default export's own sanitize (crbnos/carbon's packages/react/src/HTML.tsx writes it
// that way), both read from `const` declarations only.
function constInstances(sf: ts.SourceFile, bindings: SanitizerBindings): { instances: Set<string>; calls: Set<string> } {
  const instances = new Set<string>();
  const calls = new Set<string>();
  walk(sf, (node) => {
    if (ts.isVariableDeclaration(node) && node.initializer !== undefined && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const) !== 0) {
      const init = node.initializer;
      const factory = isFactoryCall(init, bindings);
      if (ts.isIdentifier(node.name) && factory) instances.add(node.name.text);
      const fromObject = (ts.isIdentifier(init) && bindings.objects.has(init.text)) || factory;
      if (ts.isObjectBindingPattern(node.name) && fromObject) {
        for (const el of node.name.elements) {
          const key = el.propertyName ?? el.name;
          if (ts.isIdentifier(key) && key.text === "sanitize" && ts.isIdentifier(el.name) && el.dotDotDotToken === undefined) calls.add(el.name.text);
        }
      }
    }
  });
  return { instances, calls };
}

interface SanitizerCall {
  call: ts.CallExpression;
  /** The callee named by identifiers only (`purify.sanitize(…)`), never the scanned argument text. */
  label: string;
}

function sanitizerCalls(sf: ts.SourceFile, bindings: SanitizerBindings): SanitizerCall[] {
  const { instances, calls } = constInstances(sf, bindings);
  const hits: SanitizerCall[] = [];
  walk(sf, (node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === "sanitize") {
        const target = callee.expression;
        if (ts.isIdentifier(target) && (bindings.objects.has(target.text) || instances.has(target.text))) hits.push({ call: node, label: `${target.text}.sanitize(…)` });
        else if (isFactoryCall(target, bindings)) hits.push({ call: node, label: `${redactedSourceText(target.expression, sf, 80)}(…).sanitize(…)` });
      } else if (ts.isIdentifier(callee) && (bindings.calls.has(callee.text) || calls.has(callee.text))) hits.push({ call: node, label: `${callee.text}(…)` });
    }
  });
  return hits;
}

// GitLab #2001: a type-only import is erased at compile time, so it loads nothing and registers no
// global: `import type { JSDOM } from "jsdom"`, and `import { type JSDOM } from "jsdom"` where every
// named specifier is type-only (under verbatimModuleSyntax that leaves an empty import of the package,
// which still builds no DOM). A bare `import "global-jsdom/register"` has no clause, and a default,
// namespace or value specifier loads the package, so those keep supplying the DOM. `import {} from`
// names nothing and is read as the side-effect import it is under verbatimModuleSyntax.
function importsAtRuntime(decl: ts.ImportDeclaration): boolean {
  const clause = decl.importClause;
  if (clause === undefined) return true;
  if (clause.isTypeOnly) return false;
  if (clause.name !== undefined) return true;
  const named = clause.namedBindings;
  if (named === undefined || ts.isNamespaceImport(named)) return true;
  return named.elements.length === 0 || named.elements.some((el) => !el.isTypeOnly);
}

// GitLab #2038: in a TypeScript file the build drops an import whose bindings are never used as a value,
// so it loads nothing. MEASURED 2026-11-23 (Next.js 16.4.6's SWC through getLoaderSWCOptions, server
// layer, ESM and CommonJS; TypeScript 5.9.3 transpileModule): an unused default, namespace or
// import-equals binding of jsdom or global-jsdom/register, or one used only in a type, is dropped by
// Next.js's SWC (which ignores the tsconfig's verbatimModuleSyntax) and by tsc's default emit; tsc keeps
// it only under verbatimModuleSyntax (importsNotUsedAsValues and preserveValueImports no longer have an
// effect). A JavaScript file keeps every import, and so does a bare `import "pkg"` or `import {} from`.
// The check does not read the build configuration, so a finding that rests on a dropped import says so.
const ELIDES_UNUSED_IMPORTS = /\.[cm]?tsx?$/;

function valueBindings(decl: ts.ImportDeclaration): ts.Identifier[] {
  const clause = decl.importClause;
  if (clause === undefined) return [];
  const named = clause.namedBindings;
  const elements = named === undefined ? [] : ts.isNamespaceImport(named) ? [named.name] : named.elements.filter((el) => !el.isTypeOnly).map((el) => el.name);
  return clause.name === undefined ? elements : [clause.name, ...elements];
}

// A reference to the import's binding in a value position: not a property or declaration name, not
// inside a type (a class's `extends` clause is a value), and not a name a nearer scope rebinds.
function isValueReference(id: ts.Identifier): boolean {
  const parent = id.parent;
  if (ts.isShorthandPropertyAssignment(parent)) return true;
  if (ts.isExportSpecifier(parent)) return !parent.isTypeOnly && !parent.parent.parent.isTypeOnly && (parent.propertyName ?? parent.name) === id;
  if (ts.isBindingElement(parent) && parent.propertyName === id) return false;
  if ("name" in parent && parent.name === id) return false;
  if ((ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent)) && parent.label === id) return false;
  if (ts.isQualifiedName(parent) && parent.right === id) return false;
  for (let cur: ts.Node = parent; !ts.isSourceFile(cur); cur = cur.parent) {
    if (ts.isTypeNode(cur) && !(ts.isExpressionWithTypeArguments(cur) && ts.isHeritageClause(cur.parent) && cur.parent.token === ts.SyntaxKind.ExtendsKeyword && ts.isClassLike(cur.parent.parent))) return false;
    if (declaresInScope(cur, id.text)) return false;
  }
  return true;
}

function usedAsValue(sf: ts.SourceFile, bindings: readonly ts.Identifier[]): boolean {
  const names = new Set(bindings.map((b) => b.text));
  const declared = new Set<ts.Node>(bindings);
  let used = false;
  walk(sf, (node) => {
    if (used) return false;
    if (ts.isIdentifier(node) && names.has(node.text) && !declared.has(node) && isValueReference(node)) used = true;
    return !used;
  });
  return used;
}

interface ServerDom {
  loads: boolean;
  /** Server-DOM bindings the build drops because nothing uses them as a value (GitLab #2038). */
  dropped: string[];
}

// A server DOM reached through `require("jsdom")` or `import("jsdom")` supplies the DOM exactly as a
// static import does.
function serverDom(path: string, sf: ts.SourceFile): ServerDom {
  const elides = ELIDES_UNUSED_IMPORTS.test(path);
  const dropped: string[] = [];
  const kept = (bindings: ts.Identifier[]): boolean => {
    if (!elides || bindings.length === 0 || usedAsValue(sf, bindings)) return true;
    dropped.push(...bindings.map((b) => b.text));
    return false;
  };
  const imports = importedFrom(sf, (spec) => SERVER_DOM_PACKAGE.test(spec)).filter(importsAtRuntime);
  // GitLab #2034: `import jsdom = require("jsdom")` loads the package like the call form does.
  const required = sf.statements.filter((s) => requiredBy(s, (spec) => SERVER_DOM_PACKAGE.test(spec)));
  const statically = [...imports.map((decl) => kept(valueBindings(decl))), ...required.map((stmt) => kept([stmt.name]))];
  if (statically.some(Boolean)) return { loads: true, dropped };
  let found = false;
  walk(sf, (node) => {
    if (found) return false;
    if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require"))) {
      const [arg] = node.arguments;
      if (arg !== undefined && ts.isStringLiteralLike(arg) && SERVER_DOM_PACKAGE.test(arg.text)) {
        found = true;
        return false;
      }
    }
    return true;
  });
  return { loads: found, dropped };
}

function isFunctionLike(node: ts.Node): node is FunctionLike {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node);
}

function isJsx(expr: ts.Expression): boolean {
  return ts.isJsxElement(expr) || ts.isJsxSelfClosingElement(expr) || ts.isJsxFragment(expr);
}

// A function RENDERS when it hands JSX back — an arrow's concise body, or a `return` belonging to
// this function rather than to a nested callable.
// GitLab #2003: each sanitizer call in a component asks, so the answer is kept per function node.
const rendersJsxMemo = new WeakMap<ts.Node, boolean>();

function rendersJsx(fn: FunctionLike): boolean {
  let known = rendersJsxMemo.get(fn);
  if (known === undefined) rendersJsxMemo.set(fn, (known = computeRendersJsx(fn)));
  return known;
}

function computeRendersJsx(fn: FunctionLike): boolean {
  if (!fn.body) return false;
  if (!ts.isBlock(fn.body)) return isJsx(fn.body);
  let found = false;
  walk(fn.body, (node) => {
    if (found || isFunctionLike(node)) return false;
    if (ts.isReturnStatement(node) && node.expression && isJsx(node.expression)) {
      found = true;
      return false;
    }
    return true;
  });
  return found;
}

function functionName(fn: FunctionLike): string {
  if ((ts.isFunctionDeclaration(fn) || ts.isMethodDeclaration(fn)) && fn.name) return redactedSourceText(fn.name, fn.getSourceFile(), 80);
  const parent = fn.parent;
  if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
  return "an anonymous component";
}

function enclosingAsyncComponent(node: ts.Node): FunctionLike | undefined {
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) {
    if (isFunctionLike(cur) && cur.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword) && rendersJsx(cur)) return cur;
  }
  return undefined;
}

// GitLab #2003 (269-S1-1): what makes the whole module server-rendered is a fact of the file, so it is
// worked out once and every call site reuses it; only the async-component evidence is per call.
function moduleServerContext(path: string, sf: ts.SourceFile): string | undefined {
  if (leadingDirective(sf) === "use server") return "the module carries the `'use server'` directive";
  if (importedFrom(sf, (spec) => spec === "server-only").length > 0) return "the module imports `server-only`";
  if (SERVER_ROUTE_FILE.test(path)) return "the file is an App Router server module with no `'use client'` directive";
  return undefined;
}

function serverContext(moduleContext: string | undefined, call: ts.CallExpression): string | undefined {
  if (moduleContext !== undefined) return moduleContext;
  const fn = enclosingAsyncComponent(call);
  return fn ? `\`${functionName(fn)}\` is an async component — React has no async Client Components, so it renders on the server` : undefined;
}

function detectFile(path: string, sf: ts.SourceFile): Finding[] {
  if (leadingDirective(sf) === "use client") return [];
  const bindings = domPurifyBindings(sf);
  if (bindings.objects.size === 0 && bindings.calls.size === 0) return [];
  // The documented server recipe supplies the DOM itself; DOMPurify then works exactly as designed.
  const dom = serverDom(path, sf);
  if (dom.loads) return [];
  const droppedNote = dom.dropped.length === 0
    ? ""
    : ` The module imports a server DOM as ${dom.dropped.map((name) => `\`${name}\``).join(", ")}, but never uses that binding as a value, so Next.js's SWC and TypeScript's default emit drop the import and no DOM is loaded; a build that compiles with tsc or esbuild under \`verbatimModuleSyntax\` keeps it, and this check did not read the build configuration.`;

  const findings: Finding[] = [];
  const moduleContext = moduleServerContext(path, sf);
  for (const { call, label } of sanitizerCalls(sf, bindings)) {
    const why = serverContext(moduleContext, call);
    if (!why) continue;
    const location = loc(path, sf, call);
    findings.push(
      mechanicalFinding({
        // Per CALL SITE, not per file: a module may hold both a DOMPurify component and a
        // server-safe sibling, and only the first is a finding.
        id: `XSS-ssr-browser-sanitizer-${location.replace(/[^a-zA-Z0-9]+/g, "-")}`,
        title: `${path} — browser-only sanitizer runs on the server`,
        severity: "High",
        category: "Next.js/web footgun",
        taxonomy: "Browser-only sanitizer in a server-rendered component",
        location,
        evidence: `\`${label}\` — \`dompurify\` is imported here and ${why}. DOMPurify depends on browser DOM APIs it does not have in Node.${droppedNote}`,
        impact: "The sanitizer call reads as protection to reviewers and to every dangerouslySetInnerHTML rule (all of them exclude an import-bound sanitizer wrap), but on the server it throws or returns the input unchanged. The raw HTML renders during SSR — before hydration, and before any client-side guard can run.",
        fix: "Swap `dompurify` for a server-compatible sanitizer (`isomorphic-dompurify` or `sanitize-html`), or construct DOMPurify against a supplied DOM (`createDOMPurify(new JSDOM('').window)`).",
        // A build kept under verbatimModuleSyntax would load the DOM, and that setting was not read.
        precisionTier: dom.dropped.length === 0 ? "high" : "review",
        cwe: ["CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"],
        owasp: ["A03:2021 - Injection"],
      }),
    );
  }
  return findings;
}

const UNREAD_SHOWN = 10;

// GitLab #2003: the shared parse recurses and throws a RangeError on a file nested past what the host
// stack holds. Two things recurse there: TypeScript's parser (per nesting level; a long `?:` chain needs
// no brackets) and, under the shared parse cache, the cache's own tree walk (`readonlySourceFile`), which
// overflows on a tree TypeScript parsed cleanly, a long `1 + 1 + …` concatenation for one. The walks in
// this file are iterative, so neither of those is ours; a file whose shared parse overflows is named in
// one coverage row instead of taking the structural-AST phase down. Other detectors' own walks are
// outside this file (GitLab #2020). A file that never mentions the package holds no such defect, so it
// is not named.
function parseOrUndefined(path: string, text: string): ts.SourceFile | undefined {
  try {
    return parse(path, text);
  } catch (error) {
    if (error instanceof RangeError && /call stack/i.test(error.message)) return undefined;
    throw error;
  }
}

function notAssessedFinding(paths: readonly string[]): Finding {
  const listed = paths.slice(0, UNREAD_SHOWN).map(redactedPath).join(", ") + (paths.length > UNREAD_SHOWN ? `, and ${paths.length - UNREAD_SHOWN} more` : "");
  return {
    id: "M1-SSR-SANITIZER-00",
    title: `Browser-only sanitizer check could not read ${paths.length} deeply nested file${paths.length === 1 ? "" : "s"}`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — browser-only sanitizer check not assessed (file too deeply nested for the shared parse)",
    // Emitted only for files whose shared parse overflowed, so the check did not read them (GitLab#3044).
    coverageClass: "core-not-run",
    location: paths.length === 1 ? redactedPath(paths[0]!) : "(multiple files)",
    status: "Open",
    evidence: `These files import \`dompurify\` but are nested so deeply that Harvey's shared parse of them overflowed the call stack (TypeScript's parser, or the shared parse cache's own tree walk), so the check for a browser-only sanitizer in a server-rendered module did not read them: ${listed}. Provenance: src/scan/ssr-sanitizer.ts, the shared parse of each file that mentions the package. Falsifier: flatten the nesting (generated or minified code is the usual source) or exclude the file from the scan, then rerun; a rerun that reads the file replaces this row with its findings.`,
    impact: "A DOMPurify call in these files that runs where no DOM exists (it throws or hands the input back unchanged) was not looked for, so an absence of findings in them is not assessed, not clean. Every other file in the run was read.",
    fix: "Review these files by hand for a dompurify call in a server-rendered module, or split the generated code into smaller modules and rerun.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

export function detectSsrSanitizerFindings(files: SourceInput[]): Finding[] {
  const findings: Finding[] = [];
  const unread: string[] = [];
  for (const f of files) {
    const sf = parseOrUndefined(f.path, f.text);
    if (sf !== undefined) findings.push(...detectFile(f.path, sf));
    else if (f.text.includes(BROWSER_ONLY_PACKAGE)) unread.push(f.path);
  }
  return unread.length > 0 ? [...findings, notAssessedFinding(unread)] : findings;
}

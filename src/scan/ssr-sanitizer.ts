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

const BROWSER_ONLY_PACKAGE = "dompurify";
// A server DOM package, or one that registers a DOM on the globals (GitLab !260 260-R1-5), after
// which the global `window` the default export and a `createDOMPurify(window)` instance use exists.
const SERVER_DOM_PACKAGE = /^(jsdom|happy-dom|linkedom|@happy-dom\/global-registrator|global-jsdom(\/register)?|jsdom-global(\/register)?)$/;
const SERVER_ROUTE_FILE = /(^|\/)(page|layout|template|route|default|middleware)\.[cm]?[jt]sx?$/;

type FunctionLike = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;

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
  /** `window` or `self` when the module imports or declares a binding of that name (GitLab !260 260-R2-5). */
  shadowedGlobals: Set<string>;
}

const GLOBAL_WINDOW_NAMES = new Set(["window", "self"]);

// A name the module binds itself (an import, a variable or destructured binding, a parameter, a
// function or class) is that binding wherever it is read, not the global of the same name.
function boundGlobalNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const visit = (node: ts.Node) => {
    const name = ts.isImportSpecifier(node) || ts.isImportClause(node) || ts.isNamespaceImport(node) || ts.isVariableDeclaration(node) || ts.isBindingElement(node) || ts.isParameter(node) || ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) ? node.name : undefined;
    if (name !== undefined && ts.isIdentifier(name) && GLOBAL_WINDOW_NAMES.has(name.text)) names.add(name.text);
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return names;
}

function domPurifyBindings(sf: ts.SourceFile): SanitizerBindings {
  const objects = new Set<string>();
  const calls = new Set<string>();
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
  return { objects, calls, shadowedGlobals: boundGlobalNames(sf) };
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
  return factory && builtOnTheGlobals(expr, bindings.shadowedGlobals);
}

// GitLab !260 260-R2-5: a TypeScript cast or a non-null assertion does not change which window it is
// (`createDOMPurify(window as any)`), so it is unwrapped first; and `window` or `self` is the global
// only when the module does not bind that name itself (`import { window } from "./server-dom"`).
function unwrapCast(expr: ts.Expression): ts.Expression {
  if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isTypeAssertionExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isNonNullExpression(expr)) return unwrapCast(expr.expression);
  return expr;
}

function builtOnTheGlobals(call: ts.CallExpression, shadowed: Set<string>): boolean {
  const [first] = call.arguments;
  if (first === undefined) return true;
  const arg = unwrapCast(first);
  if (ts.isIdentifier(arg)) return GLOBAL_WINDOW_NAMES.has(arg.text) && !shadowed.has(arg.text);
  return ts.isPropertyAccessExpression(arg) && arg.name.text === "window" && ts.isIdentifier(arg.expression) && arg.expression.text === "globalThis";
}

// The const names bound to an instance, and the names a `const { sanitize } = DOMPurify` destructure
// binds to the default export's own sanitize (crbnos/carbon's packages/react/src/HTML.tsx writes it
// that way), both read from `const` declarations only.
function constInstances(sf: ts.SourceFile, bindings: SanitizerBindings): { instances: Set<string>; calls: Set<string> } {
  const instances = new Set<string>();
  const calls = new Set<string>();
  const visit = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && node.initializer !== undefined && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const) !== 0) {
      const init = node.initializer;
      if (ts.isIdentifier(node.name) && isFactoryCall(init, bindings)) instances.add(node.name.text);
      const fromObject = (ts.isIdentifier(init) && bindings.objects.has(init.text)) || isFactoryCall(init, bindings);
      if (ts.isObjectBindingPattern(node.name) && fromObject) {
        for (const el of node.name.elements) {
          const key = el.propertyName ?? el.name;
          if (ts.isIdentifier(key) && key.text === "sanitize" && ts.isIdentifier(el.name) && el.dotDotDotToken === undefined) calls.add(el.name.text);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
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
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === "sanitize") {
        const target = callee.expression;
        if (ts.isIdentifier(target) && (bindings.objects.has(target.text) || instances.has(target.text))) hits.push({ call: node, label: `${target.text}.sanitize(…)` });
        else if (isFactoryCall(target, bindings)) hits.push({ call: node, label: `${target.expression.getText(sf)}(…).sanitize(…)` });
      } else if (ts.isIdentifier(callee) && (bindings.calls.has(callee.text) || calls.has(callee.text))) hits.push({ call: node, label: `${callee.text}(…)` });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return hits;
}

// A server DOM reached through `require("jsdom")` or `import("jsdom")` supplies the DOM exactly as a
// static import does.
function loadsServerDom(sf: ts.SourceFile): boolean {
  if (importedFrom(sf, (spec) => SERVER_DOM_PACKAGE.test(spec)).length > 0) return true;
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require"))) {
      const [arg] = node.arguments;
      if (arg !== undefined && ts.isStringLiteralLike(arg) && SERVER_DOM_PACKAGE.test(arg.text)) {
        found = true;
        return;
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

function isFunctionLike(node: ts.Node): node is FunctionLike {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) || ts.isMethodDeclaration(node);
}

function isJsx(expr: ts.Expression): boolean {
  return ts.isJsxElement(expr) || ts.isJsxSelfClosingElement(expr) || ts.isJsxFragment(expr);
}

// A function RENDERS when it hands JSX back — an arrow's concise body, or a `return` belonging to
// this function rather than to a nested callable.
function rendersJsx(fn: FunctionLike): boolean {
  if (!fn.body) return false;
  if (!ts.isBlock(fn.body)) return isJsx(fn.body);
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (isFunctionLike(node)) return;
    if (ts.isReturnStatement(node) && node.expression && isJsx(node.expression)) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(fn.body);
  return found;
}

function functionName(fn: FunctionLike): string {
  if ((ts.isFunctionDeclaration(fn) || ts.isMethodDeclaration(fn)) && fn.name) return fn.name.getText();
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

function serverContext(path: string, sf: ts.SourceFile, call: ts.CallExpression): string | undefined {
  if (leadingDirective(sf) === "use server") return "the module carries the `'use server'` directive";
  if (importedFrom(sf, (spec) => spec === "server-only").length > 0) return "the module imports `server-only`";
  if (SERVER_ROUTE_FILE.test(path)) return "the file is an App Router server module with no `'use client'` directive";
  const fn = enclosingAsyncComponent(call);
  return fn ? `\`${functionName(fn)}\` is an async component — React has no async Client Components, so it renders on the server` : undefined;
}

function detectFile(path: string, sf: ts.SourceFile): Finding[] {
  if (leadingDirective(sf) === "use client") return [];
  const bindings = domPurifyBindings(sf);
  if (bindings.objects.size === 0 && bindings.calls.size === 0) return [];
  // The documented server recipe supplies the DOM itself; DOMPurify then works exactly as designed.
  if (loadsServerDom(sf)) return [];

  const findings: Finding[] = [];
  for (const { call, label } of sanitizerCalls(sf, bindings)) {
    const why = serverContext(path, sf, call);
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
        evidence: `\`${label}\` — \`dompurify\` is imported here and ${why}. DOMPurify depends on browser DOM APIs it does not have in Node.`,
        impact: "The sanitizer call reads as protection to reviewers and to every dangerouslySetInnerHTML rule (all of them exclude an import-bound sanitizer wrap), but on the server it throws or returns the input unchanged. The raw HTML renders during SSR — before hydration, and before any client-side guard can run.",
        fix: "Swap `dompurify` for a server-compatible sanitizer (`isomorphic-dompurify` or `sanitize-html`), or construct DOMPurify against a supplied DOM (`createDOMPurify(new JSDOM('').window)`).",
        precisionTier: "high",
        cwe: ["CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"],
        owasp: ["A03:2021 - Injection"],
      }),
    );
  }
  return findings;
}

export function detectSsrSanitizerFindings(files: SourceInput[]): Finding[] {
  return files.flatMap((f) => detectFile(f.path, parse(f.path, f.text)));
}

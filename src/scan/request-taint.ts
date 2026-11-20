// Same-function request tracing, shared by client-supplied-tenant.ts (#1194), which reports a tenant
// predicate fed from the request, and prisma-tenant-scope.ts, whose post-fetch owner check must not
// clear on a compared value that is request data (GitLab #2005). Moved here unchanged from
// client-supplied-tenant.ts so both detectors ask one question; the only change is the label a
// source prints, which no longer carries string-literal keys (GitLab #2006, ./evidence-label.ts).
//
// A value is request data when it originates in a recognised REQUEST source (below) and reaches the
// expression through same-function `const`/`let` bindings only: no cross-function or cross-file
// dataflow, so an unseen helper is never assumed to be tainted. Identity that middleware sets on the
// request (`req.user`, `req.auth`, `req.session`) and tRPC `input` are not sources.

import ts from "typescript";
import { EVIDENCE_PLACEHOLDER, accessChainLabel } from "./evidence-label.js";

// The request object, by conventional name. Node/Express and the Next.js Request/NextRequest
// handler signatures all bind it to one of these.
const REQUEST_OBJECT = /^(req|request|nextreq|nextrequest)$/i;

// Its attacker-controlled bags. `headers` and `cookies` are included on #984's precedent (it added
// them as taint sources to the semgrep rules for exactly this reason) — a tenant id read from a
// header or an unsigned cookie is client-supplied in the sense the sheet means.
const REQUEST_BAG = /^(body|query|params|cookies|headers|searchparams|nexturl)$/i;

// `await req.json()` / `req.formData()` / `req.text()` — the Web-Request way to reach the body.
const REQUEST_PARSER = /^(json|formdata|text)$/i;

// Receivers whose `.get(...)` returns a caller-supplied string: `searchParams.get("org")`,
// `formData.get("tenant")`, `url.searchParams.get(...)`, `req.headers.get(...)`.
const GETTER_RECEIVER = /^(searchparams|formdata|querystring|headers|cookies)$/i;

// Strip the wrappers that carry a value through unchanged. `??`/`||` take the LEFT side because
// `searchParams.get("org") ?? ""` is still the caller's value whenever the caller supplies one.
function unwrap(node: ts.Expression): ts.Expression {
  if (ts.isParenthesizedExpression(node) || ts.isAwaitExpression(node) || ts.isNonNullExpression(node)) {
    return unwrap(node.expression);
  }
  if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node)) return unwrap(node.expression);
  if (
    ts.isBinaryExpression(node) &&
    (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || node.operatorToken.kind === ts.SyntaxKind.BarBarToken)
  ) {
    return unwrap(node.left);
  }
  // String(x) / Number(x) / x.trim() etc. re-type the value; they do not authenticate it.
  if (ts.isCallExpression(node)) {
    if (ts.isIdentifier(node.expression) && /^(string|number|parseint|parsefloat)$/i.test(node.expression.text) && node.arguments[0]) {
      return unwrap(node.arguments[0]);
    }
    if (ts.isPropertyAccessExpression(node.expression) && /^(trim|tolowercase|touppercase|tostring)$/i.test(node.expression.name.text)) {
      return unwrap(node.expression.expression);
    }
  }
  return node;
}

function isRequestObject(node: ts.Expression): node is ts.Identifier {
  return ts.isIdentifier(node) && REQUEST_OBJECT.test(node.text);
}

// `searchParams` / `formData` / `req.headers` / `url.searchParams` — the receivers whose `.get()`
// hands back a caller-supplied string.
function isGetterReceiver(node: ts.Expression): boolean {
  const n = unwrap(node);
  if (ts.isIdentifier(n)) return GETTER_RECEIVER.test(n.text);
  if (ts.isPropertyAccessExpression(n)) return GETTER_RECEIVER.test(n.name.text);
  return false;
}

// The dotted names of a property/element-access chain, outermost last, or undefined if the chain
// does not bottom out in an identifier. These names DECIDE (a string element key is read as the
// member it names, so `req["body"]` is the body); the printed form is accessChainLabel's.
function accessChain(node: ts.Expression): string[] | undefined {
  const names: string[] = [];
  let current: ts.Expression = node;
  for (;;) {
    if (ts.isPropertyAccessExpression(current)) {
      names.unshift(current.name.text);
      current = current.expression;
    } else if (ts.isElementAccessExpression(current)) {
      names.unshift(ts.isStringLiteralLike(current.argumentExpression) ? current.argumentExpression.text : "[…]");
      current = current.expression;
    } else if (ts.isIdentifier(current)) {
      names.unshift(current.text);
      return names;
    } else {
      return undefined;
    }
  }
}

// A recognised request source, described in the deliverable's words (./evidence-label.ts: no
// literal key is printed), or undefined.
function requestSource(expr: ts.Expression): string | undefined {
  const e = unwrap(expr);

  if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
    const method = e.expression.name.text;
    const receiver = unwrap(e.expression.expression);
    if (REQUEST_PARSER.test(method) && isRequestObject(receiver)) return `${receiver.text}.${method}()`;
    if (method === "get" && isGetterReceiver(receiver)) {
      const label = accessChainLabel(receiver);
      return `${label ? label.join(".") : "searchParams"}.get(${EVIDENCE_PLACEHOLDER})`;
    }
    return undefined;
  }

  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
    const chain = accessChain(e);
    const [root, bag] = chain ?? [];
    if (!chain || root === undefined || bag === undefined) return undefined;
    const label = () => (accessChainLabel(e) ?? [EVIDENCE_PLACEHOLDER]).join(".");
    // `req.body.tenantId` — the request object then one of its bags.
    if (REQUEST_OBJECT.test(root) && REQUEST_BAG.test(bag)) return label();
    // A bare `searchParams`/`params` binding destructured out of the handler signature.
    if (GETTER_RECEIVER.test(root)) return label();
    return undefined;
  }

  return undefined;
}

// Same-function taint: which local bindings hold a request-derived value, and which source each
// traces back to. Two passes so `const body = await req.json()` followed by
// `const tenant = body.tenantId` resolves regardless of declaration order within the function.
function taintedBindings(fn: ts.Node): Map<string, string> {
  const tainted = new Map<string, string>();

  const sourceOf = (expr: ts.Expression): string | undefined => {
    const direct = requestSource(expr);
    if (direct) return direct;
    const root = accessChain(unwrap(expr))?.[0];
    return root === undefined ? undefined : tainted.get(root);
  };

  const bind = (name: ts.BindingName, source: string) => {
    if (ts.isIdentifier(name)) {
      tainted.set(name.text, source);
    } else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
      for (const el of name.elements) if (ts.isBindingElement(el)) bind(el.name, source);
    }
  };

  for (let pass = 0; pass < 2; pass++) {
    const visit = (n: ts.Node) => {
      if (ts.isVariableDeclaration(n) && n.initializer) {
        const source = sourceOf(n.initializer);
        if (source) bind(n.name, source);
      }
      ts.forEachChild(n, visit);
    };
    visit(fn);
  }
  return tainted;
}

// Is this expression the request value, directly or through a tainted local?
export function taintOf(expr: ts.Expression, tainted: ReadonlyMap<string, string>): string | undefined {
  const direct = requestSource(expr);
  if (direct) return direct;
  const root = accessChain(unwrap(expr))?.[0];
  return root === undefined ? undefined : tainted.get(root);
}

function isFunctionLike(n: ts.Node): boolean {
  return (
    ts.isFunctionDeclaration(n) ||
    ts.isFunctionExpression(n) ||
    ts.isArrowFunction(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isConstructorDeclaration(n)
  );
}

// The request-tainted bindings visible at a node of `sf`. Taint never crosses a function boundary
// downward from a sibling: for each node, the scope chain is its own enclosing functions, outermost
// first. Bindings merge along that chain (an arrow callback sees its handler's
// `const body = await req.json()`), while a request read in some UNRELATED function of the same file
// contributes nothing. One map per function, built once per file.
export function requestTaintIn(sf: ts.SourceFile): (node: ts.Node) => ReadonlyMap<string, string> {
  const bindingsFor = new Map<ts.Node, Map<string, string>>();
  return (node) => {
    const chain: ts.Node[] = [];
    for (let n: ts.Node | undefined = node; n; n = n.parent) if (isFunctionLike(n)) chain.unshift(n);
    if (chain.length === 0) chain.push(sf);
    const merged = new Map<string, string>();
    for (const scope of chain) {
      let own = bindingsFor.get(scope);
      if (!own) {
        own = taintedBindings(scope);
        bindingsFor.set(scope, own);
      }
      for (const [k, v] of own) merged.set(k, v);
    }
    return merged;
  };
}

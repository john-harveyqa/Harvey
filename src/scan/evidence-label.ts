// GitLab #2006 / #1973: the one placeholder an M1 evidence label prints in place of source text it
// does not spell out. A label built from syntax may print identifier names and fixed vocabulary
// only: never a string literal, a template, a comment or any other text copied from the target's
// source, because report evidence reaches the client deliverable without passing the redaction
// that scanned lines get (a planted `req.headers["x-sk_live_…"]` key was printed verbatim).
//
// Truncation policy: none. Every part of a label is an identifier or this placeholder, so its
// length is bounded by the access chain it names, and a truncated label could merge two different
// chains into one string.
import ts from "typescript";
import { redactSecrets } from "../secret-redact.js";

export const EVIDENCE_PLACEHOLDER = "[…]";

// A literal token whose text the target wrote: never printed (GitLab #2063).
function isWrittenText(node: ts.Node): boolean {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node)
    || ts.isTemplateTail(node) || ts.isRegularExpressionLiteral(node) || ts.isJsxText(node);
}

// GitLab #1959: a string literal the caller names (a cookie or header name, say) prints as written only
// when it is a plain name the shared credential patterns leave alone; any other literal, a
// `sk_live_…` key spelled where a name goes included, prints as the placeholder.
const PLAIN_NAME = /^[\w.:@/-]{1,64}$/;
function printsAsName(node: ts.Node, sf: ts.SourceFile, names: ReadonlySet<ts.Node>): boolean {
  if (!names.has(node) || !ts.isStringLiteralLike(node)) return false;
  return PLAIN_NAME.test(node.text) && redactSecrets(node.getText(sf)) === node.getText(sf);
}

// The tokens of `root` that start inside [from, to), rebuilt by the rule redactedSourceText states.
function redactedTokens(root: ts.Node, sf: ts.SourceFile, max: number, from: number, to: number, names: ReadonlySet<ts.Node>): string {
  let out = "";
  const stack: ts.Node[] = [root];
  for (let current = stack.pop(); current !== undefined && out.length <= max; current = stack.pop()) {
    if (current.kind >= ts.SyntaxKind.FirstJSDocNode && current.kind <= ts.SyntaxKind.LastJSDocNode) continue;
    if (current.end <= from || current.pos >= to) continue;
    const written = isWrittenText(current);
    const children = written ? [] : current.getChildren(sf);
    if (children.length > 0) {
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
      continue;
    }
    const start = current.getStart(sf);
    if (start < from || start >= to) continue;
    const text = written && !printsAsName(current, sf, names) ? EVIDENCE_PLACEHOLDER : current.getText(sf);
    if (text.length === 0) continue;
    if (out.length > 0 && start > current.pos) out += " ";
    out += text;
  }
  return out.length > max ? `${out.slice(0, max)}…` : out;
}

// GitLab #2063: the shared step for evidence that quotes an expression's source text (a call, a key
// expression, an initializer). The text is rebuilt from the node's tokens: identifiers, keywords,
// punctuation and numbers print as written; every string, template part, regular expression and JSX
// text prints as the placeholder; comments are trivia, not tokens, so they never print. Whitespace
// between tokens collapses to one space. Truncated at `max` characters with an ellipsis. The secret is
// hidden before the cut, so a cut never leaves part of one. `names` lists string literals that name
// what the finding is about; each prints as written when it is a plain name (printsAsName).
export function redactedSourceText(node: ts.Node, sf: ts.SourceFile, max: number, names: ReadonlySet<ts.Node> = new Set()): string {
  return redactedTokens(node, sf, max, node.getStart(sf), node.end, names);
}

// The string literals under `root`, for a quote whose literals are what the finding is about (a
// hand-rolled content-type table, a cache key): each still prints only when printsAsName allows it.
export function stringLiteralsIn(root: ts.Node): Set<ts.Node> {
  const found = new Set<ts.Node>();
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) found.add(node);
    ts.forEachChild(node, visit);
  };
  visit(root);
  return found;
}

// GitLab #1959: the same step for one source line (0-based), for evidence that quotes a line rather
// than a node: the tokens that start on that line, by the same rule.
export function redactedSourceLine(sf: ts.SourceFile, line: number, max: number): string {
  const starts = sf.getLineStarts();
  if (line < 0 || line >= starts.length) return "";
  return redactedTokens(sf, sf, max, starts[line]!, line + 1 < starts.length ? starts[line + 1]! : sf.end, new Set());
}

// The printable names of a property/element-access chain rooted at an identifier, outermost last,
// or undefined when the chain does not bottom out in one. Every element key, literal or computed,
// prints as the placeholder; property names and the root identifier print as written.
export function accessChainLabel(node: ts.Expression): string[] | undefined {
  const names: string[] = [];
  let current: ts.Expression = node;
  for (;;) {
    if (ts.isPropertyAccessExpression(current)) {
      names.unshift(current.name.text);
      current = current.expression;
    } else if (ts.isElementAccessExpression(current)) {
      names.unshift(EVIDENCE_PLACEHOLDER);
      current = current.expression;
    } else if (ts.isIdentifier(current)) {
      names.unshift(current.text);
      return names;
    } else {
      return undefined;
    }
  }
}

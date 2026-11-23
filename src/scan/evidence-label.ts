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

export const EVIDENCE_PLACEHOLDER = "[…]";

// A literal token whose text the target wrote: never printed (GitLab #2063).
function isWrittenText(node: ts.Node): boolean {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node)
    || ts.isTemplateTail(node) || ts.isRegularExpressionLiteral(node) || ts.isJsxText(node);
}

// GitLab #2063: the shared step for evidence that quotes an expression's source text (a call, a key
// expression, an initializer). The text is rebuilt from the node's tokens: identifiers, keywords,
// punctuation and numbers print as written; every string, template part, regular expression and JSX
// text prints as the placeholder; comments are trivia, not tokens, so they never print. Whitespace
// between tokens collapses to one space. Truncated at `max` characters with an ellipsis.
export function redactedSourceText(node: ts.Node, sf: ts.SourceFile, max: number): string {
  let out = "";
  const stack: ts.Node[] = [node];
  for (let current = stack.pop(); current !== undefined && out.length <= max; current = stack.pop()) {
    if (current.kind >= ts.SyntaxKind.FirstJSDocNode && current.kind <= ts.SyntaxKind.LastJSDocNode) continue;
    const children = isWrittenText(current) ? [] : current.getChildren(sf);
    if (children.length > 0) {
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
      continue;
    }
    const text = isWrittenText(current) ? EVIDENCE_PLACEHOLDER : current.getText(sf);
    if (text.length === 0) continue;
    if (out.length > 0 && current.getStart(sf) > current.pos) out += " ";
    out += text;
  }
  return out.length > max ? `${out.slice(0, max)}…` : out;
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

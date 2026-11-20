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

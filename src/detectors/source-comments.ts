// The one way to read the comments of a JavaScript/TypeScript source file (GitLab #2162).
//
// A bare `ts.createScanner` does not know where a regular expression, a template continuation or JSX
// text starts, so a quote or backtick in one opened a "string" that swallowed every comment after it.
// The parser does know, so this asks it for the spans of every literal and reads comments from the
// text outside them: a `//` or `/*` there always starts a comment.
//
// A file with syntax errors does not throw. An unterminated literal, or the text of a JSX element that
// is never closed, is read as code so that it does not swallow the comments after it, and the parser
// drops some tokens while recovering. A `//` or `/*` inside any of those is then read as a comment, so
// a broken file can report a comment it does not hold.
import ts from "typescript";

export interface SourceComment {
  pos: number; // offset of the opening `//` or `/*`
  end: number;
  text: string;
  single: boolean; // `//` line comment rather than `/* */` block
}

const LITERALS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.StringLiteral,
  ts.SyntaxKind.NoSubstitutionTemplateLiteral,
  ts.SyntaxKind.TemplateHead,
  ts.SyntaxKind.TemplateMiddle,
  ts.SyntaxKind.TemplateTail,
  ts.SyntaxKind.RegularExpressionLiteral,
  ts.SyntaxKind.JsxText,
]);

const COMMENT_OPEN = /\/[/*]/g;
const LINE_END = /[\n\r\u2028\u2029]/g;

// The parser runs an unterminated literal, or unclosed JSX text, on to the end of the line or file.
function runsAway(node: ts.Node): boolean {
  if (node.kind !== ts.SyntaxKind.JsxText) return (node as ts.LiteralLikeNode).isUnterminated === true;
  const { parent } = node;
  const closing = ts.isJsxElement(parent) ? parent.closingElement : ts.isJsxFragment(parent) ? parent.closingFragment : undefined;
  return closing !== undefined && closing.pos === closing.end;
}

function literalSpans(sf: ts.SourceFile): [number, number][] {
  const spans: [number, number][] = [];
  const pending: ts.Node[] = [sf];
  const push = (child: ts.Node): void => void pending.push(child);
  while (pending.length > 0) {
    const node = pending.pop()!;
    // JSX text owns its leading whitespace and anything that looks like a comment in it.
    if (LITERALS.has(node.kind) && !runsAway(node)) spans.push([node.kind === ts.SyntaxKind.JsxText ? node.pos : node.getStart(sf), node.end]);
    ts.forEachChild(node, push);
  }
  return spans.sort((a, b) => a[0] - b[0]);
}

const cache = new WeakMap<ts.SourceFile, readonly SourceComment[]>();

/** Every comment of `sf`, in source order. A shebang line is not a comment. */
export function sourceComments(sf: ts.SourceFile): readonly SourceComment[] {
  const known = cache.get(sf);
  if (known) return known;
  const { text } = sf;
  const spans = literalSpans(sf);
  const out: SourceComment[] = [];
  let next = 0;
  COMMENT_OPEN.lastIndex = 0;
  for (let open = COMMENT_OPEN.exec(text); open; open = COMMENT_OPEN.exec(text)) {
    const pos = open.index;
    while (next < spans.length && spans[next]![1] <= pos) next++;
    const span = spans[next];
    if (span && span[0] <= pos) {
      COMMENT_OPEN.lastIndex = span[1];
      continue;
    }
    const single = open[0] === "//";
    let end: number;
    if (single) {
      LINE_END.lastIndex = pos;
      end = LINE_END.exec(text)?.index ?? text.length;
    } else {
      const close = text.indexOf("*/", pos + 2);
      end = close < 0 ? text.length : close + 2;
    }
    out.push({ pos, end, text: text.slice(pos, end), single });
    COMMENT_OPEN.lastIndex = end;
  }
  cache.set(sf, out);
  return out;
}

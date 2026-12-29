// The one way to read the comments of a JavaScript/TypeScript source file (GitLab #2162).
//
// A bare `ts.createScanner` does not know where a regular expression, a template continuation or JSX
// text starts, so a quote or backtick in one opened a "string" that swallowed every comment after it.
// The parser does know, so for a file it reads without a syntax error this takes the spans of every
// literal from the tree and reads comments from the text outside them: a `//` or `/*` there always
// starts a comment.
//
// A file the parser reports an error in is NOT read that way. While recovering it runs JSX text or a
// template to the end of the file and builds no node for strings there, so a search of the text would
// read a URL in a string as a comment (and quote it in evidence), or a `/*` in one as a comment that
// swallows the rest. Such a file is read by the bare scanner, exactly as before #2162, with what that
// reader misses. A `.js`-family file is parsed as TSX, where a Flow generic arrow is an error, so it
// is first tried without JSX, unless that reading takes a closing tag for a regular expression.
import ts from "typescript";

interface SourceComment {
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
const JS_FAMILY = /\.(?:js|jsx|mjs|cjs)$/i;

// `parseDiagnostics` is set by the parser and is not in TypeScript's public type.
const parsesCleanly = (sf: ts.SourceFile): boolean => (sf as ts.SourceFile & { parseDiagnostics: readonly unknown[] }).parseDiagnostics.length === 0;

function cleanTree(sf: ts.SourceFile): ts.SourceFile | undefined {
  if (parsesCleanly(sf)) return sf;
  if (!JS_FAMILY.test(sf.fileName)) return undefined;
  try {
    const plain = ts.createSourceFile(sf.fileName, sf.text, ts.ScriptTarget.Latest, /* setParentNodes */ true, ts.ScriptKind.TS);
    return parsesCleanly(plain) && !literals(plain).some((node) => mayBeClosingTag(node, sf.text)) ? plain : undefined;
  } catch (error) {
    // Text the TSX parse held as JSX text can nest past the parser's stack as code.
    if (!(error instanceof RangeError)) throw error;
    // A parse that throws leaves parser state behind; a complete parse clears it.
    ts.createSourceFile("reset.ts", "", ts.ScriptTarget.Latest);
    return undefined;
  }
}

// Without JSX the `/` of a closing tag can open a regular expression with no diagnostic, which moves
// where the strings and comments after it start. JSX allows space and comments before that `/`, so this
// looks at the previous token, which ends where the node's full start is: `<`, or a `>` that is not an arrow's.
// The text is passed in: `node.getSourceFile()` climbs every parent, which is quadratic over a long sum.
function mayBeClosingTag(node: ts.Node, text: string): boolean {
  if (node.kind !== ts.SyntaxKind.RegularExpressionLiteral) return false;
  return text[node.pos - 1] === "<" || (text[node.pos - 1] === ">" && text[node.pos - 2] !== "=");
}

function literals(sf: ts.SourceFile): ts.Node[] {
  const found: ts.Node[] = [];
  const pending: ts.Node[] = [sf];
  const push = (child: ts.Node): void => void pending.push(child);
  while (pending.length > 0) {
    const node = pending.pop()!;
    if (LITERALS.has(node.kind)) found.push(node);
    ts.forEachChild(node, push);
  }
  return found;
}

function parsedSpans(sf: ts.SourceFile): [number, number][] {
  const { text } = sf;
  // JSX text owns its leading whitespace and anything that looks like a comment in it.
  const spans = literals(sf).map((node): [number, number] => [node.kind === ts.SyntaxKind.JsxText ? node.pos : node.getStart(sf), node.end]).sort((a, b) => a[0] - b[0]);
  const out: [number, number][] = [];
  let next = 0;
  COMMENT_OPEN.lastIndex = ts.getShebang(text)?.length ?? 0;
  for (let open = COMMENT_OPEN.exec(text); open; open = COMMENT_OPEN.exec(text)) {
    const pos = open.index;
    while (next < spans.length && spans[next]![1] <= pos) next++;
    const literal = spans[next];
    if (literal && literal[0] <= pos) {
      COMMENT_OPEN.lastIndex = literal[1];
      continue;
    }
    let end: number;
    if (open[0] === "//") {
      LINE_END.lastIndex = pos;
      end = LINE_END.exec(text)?.index ?? text.length;
    } else {
      const close = text.indexOf("*/", pos + 2);
      end = close < 0 ? text.length : close + 2;
    }
    out.push([pos, end]);
    COMMENT_OPEN.lastIndex = end;
  }
  return out;
}

function scannerSpans(text: string, variant: ts.LanguageVariant, from: number, to: number): [number, number][] {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, /* skipTrivia */ false, variant, text);
  scanner.setText(text, from, to - from);
  const spans: [number, number][] = [];
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    if (kind === ts.SyntaxKind.SingleLineCommentTrivia || kind === ts.SyntaxKind.MultiLineCommentTrivia) spans.push([scanner.getTokenStart(), scanner.getTokenEnd()]);
  }
  return spans;
}

// `null` records a file with no clean tree.
const cache = new WeakMap<ts.SourceFile, [number, number][] | null>();

function firstAtOrAfter(spans: readonly [number, number][], pos: number): number {
  let first = 0;
  for (let past = spans.length; first < past;) {
    const middle = (first + past) >> 1;
    if (spans[middle]![0] < pos) first = middle + 1;
    else past = middle;
  }
  return first;
}

function cleanSpans(sf: ts.SourceFile): [number, number][] | null {
  let parsed = cache.get(sf);
  if (parsed === undefined) {
    const tree = cleanTree(sf);
    parsed = tree ? parsedSpans(tree) : null;
    cache.set(sf, parsed);
  }
  return parsed;
}

/** Whether `sourceComments` reads `sf` from its parse tree, rather than with the bare scanner. */
export const hasCleanTree = (sf: ts.SourceFile): boolean => cleanSpans(sf) !== null;

/**
 * The comments of `sf` that start in [from, to), in source order. A shebang line is not a comment.
 *
 * A file with a clean parse: every `//` and `/*` outside a literal. Otherwise: what a bare scanner of
 * the given language variant reads in [from, to), which is what the caller read before GitLab #2162.
 */
export function sourceComments(sf: ts.SourceFile, from = 0, to: number = sf.text.length, variant: ts.LanguageVariant = ts.LanguageVariant.Standard): readonly SourceComment[] {
  const { text } = sf;
  const parsed = cleanSpans(sf);
  const spans = parsed ? parsed.slice(firstAtOrAfter(parsed, from), firstAtOrAfter(parsed, to)) : scannerSpans(text, variant, from, to);
  const out: SourceComment[] = [];
  for (const [pos, end] of spans) out.push({ pos, end, text: text.slice(pos, end), single: text[pos + 1] === "/" });
  return out;
}

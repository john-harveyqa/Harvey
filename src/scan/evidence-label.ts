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

// GitLab #1959: a string literal the caller names (a cookie or header name, a fetch path, a table)
// may print as written. It prints only when its source text is exactly a quote, the plain name and the
// same quote (no escape or line continuation, 475-S1-2), and the name is a plain name the shared
// credential patterns leave alone. Any other literal, a `sk_live_…` key in a name position included,
// prints as the placeholder. A key with no recognisable shape that matches PLAIN_NAME in a name
// position still prints; outside the `names` set every literal is the placeholder.
const PLAIN_NAME = /^[\w.:@/-]{1,64}$/;
function plainName(node: ts.Node, sf: ts.SourceFile, names: ReadonlySet<ts.Node>): string | undefined {
  if (!names.has(node) || !ts.isStringLiteralLike(node)) return undefined;
  const raw = node.getText(sf);
  const quote = raw[0];
  if ((quote !== '"' && quote !== "'" && quote !== "`") || raw !== `${quote}${node.text}${quote}`) return undefined;
  return PLAIN_NAME.test(node.text) && redactSecrets(raw) === raw && redactSecrets(node.text) === node.text ? raw : undefined;
}

interface Token { text: string; spaced: boolean; written: boolean; name?: string }

const render = (tokens: readonly Token[], withNames: boolean): string =>
  tokens.map((t, i) => `${i > 0 && t.spaced ? " " : ""}${t.written ? (withNames && t.name !== undefined ? t.name : EVIDENCE_PLACEHOLDER) : t.text}`).join("");

// The tokens of `root` that start inside [from, to), rebuilt by the rule redactedSourceText states.
// Names are placed last and checked again as they print: a run of names joined by `+` is read by the
// shared credential patterns as one string ("sk_live_" + "…"), and the whole rebuilt quote is read
// once more; when either pass would hide anything, the literals it covers print as the placeholder.
function redactedTokens(root: ts.Node, sf: ts.SourceFile, max: number, from: number, to: number, names: ReadonlySet<ts.Node>): string {
  const tokens: Token[] = [];
  let length = 0;
  const stack: ts.Node[] = [root];
  for (let current = stack.pop(); current !== undefined && length <= max; current = stack.pop()) {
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
    const text = written ? EVIDENCE_PLACEHOLDER : current.getText(sf);
    if (text.length === 0) continue;
    const spaced = tokens.length > 0 && start > current.pos;
    tokens.push({ text, spaced, written, name: written ? plainName(current, sf, names) : undefined });
    length += text.length + (spaced ? 1 : 0);
  }
  // A run of names that only `+` separates is one string to the reader.
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i]!.name === undefined) continue;
    const run = [i];
    for (let j = i + 1; j + 1 < tokens.length && tokens[j]!.text === "+" && !tokens[j]!.written && tokens[j + 1]!.name !== undefined; j += 2) run.push(j + 1);
    const joined = run.map((k) => tokens[k]!.name!.slice(1, -1)).join("");
    if (run.length > 1 && redactSecrets(joined) !== joined) for (const k of run) tokens[k]!.name = undefined;
    i = run[run.length - 1]!;
  }
  let out = render(tokens, false);
  if (tokens.some((t) => t.name !== undefined)) {
    const named = render(tokens, true);
    if (redactSecrets(named) === named) out = named;
  }
  return out.length > max ? `${out.slice(0, max)}…` : out;
}

// GitLab #2063: the shared step for evidence that quotes an expression's source text (a call, a key
// expression, an initializer). The text is rebuilt from the node's tokens: identifiers, keywords,
// punctuation and numbers print as written; every string, template part, regular expression and JSX
// text prints as the placeholder; comments are trivia, not tokens, so they never print. Whitespace
// between tokens collapses to one space. Truncated at `max` characters with an ellipsis. The secret is
// hidden before the cut, so a cut never leaves part of one. `names` lists the string literals that
// name what the finding is about; each prints as written only by the rule in plainName.
export function redactedSourceText(node: ts.Node, sf: ts.SourceFile, max: number, names: ReadonlySet<ts.Node> = new Set()): string {
  return redactedTokens(node, sf, max, node.getStart(sf), node.end, names);
}

// The nodes among `candidates` that are themselves string literals (seen through parentheses): the
// `names` set for a quote whose own operand or element is the name (GitLab #1959, 475-S1-1). Never
// the literals nested inside a call, loop, attribute or element.
export function ownLiterals(...candidates: readonly (ts.Node | undefined)[]): Set<ts.Node> {
  const found = new Set<ts.Node>();
  for (let node of candidates) {
    while (node && ts.isParenthesizedExpression(node)) node = node.expression;
    if (node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))) found.add(node);
  }
  return found;
}

// GitLab #1959: the same step for one source line (0-based), for evidence that quotes a line rather
// than a node: the tokens that start on that line, by the same rule.
export function redactedSourceLine(sf: ts.SourceFile, line: number, max: number): string {
  const starts = sf.getLineStarts();
  if (line < 0 || line >= starts.length) return "";
  return redactedTokens(sf, sf, max, starts[line]!, line + 1 < starts.length ? starts[line + 1]! : sf.end, new Set());
}

// The shared step for a target file's path named in a coverage row: a folder or file name shaped
// like a credential is masked.
export function redactedPath(path: string): string {
  return redactSecrets(path);
}

// GitLab #3845: the shared step for SQL a finding quotes whole, which has no syntax tree here. Only the shared
// credential patterns are hidden, so the statements and role names a reviewer has to judge print as written.
export function redactedSqlText(sql: string): string {
  return redactSecrets(sql);
}

const MARKER = "[REDACTED]";

// Which characters of `text` its redaction certainly shows (1), or undefined when the shown pieces have no place in it.
// A piece that could lie in more than one place shows only the characters every placement covers. The redaction may write
// an http query's `#` as `?`, so both read as one.
function certainlyShown(text: string, redacted: string): Uint8Array | undefined {
  const plain = text.replaceAll("#", "?");
  const pieces = redacted.replaceAll("#", "?").split(MARKER);
  const last = pieces.length - 1;
  const shown = new Uint8Array(text.length);
  if (last === 0) return plain === pieces[0] ? shown.fill(1) : undefined;
  if (!plain.startsWith(pieces[0]!) || !plain.endsWith(pieces[last]!)) return undefined;
  const tail = plain.length - pieces[last]!.length;
  const left = [0];
  let at = pieces[0]!.length;
  for (let i = 1; i < last; i++) {
    const from = plain.indexOf(pieces[i]!, at);
    if (from < 0) return undefined;
    left.push(from);
    at = from + pieces[i]!.length;
  }
  if (at > tail) return undefined;
  shown.fill(1, 0, pieces[0]!.length);
  shown.fill(1, tail);
  // The forward search placed every piece before `tail`, so the backward one finds each too.
  for (let i = last - 1, end = tail; i >= 1; i--) {
    const right = plain.lastIndexOf(pieces[i]!, end - pieces[i]!.length);
    const leftEnd = left[i]! + pieces[i]!.length;
    if (right < leftEnd) shown.fill(1, right, leftEnd);
    end = right;
  }
  return shown;
}

// GitLab #3853: the shared step for SQL whose line comments are blanked before it prints. `blanked` is `source` with
// spaces in place of what was taken out, position for position. A key's BEGIN line or a connection string can hold the
// dashes that start a comment, so the credentials are read on the text as written; they are read on the blanked text too,
// because a comment can stand between a label and its value. What either reading hides is hidden, and what was blanked
// stays blank. A reading with no placement in its text withholds all of it.
export function redactedSqlBlanked(source: string, blanked: string): string {
  const asWritten = redactSecrets(source);
  if (source === blanked || asWritten === source) return redactedSqlText(blanked.trim());
  const first = certainlyShown(source, asWritten);
  const second = certainlyShown(blanked, redactSecrets(blanked));
  if (source.length !== blanked.length || !first || !second) return MARKER;
  let out = "";
  for (let i = 0; i < source.length;) {
    const from = i;
    while (i < source.length && !(first[i] && second[i])) i++;
    const hidden = blanked.slice(from, i);
    out += hidden.trim() === "" ? hidden : MARKER;
    if (i < source.length) out += blanked[i++]!;
  }
  return out.trim();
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

// GitLab #3147: the lines a reported credential's value occupies, read from the source text. A secret scanner names the
// first line of a value that goes on over later lines (or one line inside it), so a mask built from its line alone lets the
// rest of the value print in an excerpt. credentialValueLines returns the other lines, and src/scan/source-excerpt.ts
// withholds them. It returns line numbers only, never text.
//
// JavaScript and TypeScript are read by the TypeScript parser and YAML by the `yaml` lexer (no recursion, no key
// comparison). Every other format is read by one lexical pass that knows quotes, heredocs, line continuations and joined
// strings; formats that are not a programming language also continue a value by indentation. Where the end of the value is
// not established the lines stay withheld, to the end of the file if need be.

import ts from "typescript";
import { Lexer } from "yaml";

const SCRIPT = /\.[cm]?[jt]sx?$/i;
const YAML = /\.ya?ml(?:\.[\w-]+)?$/i;
// Programming languages and brace formats: indentation there is layout, not a value going on.
const CODE = /\.(?:py|rb|go|java|kts?|php|cs|c|cc|cpp|h|hpp|rs|swift|scala|sh|bash|zsh|ps1|lua|pl|dart|exs?|sql|tf|tfvars|hcl|vue|svelte|astro|css|scss|gradle|groovy|json|json5|jsonc|html?)$/i;
// Languages in which a one-character quote closes at the end of its line unless a backslash continues it.
const QUOTE_ENDS_WITH_LINE = /\.(?:py|go|java|kts?|toml|c|cc|cpp|h|hpp|swift|scala|dart)$/i;
const PROSE = /\.(?:md|mdx|markdown|txt|rst|adoc|html?|vue|svelte|astro)$/i;
const XML = /\.(?:xml|plist|config|csproj|props|targets|xaml|resx|svg)$/i;
const MARKUP = /\.(?:html?|vue|svelte|astro|mdx?|xml|plist|config|csproj|props|targets|xaml|resx|svg)$/i;
const PATCH = /\.(?:patch|diff)$/i;
const TABULAR = /\.(?:csv|tsv)$/i;

const COMMENT_LINE = /^\s*(?:#|\/\/|\/\*|\*\s|--(?!-)|;|<!--)/;
// What starts a comment, by file name: only where the format has that marker, since a quote mark after it is then dropped.
// A double hyphen is a long option in a shell line, a semicolon ends a command, and `#[` is an attribute in PHP. A format in
// no row has no known marker.
const COMMENT_MARKS: readonly { files: RegExp; mark: string; firstOnLine?: true }[] = [
  { files: /\.(?:py|rb|sh|bash|zsh|ksh|ps1|pl|exs?|tf|tfvars|hcl|ya?ml(?:\.[\w-]+)?|toml|nix|mk|env)$|(?:^|\/)(?:\.env[\w.-]*|\.(?:bash|zsh)rc|(?:GNU)?makefile)$/i, mark: "#" },
  { files: /\.(?:[cm]?[jt]sx?|go|java|kts?|cs|c|cc|cpp|h|hpp|rs|swift|scala|dart|php|gradle|groovy|jsonc|json5|scss|tf|tfvars|hcl)$/i, mark: "//" },
  { files: /\.(?:sql|lua)$/i, mark: "--" },
  { files: /\.(?:ini|cfg|properties|dockerfile)$|(?:^|\/)(?:Dockerfile|Containerfile)[\w.-]*$/i, mark: "#", firstOnLine: true },
  { files: /\.(?:ini|cfg)$/i, mark: ";", firstOnLine: true },
];
const HEREDOC = /^<<[<~-]?[ \t]*(?:"([^"]+)"|'([^']+)'|\\?([A-Za-z_]\w*))/;
const HEREDOC_END = /^\s*([A-Za-z_][\w .-]*?)[;,)\s]*$/;
const ENDS_OPEN = /[\\^]$|(?:^|[\s"'`)\]])[+&.]$|\.\.$/;
const STARTS_JOINED = /^(?:\+|&|<>|\.{1,2}(?=\s|["'`]))/;
const STARTS_STRING = /^[rbufl@$]{0,2}["'`]/i;
const BLOCK_HEADER = /(?:^|[:\s-])[|>][+-]?\d?[+-]?\s*(?:#.*)?$/;
// A line of nothing but one long token, the way wrapped base64 or a wrapped key is written.
const BARE_RUN = /^\s*[A-Za-z0-9+/_.-]{16,}={0,2}\s*$|^\s*[A-Za-z0-9+/]+={1,2}\s*$/;

const QUOTES = ["\"\"\"", "'''", "\"", "'", "`"] as const;
const NO_QUOTE: number = QUOTES.length;

/** The withheld lines, by index. Ranges are collected and applied together, so many nested ranges cost no more than one. */
class Mask {
  readonly lines: Uint8Array;
  private readonly before: Int32Array;
  private readonly edges: Int32Array;
  constructor(count: number, reported: ReadonlySet<number>) {
    this.lines = new Uint8Array(count);
    this.before = new Int32Array(count + 1);
    this.edges = new Int32Array(count + 1);
    for (const line of reported) if (line >= 1 && line <= count) this.lines[line - 1] = 1;
    for (let i = 0; i < count; i += 1) this.before[i + 1] = this.before[i]! + this.lines[i]!;
  }
  /** Withholds first..last (indexes) when a reported line is among them. */
  coverIfReported(first: number, last: number): void {
    if (this.before[last + 1]! > this.before[first]!) this.cover(first, last);
  }
  cover(first: number, last: number): void {
    this.edges[first]! += 1;
    this.edges[last + 1]! -= 1;
  }
  apply(): void {
    let depth = 0;
    for (let i = 0; i < this.lines.length; i += 1) {
      depth += this.edges[i]!;
      if (depth > 0) this.lines[i] = 1;
    }
    this.edges.fill(0);
  }
}

const plus = (node: ts.Node): node is ts.BinaryExpression => ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
/** A string, a template, JSX text, joined strings, or a `[…].join()` of pieces. */
const isTextValue = (node: ts.Node): boolean =>
  (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "join" && ts.isArrayLiteralExpression(node.expression.expression)) ||
  plus(node) || ts.isStringLiteralLike(node) || ts.isTemplateExpression(node) || ts.isJsxText(node);

function parseScript(path: string, text: string): ts.SourceFile {
  try {
    return ts.createSourceFile(path, text, ts.ScriptTarget.Latest, false);
  } catch (error) {
    // Text nested past the parser's stack. A parse that throws leaves parser state behind; a complete parse clears it.
    ts.createSourceFile("reset.ts", "", ts.ScriptTarget.Latest);
    throw error;
  }
}

/**
 * The lines (1-based) of a script that hold one whole property of an object literal and nothing else: no comment, no part of
 * a longer value, nothing inside a text value. None for a file that is not a script, that the parser reports an error in, or
 * that nests too deep to parse.
 */
export function wholePropertyLines(path: string, text: string): Set<number> {
  if (!SCRIPT.test(path)) return new Set();
  try {
    return propertyLinesOf(parseScript(path, text), text);
  } catch {
    return new Set();
  }
}

function propertyLinesOf(file: ts.SourceFile, text: string): Set<number> {
  const found = new Set<number>();
  // `parseDiagnostics` is set by the parser and is not in TypeScript's public type.
  if ((file as ts.SourceFile & { parseDiagnostics: readonly unknown[] }).parseDiagnostics.length > 0) return found;
  const lineStarts = new Map([[0, 1]]);
  for (let at = text.indexOf("\n"); at >= 0; at = text.indexOf("\n", at + 1)) lineStarts.set(at + 1, lineStarts.size + 1);
  const restOfLine = /,?[ \t]*\r?(?:\n|$)/y;
  const stack: ts.Node[] = [file];
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    if (isTextValue(node)) continue;
    if (ts.isPropertyAssignment(node)) {
      const from = node.getStart(file);
      let start = from;
      while (text[start - 1] === " " || text[start - 1] === "\t") start -= 1;
      const line = lineStarts.get(start);
      restOfLine.lastIndex = node.end;
      if (line !== undefined && restOfLine.test(text) && !text.slice(from, node.end).includes("\n")) found.add(line);
    }
    ts.forEachChild(node, (child) => { stack.push(child); });
  }
  return found;
}

/** The multi-line text values of a script. */
function scriptValues(path: string, text: string, value: (from: number, to: number) => void): void {
  const file = parseScript(path, text);
  const stack: ts.Node[] = [file];
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    if (isTextValue(node)) value(node.getStart(file), node.end);
    // The left side of a long `a + b + c` is the same chain: only its outermost node says how far it goes.
    let at: ts.Node = node;
    while (plus(at)) {
      stack.push(at.right);
      at = at.left;
    }
    if (at !== node) stack.push(at);
    else ts.forEachChild(node, (child) => { stack.push(child); });
  }
}

/** The multi-line scalars of a YAML text (quoted, plain and block), or false when the tokens do not add up to the text. */
function yamlValues(text: string, value: (from: number, to: number) => void): boolean {
  let at = 0;
  let scalar = false;
  for (const token of new Lexer().lex(text)) {
    if (!scalar && (token === "\u0002" || token === "\u0018")) continue;
    if (!scalar && token === "\u001f") {
      scalar = true;
      continue;
    }
    if (scalar || token[0] === "\"" || token[0] === "'") value(at, at + token.length);
    scalar = false;
    at += token.length;
  }
  return at === text.length;
}

type CommentMarks = readonly { mark: string; firstOnLine?: true }[];
const commentMarksOf = (path: string): CommentMarks => COMMENT_MARKS.filter((entry) => entry.files.test(path));

// Where a marker is not known to start a comment, an apostrophe after a letter is let pass only in an English contraction.
const CONTRACTION = /^'(?:[sdmt]|re|ve|ll)(?!\w)/i;

/** One line read from a quote state: the state at its end, its text before a comment, and a heredoc it opens. */
interface ReadLine { quote: number; code: string; openedInComment: boolean; heredoc?: string }

function readLine(line: string, open: number, prose: boolean, marks: CommentMarks | undefined): ReadLine {
  const first = line.length - line.trimStart().length;
  let quote = open;
  let marked = false;
  let comment = -1;
  let openedInComment = false;
  let heredoc: string | undefined;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i]!;
    if (char === "\\") {
      i += 1;
      continue;
    }
    if (quote !== NO_QUOTE) {
      const mark = QUOTES[quote]!;
      if (char === mark[0] && line.startsWith(mark, i)) {
        i += mark.length - 1;
        quote = NO_QUOTE;
      }
      continue;
    }
    const before = i === 0 ? " " : line[i - 1]!;
    if (comment < 0 && /\s/.test(before)) {
      const anyMark = char === "#" || char === ";" || line.startsWith("//", i) || (line.startsWith("--", i) && line[i + 2] !== "-");
      marked ||= anyMark;
      if (marks === undefined ? anyMark : marks.some((entry) => line.startsWith(entry.mark, i) && (!entry.firstOnLine || i === first))) comment = i;
    }
    if (char === "<" && before !== "<") {
      const opened = HEREDOC.exec(line.slice(i, i + 200));
      heredoc ??= opened?.[1] ?? opened?.[2] ?? opened?.[3];
    }
    if (line.startsWith("```", i)) {
      while (line[i + 1] === "`") i += 1;
      continue;
    }
    // An apostrophe after a letter in a comment or prose is a contraction or a possessive.
    if (char === "'" && /\w/.test(before) && (prose || comment >= 0 || (marked && CONTRACTION.test(line.slice(i, i + 4))))) continue;
    const mark = QUOTES.findIndex((entry) => char === entry[0] && line.startsWith(entry, i));
    if (mark >= 0) {
      quote = mark;
      openedInComment = comment >= 0;
      i += QUOTES[mark]!.length - 1;
    }
  }
  return { quote, code: (comment < 0 ? line : line.slice(0, comment)).trim(), openedInComment, ...(heredoc === undefined ? {} : { heredoc }) };
}

/** Returns, for a line, the index of the last line of the value that begins on it. `marks` absent: every marker is a comment. */
function lexicalEnds(path: string, lines: readonly string[], marks: CommentMarks | undefined): (start: number) => number {
  const count = lines.length;
  const prose = PROSE.test(path);
  const lineEndsQuote = QUOTE_ENDS_WITH_LINE.test(path);
  const adjacentJoins = !TABULAR.test(path);
  // The next line that is neither blank nor only a comment.
  const nextText = new Int32Array(count).fill(count);
  for (let i = count - 2; i >= 0; i -= 1) nextText[i] = lines[i + 1]!.trim() === "" || COMMENT_LINE.test(lines[i + 1]!) ? nextText[i + 1]! : i + 1;
  // Where each word that could close a heredoc stands alone on a line, in order.
  const terminators = new Map<string, number[]>();
  const terminatorOf = (line: string): string | undefined => (line.length > 200 ? undefined : HEREDOC_END.exec(line)?.[1]);
  lines.forEach((line, i) => {
    const word = terminatorOf(line);
    if (word === undefined) return;
    const at = terminators.get(word);
    if (at) at.push(i);
    else terminators.set(word, [i]);
  });
  const closes = (word: string, after: number): number | undefined => {
    const at = terminators.get(word) ?? [];
    let low = 0;
    let high = at.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (at[middle]! > after) high = middle;
      else low = middle + 1;
    }
    return at[low];
  };
  // Every state (a line and the quote open at its start) leads to one end, so each is read once however many lines ask.
  const ends = new Map<number, number>();
  const goesOn = (code: string, next: number): boolean => {
    if (next >= count) return false;
    const text = lines[next]!.slice(0, 200).trim();
    return ENDS_OPEN.test(code) || STARTS_JOINED.test(text) || (adjacentJoins && STARTS_STRING.test(text) && /["'`]/.test(code) && !/[,;{}[\]]$/.test(code));
  };
  return (start) => {
    const visited: number[] = [];
    let line = start;
    let quote = NO_QUOTE;
    let end: number | undefined;
    while (end === undefined) {
      const state = line * (NO_QUOTE + 1) + quote;
      end = ends.get(state);
      if (end !== undefined) break;
      visited.push(state);
      const read = readLine(lines[line]!, quote, prose, marks);
      const raw = lines[line]!.trimEnd();
      quote = read.quote;
      if (quote > 1 && quote !== NO_QUOTE && QUOTES[quote] !== "`" && lineEndsQuote && !raw.endsWith("\\")) quote = NO_QUOTE;
      // A quote mark in a comment opens a value only in a run of commented-out lines.
      if (quote !== NO_QUOTE && read.openedInComment && !(COMMENT_LINE.test(lines[line]!) && line + 1 < count && COMMENT_LINE.test(lines[line + 1]!))) quote = NO_QUOTE;
      let code = read.code;
      const closed = quote === NO_QUOTE && read.heredoc !== undefined ? closes(read.heredoc, line) : undefined;
      if (closed !== undefined) {
        line = closed;
        code = "";
      }
      if (quote !== NO_QUOTE) {
        if (line + 1 >= count) end = count - 1;
        else line += 1;
      } else if (closed === undefined && raw.endsWith("\\") && line + 1 < count) line += 1;
      else if (goesOn(code, line + 1)) line += 1;
      else if (goesOn(code, nextText[line]!)) line = nextText[line]!;
      else end = line;
    }
    for (const state of visited) ends.set(state, end);
    return end;
  };
}

/**
 * Both readings of the file: one takes only the format's own comment markers, the other takes any marker for a comment. A
 * wrong answer to "is this a comment" puts the reading of every later quote out of step, so what either finds is withheld.
 */
const lexicalReadings = (path: string, lines: readonly string[]): ((start: number) => number)[] =>
  [commentMarksOf(path), undefined].map((marks) => lexicalEnds(path, lines, marks));

/** Whether a line names something itself: a `:` or `=` before any `=` padding at its end. */
function namesSomething(line: string): boolean {
  let end = line.trimEnd().length;
  while (line[end - 1] === "=") end -= 1;
  return /[:=]/.test(line.slice(0, end));
}

/** A value that goes on by indentation, by a block header, or as wrapped lines of one token. */
function layoutValues(lines: readonly string[], mask: Mask): void {
  const count = lines.length;
  const indent = lines.map((line) => (line.trim() === "" ? -1 : line.length - line.trimStart().length));
  // For each line: the nearest earlier line indented less, and the last later line before one indented no more.
  const parent = new Int32Array(count).fill(-1);
  const extent = new Int32Array(count);
  const open: number[] = [];
  let last = -1;
  for (let i = 0; i < count; i += 1) {
    extent[i] = i;
    if (indent[i]! < 0) continue;
    while (open.length > 0 && indent[open.at(-1)!]! >= indent[i]!) extent[open.pop()!] = last;
    parent[i] = open.at(-1) ?? -1;
    open.push(i);
    last = i;
  }
  for (const i of open) extent[i] = last;
  const header = lines.map((line) => BLOCK_HEADER.test(line.slice(-200)));
  const reported = [...mask.lines.keys()].filter((i) => mask.lines[i] === 1 && indent[i]! >= 0);
  for (const i of reported) {
    mask.cover(i, extent[i]!);
    // A line that names nothing itself is the middle of the value its parent line opens.
    if (parent[i]! >= 0 && !namesSomething(lines[i]!)) mask.cover(parent[i]!, extent[parent[i]!]!);
    for (let above = parent[i]!; above >= 0; above = parent[above]!) if (header[above]) mask.cover(above, extent[above]!);
  }
  mask.apply();
  const bare = lines.map((line) => BARE_RUN.test(line));
  for (let i = 1; i < count; i += 1) if (mask.lines[i - 1] && bare[i]) mask.lines[i] = 1;
  for (let i = count - 1; i > 0; i -= 1) if (mask.lines[i] && bare[i]) mask.lines[i - 1] = 1;
}

/** Whether a line ends in the text of an element, after its opening tag. */
function endsInElementText(line: string): boolean {
  const close = line.lastIndexOf(">");
  const open = line.lastIndexOf("<");
  return open >= 0 && close > open && /[A-Za-z]/.test(line[open + 1]!) && line.slice(close + 1).trim() !== "";
}

/** Element text that runs over several lines, to the line that holds the next tag. */
function markupValues(path: string, lines: readonly string[], mask: Mask): void {
  const xml = XML.test(path);
  let open = false;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (open) mask.lines[i] = 1;
    if (!mask.lines[i]) continue;
    open = endsInElementText(line) || (!line.includes("<") && (open || xml));
  }
  if (xml) for (let i = lines.length - 1; i > 0; i -= 1) if (mask.lines[i] && !lines[i]!.trimStart().startsWith("<")) mask.lines[i - 1] = 1;
}

/**
 * The lines (1-based) beyond `reported` that hold, or may hold, more of a value one of those lines carries. `reported` is
 * never repeated in the result.
 */
export function credentialValueLines(path: string, text: string, reported: ReadonlySet<number>): Set<number> {
  // A patch puts one marker column before every line of the file it changes.
  const lines = text.split("\n").map((line) => (PATCH.test(path) ? line.slice(1) : line));
  const mask = new Mask(lines.length, reported);
  const placed = [...reported].filter((line) => line >= 1 && line <= lines.length);
  const script = SCRIPT.test(path);
  const yaml = YAML.test(path);
  if (script || yaml) {
    const starts = new Float64Array(lines.length);
    for (let i = 1; i < lines.length; i += 1) starts[i] = starts[i - 1]! + lines[i - 1]!.length + 1;
    const lineAt = (offset: number): number => {
      let low = 0;
      let high = starts.length - 1;
      while (low < high) {
        const middle = (low + high + 1) >> 1;
        if (starts[middle]! <= offset) low = middle;
        else high = middle - 1;
      }
      return low;
    };
    const spans: [number, number][] = [];
    const value = (from: number, to: number): void => {
      const first = lineAt(from);
      const last = lineAt(Math.max(from, to - 1));
      if (last > first) spans.push([first, last]);
    };
    let read: boolean;
    try {
      if (script) scriptValues(path, text, value);
      read = script || yamlValues(text, value);
    } catch {
      read = false;
    }
    if (read) for (const [first, last] of spans) mask.coverIfReported(first, last);
    else mask.cover(Math.max(0, mask.lines.indexOf(1)), lines.length - 1);
    // Neither reader looks inside a comment.
    const commented = placed.filter((line) => COMMENT_LINE.test(lines[line - 1]!));
    if (commented.length > 0) {
      for (const endOf of lexicalReadings(path, lines)) for (const line of commented) mask.cover(line - 1, endOf(line - 1));
    }
    mask.apply();
  } else {
    // From the top of the file, for a value that opened before the reported line; and from each reported line, so a stray
    // quote mark above it that put the first reading out of step does not end the value early.
    for (const endOf of lexicalReadings(path, lines)) {
      for (let i = 0; i < lines.length; ) {
        const end = endOf(i);
        if (end > i) mask.coverIfReported(i, end);
        i = end + 1;
      }
      for (const line of placed) mask.cover(line - 1, endOf(line - 1));
    }
    mask.apply();
    if (MARKUP.test(path)) markupValues(path, lines, mask);
    if (!CODE.test(path) && !XML.test(path)) layoutValues(lines, mask);
  }
  const extra = new Set<number>();
  mask.lines.forEach((held, i) => { if (held && !reported.has(i + 1)) extra.add(i + 1); });
  return extra;
}

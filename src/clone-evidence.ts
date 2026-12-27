// GitLab #2330, the quoted text of an M4 code clone. Operator rulings 2026-11-29 on !383: code clones keep a quoted
// preview with every credential-named value hidden; when the code does not know that every such value is hidden,
// the clone gets no text. Five review rounds judged LINES and each line rule had exceptions that printed a value
// (383-S3-1), so this module judges STATEMENTS instead:
//
//   1. A lexer for each allowlisted language family reads the whole fragment into words, literals (strings with their
//      prefixes, templates and interpolation, numbers, regular expressions), comments, punctuation and line ends. A
//      literal that does not close, a stray comment closer or brackets that do not pair up withhold the whole quote.
//   2. The tokens are grouped into statements: a statement runs to its terminator through continuation lines and holds
//      every bracket group and block opened inside it. A block's own statements are its children.
//   3. A literal or comment is hidden when its statement, or any statement that encloses it, names a credential
//      (credentialName, the vocabulary the diverged-clone excerpts use) or is the opening statement of the copy with its
//      name outside the copied text. Words, keywords and structure are never changed.
//
// Every choice below errs toward a larger statement: merging two statements can only hide more.
//
// GitLab #2400: the copied text alone does not show what is around it. The name that owns a value can sit above the
// copy (a function, class or object header), in the other copy's file, or nowhere; markup text with none of its tags in
// the copy gives no sign of being markup; and a copy can start inside a string. So when the caller can read the two
// files a clone names, each file is read from its start to its end, the copy's tokens are the file's tokens in the
// copy's range, and a literal is hidden when its statement or one around it names a credential in either file, or in
// the file of another clone of the same text (quoteClones, below). When a file is not readable the copied text is
// judged alone, as before.
import ts from "typescript";
import { isMap, isPair, isScalar, Lexer, parseAllDocuments, visit } from "yaml";
import { credentialName, credentialPathName, dotenvFileName } from "./credential-name.js";
import { isStackOverflow } from "./json-nesting.js";
import { redactSecrets } from "./secret-redact.js";

const REDACTED = "[REDACTED]";

// Python is `"py"` in this file: src/python-child.test.ts reviews every string that spells the interpreter's name, and
// these name a language to lex, never a program to start.
type Lang = "js" | "py" | "go" | "java" | "kotlin" | "csharp" | "rust" | "c" | "clojure" | "dart" | "apex" | "sol";

// jscpd format names (@jscpd/tokenizer getSupportedFormats) whose lexical rules are written out below. Any other
// format quotes no text. GitLab #2401 (operator ruling 2026-12-10) added three, each read by the family it is written like:
//   dart: its own lexer ("dart", below), used on files read whole only (WITHHELD_BY_FORMAT). Strings: `'` and `"` with backslash escapes that end at their line, triple-quoted
//     strings over lines, each with `${...}` holes (`$name` is plain text in the string), and the same four forms after
//     an `r` with no escapes and no holes. Comments: `//` and `///` to the line end, and `/* ... */` that nest. A
//     statement ends at `;` or a block's `}`, as in Java; `@` opens an annotation.
//   solidity: the C rules without raw strings, digit separators and `#` lines ("sol"). Strings are `"..."` or `'...'` over one line with backslash escapes, `hex"..."` and
//     `unicode"..."` (the prefix is a word before the string), comments are `//`, `///`, `/* */` and `/** */`, and
//     statements end at `;` or a block's `}`.
//   apex: the Java rules, with every keyword read in any case ("apex"). Strings are `'...'` over one line with backslash escapes (SOQL in `[...]` is code in
//     brackets), comments are `//` and `/* */`, `@annotation` lines, and statements end at `;` or a block's `}`.
// `flow` and `n4js` stay unread: they are JavaScript dialects, a family quoted only from files TypeScript's parser reads
// (WITHHELD_BY_FORMAT), and jscpd files no extension under either (@jscpd/tokenizer 4.2.6 FORMATS, `exts: []`).
const FORMATS: Readonly<Record<string, { lang: Lang; jsx?: boolean }>> = {
  javascript: { lang: "js", jsx: true }, jsx: { lang: "js", jsx: true }, typescript: { lang: "js" }, tsx: { lang: "js", jsx: true },
  python: { lang: "py" }, go: { lang: "go" }, java: { lang: "java" }, kotlin: { lang: "kotlin" }, csharp: { lang: "csharp" },
  rust: { lang: "rust" }, c: { lang: "c" }, cpp: { lang: "c" }, "c-header": { lang: "c" }, "cpp-header": { lang: "c" },
  clojure: { lang: "clojure" },
  dart: { lang: "dart" }, solidity: { lang: "sol" }, apex: { lang: "apex" },
};


// 383-R5-2: jscpd formats that are source code in a language this module has no lexer for. Their clones quote no
// text, and the finding says that this is the reason, not that the file is data. First the 32 that b06df5c2 quoted:
// ruby, perl, crystal, elixir, coffeescript, livescript (heredocs, percent and sigil literals, bare-word values);
// scala, swift, d, groovy, zig, vala, haxe (string forms not modelled here: XML literals, `#"…"#`, `q"{…}"`, slashy and
// `\\` line strings); lua, julia, r, nim, erlang, haskell, ocaml, fsharp, elm, purescript, reason, rescript, vbnet
// (statements that end with neither a terminator nor a bracket, so a value is not delimited); flow and n4js
// (JavaScript dialects, see FORMATS above); objectivec (a C and C++ family whose raw-string reading is GitLab #2793's). dart, solidity and apex have a lexer since GitLab #2401. Then the other programming languages jscpd names, php and the
// component formats (vue, svelte, astro) among them. A format on neither list (configuration, data, markup, templates,
// query languages, a name jscpd adds later) keeps the data-file sentence.
const UNREAD_CODE: ReadonlySet<string> = new Set([
  "ruby", "perl", "crystal", "elixir", "coffeescript", "livescript", "scala", "swift", "d", "groovy", "zig", "vala", "haxe",
  "lua", "julia", "r", "nim", "erlang", "haskell", "ocaml", "fsharp", "elm", "purescript", "reason", "rescript", "vbnet",
  "objectivec", "flow", "n4js",
  "php", "vue", "svelte", "astro", "bash", "powershell", "batch", "awk", "tcl", "vim", "abap", "actionscript", "ada", "apl",
  "applescript", "arduino", "armasm", "asm6502", "nasm", "autohotkey", "autoit", "basic", "visual-basic", "cobol", "eiffel",
  "factor", "fortran", "gdscript", "glsl", "hlsl", "wgsl", "opencl", "idris", "agda", "lisp", "scheme", "racket", "matlab",
  "odin", "pascal", "processing", "prolog", "qsharp", "smalltalk", "unrealscript", "verilog", "vhdl", "wolfram", "xojo",
]);

/** Whether `format` is source code in a language this module does not read (the clone is then not quoted, and says so). */
function isUnreadCodeFormat(format: string | undefined): boolean {
  return format !== undefined && UNREAD_CODE.has(format);
}

/**
 * Why a code clone is not quoted: a literal or comment that is not complete, brackets that do not pair up, or a start
 * that reads equally well as code and as the inside of a multi-line string.
 */
type Withheld =
  | "incomplete-literal" | "unpaired-brackets" | "uncertain-start" | "uncertain-start-at-opener" | "ambiguous-slash"
  | "markup-quote" | "ends-at-literal" | "markup-format" | "slash-format" | "text-only-format"
  // GitLab #2400, reached only when the two files were read: a file over the size limit, a file whose strings, brackets
  // or syntax this module did not read from start to end, a copy that starts or ends partway through a literal, and a
  // second copy that does not begin as the first does.
  | "file-too-large" | "file-unread" | "file-unpaired" | "file-syntax" | "partial-literal" | "copies-unmatched"
  // GitLab #3178, reached only with the files read: a copy judged on its own text while the credential-named files have values
  // to check it against (`copy-unchecked`) or were not all read (`credential-values-unknown`).
  | "copy-unchecked" | "credential-values-unknown";

// 383-S3-1, the lexer's state at the first character. The lexer starts in code. A copy can instead start inside an
// interpolation of a string that runs over lines (MEASURED 2026-11-29: jscpd starts a clone directly after the token
// that differs, which can be a token inside `${…}`). The interpolation's code is then read correctly, up to the `}`
// that closes it, which has no opener in the copy; after it the string's text reads as words until the string's closer,
// which reads as an opener. When the copy also ends inside a later string of that kind every delimiter pairs up, and
// nothing else marks the mistake. So the starting state is established as "in code" only when that reading is ruled
// out: the quote is withheld when a closing `}` with no opener in the copy is followed, anywhere later, by a literal
// that can run over lines in a language that interpolates such literals. The same holds when the copy starts AT an
// interpolation's opener (the text before it differs): `{` in Python and C#, `$name` in Kotlin; a `${` outside a
// string is refused by the lexer itself.
//   JavaScript and TypeScript: backtick templates, nested ones included.
//   Python: triple-quoted strings (an f-string's `{…}`, the nested forms of 3.12 included).
//   Kotlin: `"""` raw strings (`${…}` and `$name`).
//   C#: raw `"""…"""` strings. (A verbatim string's closer is one `"`, which reads as the opener of a string that
//   has to end on its line: the odd-quote rule below.)
// A string that ends at its line end needs no such rule in any language: a copy that starts inside one leaves an odd
// number of quote marks on its first line, which the lexer refuses as an incomplete literal. Go, Java, Rust, C, C++ and
// Clojure have no interpolation (Rust's `format!` holes are text inside one plain string token), and jscpd never
// starts a copy inside a string token it reads whole.
const RUNS_OVER_LINES: Partial<Record<Lang, RegExp>> = {
  js: /^`/, kotlin: /^"""/, py: /^[a-z]{0,2}(?:"""|''')/i, csharp: /^\$*"""/, dart: /^r?(?:"""|''')/,
};

interface CloneQuote {
  /** The fragment with hidden literals replaced, or undefined when the quote is withheld. */
  text?: string;
  withheld?: Withheld;
  /** Offset in `text` of the first placeholder hidden because a statement names a credential; -1 when none. */
  named: number;
  /** Offset in `text` of the first placeholder hidden only because the opening statement's name is outside the copy. */
  headless: number;
  /** Offset in `text` of the first placeholder that stands for the part of a literal the copy cuts through; absent when none. */
  partial?: number;
  /** The statements were read from the two files the clone names, not from the copied text alone. */
  inFiles?: true;
  /**
   * Offset in `text` of the first placeholder of a quote whose every string, number and comment is hidden because the
   * path of a file names a credential (GitLab #2430): one of the clone's own two files, or with `pathShared` a file of
   * another clone that shares copied lines with this one. Absent when no such path does.
   */
  path?: number;
  pathShared?: true;
  /**
   * GitLab #2446: `path` holds because a credential-named file that jscpd did not compare holds a value of this copy, or could
   * not be read; "unlisted" (GitLab #2469, worded by #2509) because such files could not be listed at all.
   */
  pathFile?: true | "unlisted";
  /**
   * GitLab #2457: offset in `text` of the first placeholder for a literal past the point where the two copies stop
   * reading alike, hidden because the tokens jscpd compared were not there to say which literal of the other copy it is.
   */
  unpaired?: number;
  /**
   * GitLab #2477: offset in `text` of the first placeholder for a literal past the point where the two copies stop
   * matching on the tokens jscpd compared, when no file read holds the rest of the quoted copy.
   */
  parted?: number;
  /** Why the search for that rest ended: no compared file holds it, too many places hold its frame, too many copies in a row, or a compared file was not searched (GitLab #2509). */
  partedCause?: PartedCause;
  /**
   * 435-R1-1: offsets of the first placeholder hidden as `unpaired` or `parted` by ANOTHER clone's walk, the literal being
   * matched, directly or through other clones, to one that walk hid.
   */
  unpairedShared?: number;
  partedShared?: number;
  /**
   * 444-S2-1: offset in `text` of the first placeholder for a literal jscpd left out of its comparison between the last token
   * the two copies share and the copy's last token, which no compared copy stands for.
   */
  leftOut?: number;
  leftOutShared?: number;
}

// Token kinds.
const WORD = 0, STR = 1, NUM = 2, COMMENT = 3, PUNCT = 4, NL = 5;

interface StrSpec {
  close: string;
  /** A backslash takes the next character with it. */
  esc: boolean;
  /** The literal may run over a line end. */
  lines: boolean;
  /** Opens an interpolated expression: `${` or `{`. */
  hole?: string;
  /** A doubled closer is one literal quote (C# verbatim). */
  dbl?: boolean;
}

const plain = (close: string): StrSpec => ({ close, esc: true, lines: false });
const MAX_DELIMITER = 16;

/** The string that opens at `i`, undefined when none does, null when its delimiter is longer than this lexer follows. */
function opener(src: string, i: number, lang: Lang): { len: number; spec: StrSpec } | undefined | null {
  const c = src[i];
  if (c !== '"' && c !== "'" && c !== "`") return undefined;
  const triple = src.startsWith(c.repeat(3), i);
  switch (lang) {
    case "js":
      return { len: 1, spec: c === "`" ? { close: "`", esc: true, lines: true, hole: "${" } : plain(c) };
    case "py":
      if (c === "`") return undefined;
      return triple ? { len: 3, spec: { close: c.repeat(3), esc: true, lines: true } } : { len: 1, spec: plain(c) };
    case "go":
      return { len: 1, spec: c === "`" ? { close: "`", esc: false, lines: true } : plain(c) };
    case "java":
    case "apex":
      if (c === "`") return undefined;
      return triple && c === '"' ? { len: 3, spec: { close: '"""', esc: true, lines: true } } : { len: 1, spec: plain(c) };
    case "kotlin":
      if (c === "`") return undefined;
      if (c === "'") return { len: 1, spec: plain(c) };
      return triple ? { len: 3, spec: { close: '"""', esc: false, lines: true, hole: "${" } } : { len: 1, spec: { close: '"', esc: true, lines: false, hole: "${" } };
    case "csharp": {
      if (c === "`") return undefined;
      if (c === "'") return { len: 1, spec: plain(c) };
      let run = 1;
      while (run <= MAX_DELIMITER && src[i + run] === '"') run++;
      if (run < 3) return { len: 1, spec: plain(c) };
      return run > MAX_DELIMITER ? null : { len: run, spec: { close: '"'.repeat(run), esc: false, lines: true } };
    }
    case "rust":
    case "clojure":
      return c === '"' ? { len: 1, spec: { close: '"', esc: true, lines: true } } : undefined;
    case "c":
    case "sol":
      return c === "`" ? undefined : { len: 1, spec: plain(c) };
    case "dart":
      if (c === "`") return undefined;
      return triple ? { len: 3, spec: { close: c.repeat(3), esc: true, lines: true, hole: "${" } } : { len: 1, spec: { close: c, esc: true, lines: false, hole: "${" } };
  }
}

// What scanString returns for a `/` it has no sure reading of (see the slash rule in lex).
const AMBIGUOUS_SLASH = -2;

// 383-S7-1, the slash rule. In JavaScript a `/` divides or opens a regular expression, and which one is decided by
// the token before it, never by what follows. Read the wrong way, a regular expression's quote marks and brackets
// become code, or code's become one opaque literal, and either moves where the copy's strings and blocks fall. So
// the lexer reads a `/` one way only where the grammar leaves one way, and withholds the quote everywhere else.
const SLASH_DIVIDES = 0, SLASH_REGEX = 1, SLASH_UNSURE = 2;
// Reserved words an operand follows. After `.` they are property names, which a division follows.
const REGEX_AFTER_WORD = new Set(["return", "typeof", "case", "in", "delete", "void", "throw", "new", "do", "else", "instanceof", "default"]);
// Words that are a keyword in one place and a plain name in another.
const UNSURE_AFTER_WORD = new Set(["of", "await", "yield"]);
// Punctuation a value ends with, or may end with: `]` always; `)` unless it closes an `if (…)` header; `}`, `++`, `--`,
// `>` and `.` either way.
const UNSURE_AFTER_PUNCT = new Set(["}", "++", "--", ">", ">>", ">>>", ".", "?."]);
const CONTROL_HEADER = new Set(["if", "while", "for", "with"]);
// The tokens after which a division is plainly out of the question (383-S7-1's list). A regular expression after any
// other token is still read as one, and withholds the quote when it holds a quote mark.
const NO_DIVISION_AFTER = new Set(["=", "(", ",", "[", ":", "?", "{", ";", "&&", "||", "=>"]);

/** The offset just past the block comment that opens at `at`, or -1 when it does not close. Dart's comments nest. */
function blockCommentEnd(src: string, at: number, lang: Lang): number {
  if (lang !== "dart") {
    const end = src.indexOf("*/", at + 2);
    return end < 0 ? -1 : end + 2;
  }
  let depth = 1;
  let i = at + 2;
  while (i < src.length - 1) {
    const pair = src[i]! + src[i + 1]!;
    if (pair === "/*") { depth++; i += 2; } else if (pair === "*/") { depth--; i += 2; if (depth === 0) return i; } else i++;
  }
  return -1;
}

/** The end of the regular expression that opens at `at`, by the regex rules (escapes, a class), or -1 when its line ends first. */
function regexEnd(src: string, at: number, meter: { steps: number }): number {
  let inClass = false;
  for (let j = at + 1; j < src.length && src[j] !== "\n"; j++) {
    meter.steps++;
    const d = src[j]!;
    if (d === "\\") j++;
    else if (d === "[") inClass = true;
    else if (d === "]") inClass = false;
    else if (d === "/" && !inClass) return j;
  }
  return -1;
}

/**
 * The offset just past the literal whose body starts at `i`, -1 when it does not close, or AMBIGUOUS_SLASH. One loop with its own stack,
 * so nested interpolation (a template inside `${}` inside a template) costs no recursion and each character is read once.
 */
function scanString(src: string, i: number, spec: StrSpec, lang: Lang, meter: { steps: number }, slashLater: (at: number) => boolean): number {
  const stack: Array<StrSpec | { depth: number }> = [spec];
  const n = src.length;
  const slashComments = lang !== "py" && lang !== "clojure";
  while (i < n) {
    meter.steps++;
    const top = stack[stack.length - 1]!;
    const ch = src[i]!;
    if ("close" in top) {
      if (top.esc && ch === "\\") { i += 2; continue; }
      if (src.startsWith(top.close, i)) {
        if (top.dbl && src.startsWith(top.close, i + top.close.length)) { i += 2 * top.close.length; continue; }
        i += top.close.length;
        stack.pop();
        if (stack.length === 0) return i;
        continue;
      }
      if (top.hole !== undefined && src.startsWith(top.hole, i)) {
        if (top.hole === "{" && src[i + 1] === "{") { i += 2; continue; }
        stack.push({ depth: 0 });
        i += top.hole.length;
        continue;
      }
      if (ch === "\n" && !top.lines) return -1;
      i++;
    } else if (ch === "{") {
      top.depth++;
      i++;
    } else if (ch === "}") {
      if (top.depth === 0) stack.pop(); else top.depth--;
      i++;
    } else if (slashComments && ch === "/" && src[i + 1] === "*") {
      // A comment inside an interpolation: a quote mark in it is no string.
      const end = blockCommentEnd(src, i, lang);
      if (end < 0) return -1;
      i = end;
    } else if (slashComments && ch === "/" && src[i + 1] === "/") {
      const end = src.indexOf("\n", i);
      i = end < 0 ? n : end;
    } else if (lang === "js" && ch === "/") {
      // The slash rule, on the characters of an interpolation: the last one that is not a space decides.
      let before = i - 1;
      while (before >= 0 && (src[before] === " " || src[before] === "\t" || src[before] === "\n" || src[before] === "\r")) { meter.steps++; before--; }
      const b = before < 0 ? "" : src[before]!;
      let reading = SLASH_UNSURE;
      const b2 = before > 0 ? src[before - 1]! : "";
      if (b === "!") reading = /[\p{L}\p{N}_$)\]]/u.test(b2) ? SLASH_DIVIDES : SLASH_REGEX;
      else if ((b === "+" || b === "-") && b2 === b) reading = SLASH_UNSURE;
      else if (b === ">" && b2 === "=") reading = SLASH_REGEX;
      else if (b !== "" && "(,=:?[{&|+-*%~^;".includes(b)) reading = SLASH_REGEX;
      else if (b === '"' || b === "'" || b === "`") reading = SLASH_DIVIDES;
      else if (/[\p{L}\p{N}_$]/u.test(b)) {
        const word = /[\p{L}\p{N}_$]{1,12}$/u.exec(src.slice(Math.max(0, before - 11), before + 1))![0];
        const dotted = src[before - word.length] === ".";
        reading = /^\d/.test(word) || dotted ? SLASH_DIVIDES : REGEX_AFTER_WORD.has(word) ? SLASH_REGEX : UNSURE_AFTER_WORD.has(word) ? SLASH_UNSURE : SLASH_DIVIDES;
      } else if (b === "]") reading = SLASH_DIVIDES;
      if (reading === SLASH_REGEX) {
        const end = regexEnd(src, i, meter);
        if (end < 0) return AMBIGUOUS_SLASH;
        const plainlyRegex = "(,=:?[{;&|".includes(b) || (b === ">" && b2 === "=") || /[\p{L}_$]/u.test(b);
        if (!plainlyRegex && /["'`]/.test(src.slice(i + 1, end))) return AMBIGUOUS_SLASH;
        i = end + 1;
      } else if (reading === SLASH_UNSURE && slashLater(i)) return AMBIGUOUS_SLASH;
      else i++;
    } else {
      const inner = opener(src, i, lang);
      if (inner === null) return -1;
      if (inner) { stack.push(inner.spec); i += inner.len; } else i++;
    }
  }
  return -1;
}

interface Tokens { k: number[]; s: number[]; e: number[]; p: string[]; ind: number[] }

const OPS3 = new Set(["===", "!==", "**=", "<<=", ">>=", ">>>", "...", "??=", "||=", "&&=", "..="]);
const OPS2 = new Set(["=>", "==", "!=", "<=", ">=", ":=", "::", "->", "<-", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**", ".."]);
// After these a `/` starts a regular expression in JavaScript; after a value it divides.
const LISP_SYMBOL = "-?!*+<>=./&%";

/** The fragment as tokens, or why it has no sure reading as tokens (the quote is then withheld). */
function lex(src: string, lang: Lang, markup: boolean, meter: { steps: number }): Tokens | Withheld {
  const k: number[] = [], s: number[] = [], e: number[] = [], p: string[] = [], ind: number[] = [];
  const n = src.length;
  let indent = 0;
  // The last token that is neither a comment nor a line end, which is what the slash rule reads.
  let last = -1;
  // For each `(` still open, whether it opens an `if`, `while`, `for` or `with` header; and what the last `)` closed
  // (undefined when its `(` is above the copy).
  const headers: boolean[] = [];
  let closedHeader: boolean | undefined;
  // 383-R5-1: where a regular-expression scan that found no closing `/` stopped. A second unsure `/` inside that stretch
  // is refused instead of scanned again, so a line of `/[` costs one pass.
  let noRegexBefore = 0;
  // Why the lexer gave up. A scan that fails sets it before returning; everything else is an incomplete literal.
  let failed: Withheld = "incomplete-literal";
  // Whether another `/` follows on the line: one forward-only pointer per line, so asking at every `/` stays linear.
  let lineEnd = -1, slashAt = 0;
  const slashLater = (at: number): boolean => {
    if (at >= lineEnd) {
      lineEnd = src.indexOf("\n", at);
      if (lineEnd < 0) lineEnd = n;
      slashAt = at + 1;
    }
    slashAt = Math.max(slashAt, at + 1);
    while (slashAt < lineEnd && src[slashAt] !== "/") { meter.steps++; slashAt++; }
    return slashAt < lineEnd;
  };
  /** How the grammar reads a `/` after the tokens so far. */
  const slashReading = (): number => {
    if (last < 0) return SLASH_UNSURE;
    const kind = k[last]!;
    if (kind === NUM || kind === STR) return SLASH_DIVIDES;
    if (kind === WORD) {
      const word = src.slice(s[last]!, e[last]!);
      if (last > 0 && (p[last - 1] === "." || p[last - 1] === "?.")) return SLASH_DIVIDES;
      return REGEX_AFTER_WORD.has(word) ? SLASH_REGEX : UNSURE_AFTER_WORD.has(word) ? SLASH_UNSURE : SLASH_DIVIDES;
    }
    const mark = p[last]!;
    if (mark === "]") return SLASH_DIVIDES;
    if (mark === ")") return closedHeader === undefined ? SLASH_UNSURE : closedHeader ? SLASH_REGEX : SLASH_DIVIDES;
    if (UNSURE_AFTER_PUNCT.has(mark)) return SLASH_UNSURE;
    if (mark === "!") {
      // TypeScript's `value!` ends a value; a `!` after anything else negates what follows.
      const glued = last > 0 && e[last - 1] === s[last];
      const value = glued && (k[last - 1] === NUM || k[last - 1] === STR || p[last - 1] === ")" || p[last - 1] === "]" || p[last - 1] === "}"
        || (k[last - 1] === WORD && !REGEX_AFTER_WORD.has(src.slice(s[last - 1]!, e[last - 1]!))));
      return value ? SLASH_DIVIDES : SLASH_REGEX;
    }
    return SLASH_REGEX;
  };
  const push = (kind: number, from: number, to: number): void => {
    k.push(kind); s.push(from); e.push(to); ind.push(indent);
    p.push(kind === PUNCT ? src.slice(from, to) : "");
    if (kind === PUNCT && lang === "js") {
      const mark = p[p.length - 1];
      if (mark === "(") headers.push(last >= 0 && k[last] === WORD && CONTROL_HEADER.has(src.slice(s[last]!, e[last]!)) && !(last > 0 && p[last - 1] === "."));
      else if (mark === ")") closedHeader = headers.pop();
    }
    if (kind !== COMMENT && kind !== NL) last = k.length - 1;
  };
  const slashComments = lang !== "py" && lang !== "clojure";
  const lineComment = lang === "py" ? "#" : lang === "clojure" ? ";" : "//";
  const lisp = lang === "clojure";
  const isWord = (c: number, ch: string): boolean =>
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36 || c > 127 || (lisp && LISP_SYMBOL.includes(ch));
  const string = (from: number, bodyAt: number, spec: StrSpec): number => {
    const end = scanString(src, bodyAt, spec, lang, meter, slashLater);
    if (end >= 0) push(STR, from, end);
    else if (end === AMBIGUOUS_SLASH) failed = "ambiguous-slash";
    return end;
  };
  let i = 0;
  while (i < n) {
    meter.steps++;
    const c = src.charCodeAt(i);
    const ch = src[i]!;
    if (c === 10) {
      let j = i + 1, width = 0;
      for (; j < n; j++) {
        const d = src.charCodeAt(j);
        if (d === 32) width++; else if (d === 9) width += 8 - (width % 8); else break;
      }
      indent = width;
      push(NL, i, i + 1);
      i = j;
      continue;
    }
    if (c === 32 || c === 9 || c === 13 || c === 12) { i++; continue; }
    if (c === 92) {
      // A backslash before the line end joins the next line to this one.
      if (src[i + 1] === "\n") { i += 2; continue; }
      if (src[i + 1] === "\r" && src[i + 2] === "\n") { i += 3; continue; }
      // Clojure: a character literal, `\"` included.
      if (lisp) { push(PUNCT, i, Math.min(n, i + 2)); i += 2; continue; }
    }
    if (src.startsWith(lineComment, i)) {
      let end = src.indexOf("\n", i);
      if (end < 0) end = n;
      push(COMMENT, i, end);
      i = end;
      continue;
    }
    if (slashComments && ch === "/" && src[i + 1] === "*") {
      const end = blockCommentEnd(src, i, lang);
      if (end < 0) return failed;
      push(COMMENT, i, end);
      i = end;
      continue;
    }
    // A comment closer with no opener: the copy starts inside a block comment.
    if (slashComments && ch === "*" && src[i + 1] === "/") return failed;
    if (lang === "csharp" && (ch === "@" || ch === "$")) {
      const prefix = /(?:@\$?|\${1,16}@?)(?=")/y;
      prefix.lastIndex = i;
      const found = prefix.exec(src);
      if (found) {
        const at = i + found[0].length;
        const verbatim = found[0].includes("@");
        const raw = src.startsWith('"""', at);
        const opened = opener(src, at, lang);
        if (!opened) return failed;
        const spec: StrSpec = raw ? opened.spec
          : { close: '"', esc: !verbatim, lines: verbatim, dbl: verbatim, ...(found[0].includes("$") ? { hole: "{" } : {}) };
        i = string(i, at + opened.len, spec);
        if (i < 0) return failed;
        continue;
      }
      // A prefix run longer than this lexer follows: refused, not read as a word before a plain string.
      if (/[@$]{17}/y.test(src.slice(i, i + 17))) return failed;
    }
    if (lang === "rust" && ch === "'") {
      // A character literal closes after one character or one escape; anything else is a lifetime or a label.
      if (src[i + 1] === "\\") {
        i = string(i, i + 1, plain("'"));
        if (i < 0) return failed;
        continue;
      }
      const width = (src.codePointAt(i + 1) ?? 0) > 0xffff ? 2 : 1;
      if (src[i + 1] !== "'" && src[i + 1 + width] === "'") { push(STR, i, i + 2 + width); i += 2 + width; continue; }
      push(PUNCT, i, i + 1);
      i++;
      continue;
    }
    const opened = opener(src, i, lang);
    if (opened === null) return failed;
    if (opened) {
      i = string(i, i + opened.len, opened.spec);
      if (i < 0) return failed;
      continue;
    }
    if (lang === "js" && ch === "/") {
      const closingTag = /<\/[\p{L}\p{N}_$.:-]*>/uy;
      closingTag.lastIndex = i - 1;
      const reading = slashReading();
      if (markup && src[i - 1] === "<" && closingTag.test(src)) {
        // `</name>` written tight against its `<`: markup, where a `/` is neither operator.
      } else if (markup && src[i + 1] === ">" && reading !== SLASH_REGEX) {
        // `/>` after a value or a `}`: the end of a self-closing tag.
      } else if (reading !== SLASH_DIVIDES) {
        // An unsure `/` inside a stretch an earlier scan gave up on has no reading left to try.
        if (reading === SLASH_UNSURE && i < noRegexBefore) return "ambiguous-slash";
        const end = regexEnd(src, i, meter);
        if (end < 0) {
          // Where only a regular expression can stand, one that does not close on its line has no reading at all.
          if (reading === SLASH_REGEX) return "ambiguous-slash";
          const eol = src.indexOf("\n", i);
          noRegexBefore = eol < 0 ? n : eol;
        } else {
          // Unsure, and both readings fit: they agree only when the text between holds nothing that code would read
          // as a string, a bracket, a tag or the end of a statement.
          const body = src.slice(i + 1, end);
          if (reading === SLASH_UNSURE && /["'`()[\]{}<>;]/.test(body)) return "ambiguous-slash";
          // Read as a regular expression on the grammar's word. Where the token before it is not one of the few after
          // which a division is plainly out of the question, a quote mark inside still withholds the quote: the cost
          // of being wrong there is a string read out of step.
          const plainlyRegex = k[last] === WORD ? true : NO_DIVISION_AFTER.has(p[last]!);
          if (!plainlyRegex && /["'`]/.test(body)) return "ambiguous-slash";
          let stop = end + 1;
          while (stop < n && /[a-z]/.test(src[stop]!)) stop++;
          push(STR, i, stop);
          i = stop;
          continue;
        }
      }
    }
    if (isWord(c, ch)) {
      const number = c >= 48 && c <= 57;
      let j = i + 1;
      for (; j < n; j++) {
        meter.steps++;
        const d = src.charCodeAt(j);
        if (isWord(d, src[j]!)) continue;
        const digitNext = src.charCodeAt(j + 1) >= 48 && src.charCodeAt(j + 1) <= 57;
        // `1.5`, and the C++ digit separator in `1'000`.
        if (number && digitNext && (d === 46 || (lang === "c" && d === 39))) continue;
        break;
      }
      const word = src.slice(i, j);
      const next = src[j];
      // `${` outside a template: the copy starts inside one.
      if ((lang === "js" || lang === "kotlin" || lang === "dart") && word.endsWith("$") && next === "{") return failed;
      if (lang === "dart" && word === "r" && (next === '"' || next === "'")) {
        // A raw string: no escapes and no holes.
        const quote = opener(src, j, lang)!;
        i = string(i, j + quote.len, { close: quote.spec.close, esc: false, lines: quote.spec.lines });
        if (i < 0) return failed;
        continue;
      }
      if (lang === "py" && (next === '"' || next === "'") && /^[rbuft]{1,2}$/i.test(word)) {
        const quote = opener(src, j, lang)!;
        const spec: StrSpec = /[ft]/i.test(word) ? { ...quote!.spec, hole: "{" } : quote!.spec;
        i = string(i, j + quote!.len, spec);
        if (i < 0) return failed;
        continue;
      }
      if (lang === "rust" && /^(?:b|r|br|rb|c|cr)$/.test(word) && (next === '"' || next === "#" || (next === "'" && word === "b"))) {
        if (next === "'") {
          i = string(i, j + 1, plain("'"));
          if (i < 0) return failed;
          continue;
        }
        let hashes = 0;
        while (hashes <= MAX_DELIMITER && src[j + hashes] === "#") hashes++;
        if (src[j + hashes] === '"') {
          if (hashes > MAX_DELIMITER) return failed;
          const raw = word.includes("r");
          if (hashes === 0 || raw) {
            i = string(i, j + hashes + 1, raw ? { close: `"${"#".repeat(hashes)}`, esc: false, lines: true } : { close: '"', esc: true, lines: true });
            if (i < 0) return failed;
            continue;
          }
        }
      }
      if (lang === "c" && next === '"' && word.endsWith("R")) {
        // A C++ raw string: R"delimiter( … )delimiter".
        const head = /"([^\s()\\"]{0,16})\(/y;
        head.lastIndex = j;
        const found = head.exec(src);
        if (found) {
          const close = `)${found[1]}"`;
          const end = src.indexOf(close, j + found[0].length);
          if (end < 0) return failed;
          push(STR, i, end + close.length);
          i = end + close.length;
          continue;
        }
        // `R"` with a delimiter longer than the 16 characters C++ allows, before a `(`: refused, not read as a plain string.
        if (/"[^\s()\\"]{17}/y.test(src.slice(j, j + 18))) return failed;
      }
      push(number ? NUM : WORD, i, j);
      i = j;
      continue;
    }
    const three = src.slice(i, i + 3);
    const width = OPS3.has(three) ? 3 : OPS2.has(three.slice(0, 2)) ? 2 : 1;
    push(PUNCT, i, i + width);
    i += width;
  }
  return { k, s, e, p, ind };
}

// Frame kinds of the bracket walk.
const ROOT = 0, GROUP = 1, BLOCK = 2, ELEMENT = 3, TAG = 4, SUITE = 5;
// A closer the copy holds with no opener: the frame the copy starts inside.
const IN_ROUND = 11, IN_SQUARE = 12, IN_LISP_BRACE = 13;

/** A place statements live in: the fragment's top level, a brace block, or a Python suite. */
interface Context {
  /** The statement that holds this block; names in it govern every statement here. */
  parent: number;
  cur: number;
  prev: number;
  /** Open round and square brackets of the current statement. */
  depth: number;
  sig: number;
  first: number;
  /** The current statement starts `key:` or `key =`, so a comma may end it. */
  keyed: boolean;
  /** The current statement began after a comma. */
  comma: boolean;
  /** How the current statement last continued: 1 a word or literal, 2 `)` or `]`, 3 `}`, 4 `:`, 5 other punctuation. */
  last: number;
  /** No line end since the previous statement closed: a comment here trails that statement. */
  sameLine: boolean;
  indent: number;
  /** Python: the header statement whose suite the next line opens. */
  suite: number;
  /** The `case` or `default` label whose arm the statements after it belong to. */
  arm: number;
  /** An object passed as an argument or list element: a name in it also names the statement that holds the call. */
  up: number;
  /** The key separator the current statement starts with, when `keyed`. */
  sep: string;
  /** The current statement holds `new`: a brace after it opens an object initialiser. */
  creates: boolean;
  /** This block is an object: its opener follows `=`, `(`, `,`, `[`, `:` or `?`, or a `new` expression. */
  object: boolean;
  lineStart: boolean;
  /** Python, GitLab #2431: the decorator statement the next statement of this block belongs to, or -1. */
  decor: number;
  /** GitLab #2792: a block of a try or do chain, and whether a name has walked past it (carryName). */
  chain: boolean; carriedNamed: boolean; carriedCoded: boolean;
  /** GitLab #2792: the last token of the `do` chain the current statement holds, so a `;` before it does not end the statement; -1 for none. */
  joinUntil: number;
}

interface Frame { t: number; close: string; ctx?: Context; closing?: boolean; rejected?: boolean; start?: number }

const KEY_SEPARATOR = new Set([":", "=", "=>", ":=", "->"]);
// (d) A copy begins directly after the token that differs between the two files. When that token is a declared name,
// what follows it in these languages is punctuation (`=`, `:`, `(`), so an opening statement that starts with
// punctuation or a literal has its name outside the copy, and one that starts with a word carries its own. The words
// below never start a statement's own name: each hands on a value, or continues an expression, whose owner can sit
// above the copy. Go (a type follows the name) and JSX (an attribute follows the element name) are handled where the
// opening statement is judged.
const TAIL_WORD = new Set([
  "by", "as", "is", "in", "of", "to", "else", "elif", "extends", "implements", "where", "instanceof", "satisfies", "then",
  "and", "or", "not", "return", "yield", "throw", "await", "new", "case", "default", "catch", "finally", "until", "typeof",
  "delete", "void",
]);
const LISP_START = new Set(["ns", "def", "defn", "defn-", "defmacro", "defmethod", "defmulti", "deftest", "defonce", "defrecord", "defprotocol"]);
const JS_DIRECTIVE = new Set(["use client", "use server", "use strict", "use cache", "use asm", "use memo", "use no memo"]);
// After a block's `}` and a line end, these carry the statement on.
const CONTINUES = new Set(["else", "catch", "finally", "while", "from", "as", "satisfies", "instanceof", "in", "of", "is", "by", "where", "get", "set", "until"]);
const PYTHON_HEADER = new Set(["def", "class", "if", "elif", "else", "for", "while", "try", "except", "finally", "with", "async", "match", "case"]);

interface Walk {
  failed?: Withheld; unmatched: number[]; /** The first `}` with no opener in the copy, or -1. */ strayBrace: number; jsx: boolean; literals: number[]; parent: number[]; named: number[]; headless: boolean[]; alias: number[];
  /** GitLab #2493: as `named`, counting only a name in code (a word, a string, markup text), not one in a comment. */
  coded: number[];
  /** For a whole file: each literal token's statement, -1 for any other token. */ segOf?: Int32Array;
  /** For a whole file: the statement of every token that is not a line end (GitLab #2516), -1 for a line end and for markup text. */ stmtOf?: Int32Array;
}

/**
 * GitLab #2400, the tokens of a whole file. Nothing is above its first token, so no statement is taken to be opened
 * partway, and every bracket has to pair up by its end. `ends`, when the file's own parser supplied it, marks each token
 * that follows the end of a statement or of a class or interface member: statements then end there and at `;`, and no
 * line end is taken for one. `treeOf`, from the same parser, numbers the JSX tree each token is in, -1 outside one
 * (JSX_TREES below).
 */
interface WholeFile { ends?: Uint8Array; treeOf?: Int32Array }

/**
 * One pass over the tokens: groups them into statements and records each literal with its statement. `virtual` holds the
 * frames the copy starts inside (closers that had no opener on the first pass, innermost first); the first pass finds them.
 */
function walk(src: string, tokens: Tokens, lang: Lang, jsxFormat: boolean, virtual: number[] | undefined, jsxSeen: boolean, meter: { steps: number }, whole?: WholeFile): Walk {
  const { k, s, e, p, ind } = tokens;
  const count = k.length;
  const model = lang === "py" ? "offside" : lang === "go" ? "go" : lang === "clojure" ? "lisp" : "brace";
  const out: Walk = { unmatched: [], strayBrace: -1, jsx: false, literals: [], parent: [], named: [], headless: [], alias: [], coded: [] };
  const { parent, named, headless, alias, literals, coded } = out;
  const segOf = whole ? new Int32Array(count).fill(-1) : undefined;
  if (segOf) out.segOf = segOf;
  const stmtOf = whole ? new Int32Array(count).fill(-1) : undefined;
  if (stmtOf) out.stmtOf = stmtOf;
  const ends = whole?.ends;
  const treeOf = whole?.treeOf;
  // The statements a name inside the JSX tree now open names: those a string that named a credential would name where
  // the tree starts. `treeNamed`: this tree has named them already.
  let treeHolder = -1, treeUp = -1, treeNamed = false, treeCoded = false;
  /** A credential name at token `t`: when `t` is in a JSX tree, the statement that holds the tree is named for it. */
  const nameTree = (t: number, inComment = false): void => {
    if (treeOf === undefined || treeOf[t]! < 0) return;
    if (!treeNamed) {
      treeNamed = true;
      named[treeHolder]!++;
      if (treeUp >= 0) named[treeUp]!++;
    }
    if (!inComment && !treeCoded) {
      treeCoded = true;
      coded[treeHolder]!++;
      if (treeUp >= 0) coded[treeUp]!++;
    }
  };
  /** A credential name in code (not in a comment) names statement `id`. */
  const name = (id: number): void => { named[id]!++; coded[id]!++; carryName(false); };
  // The next token at or after each index that is neither a comment nor a line end.
  const nextSig = new Int32Array(count + 1).fill(-1);
  for (let t = count - 1; t >= 0; t--) nextSig[t] = k[t] === COMMENT || k[t] === NL ? nextSig[t + 1]! : t;

  // GitLab #2792 (operator ruling 2026-12-11): a `try` or `do` chain (with its `catch`, `finally` or `while` continuation)
  // names a credential when any statement inside it does. The chain is read from its blocks, not from how its statement
  // starts, since a `case` arm, a label, `else`, `val r =` or `return` can come before the `try`: a block is a chain's when
  // the word before its `{` is `try`, `do`, `catch` or `finally`, or the `)` before it closes the list of one of those (or of
  // a `when` filter), or the word after its `}` is `catch` or `finally` (and `while`, for a block the copy starts inside).
  // A name in such a block names the statement that holds the block, so the continuation's literals are hidden with it.
  // Over-hiding a whole arm is accepted; printing is not.
  const brace = model === "brace";
  const prevSig = new Int32Array(brace ? count : 0);
  const pairOf = new Int32Array(brace ? count : 0).fill(-1);
  const strays: number[] = [];
  if (brace) {
    const open: number[] = [];
    let before = -1;
    for (let t = 0; t < count; t++) {
      prevSig[t] = before;
      if (k[t] !== COMMENT && k[t] !== NL) before = t;
      if (k[t] !== PUNCT) continue;
      const c = p[t]!;
      if (c === "(" || c === "[" || c === "{") open.push(t);
      else if (c === ")" || c === "]" || c === "}") {
        const want = c === ")" ? "(" : c === "]" ? "[" : "{";
        if (open.length > 0 && p[open[open.length - 1]!] === want) { const o = open.pop()!; pairOf[o] = t; pairOf[t] = o; }
        else if (open.length === 0) strays.push(t);
      }
    }
  }
  // A `do` whose body is not a plain block (`do if (a) { … } while (c);`, `do x(); while (c);`) is one chain from the `do` to
  // the `;` after its `while (…)`: `doEnd` is that last token, `inDo` counts the chains that hold a token. The `while` that
  // belongs to a `do` is the first one at its bracket level that does not start a loop of its own: one after `else`, `do`,
  // `:` or the `)` that closes an `if`, `for` or `while` header, or one whose condition is followed by a `{`. A `while (` the
  // copy ends inside has no `)`: it ends the chain at the end of the copy. A `while` after the `)` of a call (`do f()` and
  // a line end, with no `;`) is the `do`'s. Reading one wrongly can only end a chain early, in code that is hard to write.
  const HEADER_WORDS = ["if", "for", "while", "foreach", "switch", "with", "using", "lock", "synchronized", "fixed", "unless"];
  const doEnd = new Int32Array(brace ? count : 0).fill(-1);
  const inDo = new Int32Array(brace ? count + 1 : 0);
  if (brace) {
    const raw = (t: number): string => (k[t] === WORD ? (lang === "apex" ? src.slice(s[t]!, e[t]!).toLowerCase() : src.slice(s[t]!, e[t]!)) : "");
    const levels: number[] = [];
    const dos: number[] = [];
    for (let t = 0; t < count; t++) {
      if (k[t] === PUNCT) {
        if (pairOf[t]! > t || (pairOf[t]! < 0 && (p[t] === "(" || p[t] === "[" || p[t] === "{"))) levels.push(dos.length);
        else if (pairOf[t]! >= 0 && pairOf[t]! < t) dos.length = levels.pop() ?? 0;
        continue;
      }
      const word = raw(t);
      if (word === "do") { dos.push(t); continue; }
      if (word !== "while" || dos.length <= (levels.length > 0 ? levels[levels.length - 1]! : 0)) continue;
      const open = nextSig[t + 1]!;
      const hasOpen = open >= 0 && k[open] === PUNCT && p[open] === "(";
      const close = hasOpen ? pairOf[open]! : -1;
      const after = close >= 0 ? nextSig[close + 1]! : -1;
      const before = prevSig[t]!;
      const header = before >= 0 && k[before] === PUNCT && p[before] === ")" && pairOf[before]! >= 0 && HEADER_WORDS.includes(raw(prevSig[pairOf[before]!]!));
      const loop = !hasOpen || raw(before) === "else" || raw(before) === "do" || (k[before] === PUNCT && p[before] === ":") || header
        || (after >= 0 && k[after] === PUNCT && p[after] === "{");
      if (loop) continue;
      const start = dos.pop()!;
      const end = hasOpen && close < 0 ? count - 1 : after >= 0 && k[after] === PUNCT && p[after] === ";" ? after : close;
      doEnd[start] = end;
      inDo[start]!++;
      inDo[end + 1]!--;
    }
    for (let t = 1; t <= count; t++) inDo[t] = inDo[t]! + inDo[t - 1]!;
  }
  const wordIs = (t: number, words: readonly string[]): boolean => t >= 0 && k[t] === WORD && words.includes(keyword(t));
  const CHAIN_BEFORE = ["try", "do", "catch", "finally"];
  /** Whether the block opened by the `{` at `t` is one of a try or do chain. */
  const chainBlock = (t: number): boolean => {
    const before = prevSig[t]!;
    if (wordIs(before, CHAIN_BEFORE)) return true;
    if (inDo[t]! > 0) return true;
    if (before >= 0 && k[before] === PUNCT && p[before] === ")" && pairOf[before]! >= 0) {
      const head = prevSig[pairOf[before]!]!;
      if (wordIs(head, ["try", "catch"])) return true;
      // C#: `catch (E e) when (ok) {`.
      if (wordIs(head, ["when"]) && prevSig[head]! >= 0 && k[prevSig[head]!] === PUNCT && p[prevSig[head]!] === ")" && pairOf[prevSig[head]!]! >= 0 && wordIs(prevSig[pairOf[prevSig[head]!]!]!, ["catch"])) return true;
    }
    const close = pairOf[t]!;
    return close >= 0 && wordIs(nextSig[close + 1]!, ["catch", "finally"]);
  };
  /** The block a copy starts inside, whose `}` is the `v`th closer the copy holds with no opener. */
  const chainVirtual = (v: number): boolean => v < strays.length && p[strays[v]!] === "}" && wordIs(nextSig[strays[v]! + 1]!, ["catch", "finally", "while"]);
  // A name walks the open blocks from the innermost out and stops at the first one an earlier name already walked past, so
  // the walks of a whole file add up to one visit per block.
  const carryName = (inComment: boolean): void => {
    if (!brace) return;
    for (let i = contexts.length - 1; i >= 1; i--) {
      meter.steps++;
      const block = contexts[i]!;
      if (inComment ? block.carriedNamed : block.carriedCoded) break;
      if (block.chain && block.parent >= 0) {
        if (!block.carriedNamed) named[block.parent]!++;
        if (!inComment) coded[block.parent]!++;
      }
      block.carriedNamed = true;
      if (!inComment) block.carriedCoded = true;
    }
  };

  const wordCache = new Map<string, boolean>();
  const isName = (word: string): boolean => {
    let known = wordCache.get(word);
    if (known === undefined) { known = credentialName(word); wordCache.set(word, known); }
    return known;
  };
  const text = (t: number): string => src.slice(s[t]!, e[t]!);
  // GitLab #2401: Apex keywords are case-insensitive (`NEW`, `Return`, `ELSE`). Every comparison of a word with a keyword
  // below reads it through `keyword`: the `case` and `default` labels, TAIL_WORD, `new` and CONTINUES. A name is read as
  // written (credentialName), and `extends` (JSX tags) and PYTHON_HEADER belong to languages that are case-sensitive.
  const keyword = (t: number): string => (lang === "apex" ? text(t).toLowerCase() : text(t));
  const newContext = (parentSeg: number): Context =>
    ({ parent: parentSeg, cur: -1, prev: -1, depth: 0, sig: 0, first: -1, keyed: false, comma: false, last: 0, sameLine: false, indent: 0, suite: -1, arm: -1, up: -1, sep: "", creates: false, object: false, lineStart: false, decor: -1, chain: false, carriedNamed: false, carriedCoded: false, joinUntil: -1 });
  const newSeg = (parentSeg: number): number => { parent.push(parentSeg); named.push(0); coded.push(0); headless.push(false); alias.push(-1); return parent.length - 1; };
  const frames: Frame[] = [{ t: ROOT, close: "", ctx: newContext(-1) }];
  const contexts: Context[] = [frames[0]!.ctx!];
  let ctx = contexts[0]!;
  let top = frames[0]!;
  const pushFrame = (frame: Frame): void => { frames.push(frame); top = frame; if (frame.ctx) { contexts.push(frame.ctx); ctx = frame.ctx; } };
  const popFrame = (): void => {
    const frame = frames.pop()!;
    if (frame.ctx) { contexts.pop(); ctx = contexts[contexts.length - 1]!; }
    top = frames[frames.length - 1]!;
  };
  const endSeg = (byComma: boolean): void => {
    if (ctx.cur >= 0) {
      // An entry after a comma that does not start with its own key belongs to the entry before it.
      if (ctx.comma && !ctx.keyed && ctx.prev >= 0) alias[ctx.cur] = ctx.prev; else ctx.prev = ctx.cur;
      ctx.cur = -1;
      ctx.joinUntil = -1;
      ctx.sameLine = true;
    }
    ctx.comma = byComma;
  };
  /** The current statement, opened if need be. `t` is the token that opens it. */
  const seg = (t: number): number => {
    if (ctx.cur >= 0) return ctx.cur;
    if (ctx.lineStart) {
      ctx.lineStart = false;
      const at = nextSig[t]!;
      if (at >= 0) {
        if (ctx.suite >= 0) {
          const header = ctx.suite;
          ctx.suite = -1;
          pushFrame({ t: SUITE, close: "", ctx: { ...newContext(header), indent: ind[at]! } });
        } else {
          while (top.t === SUITE && ind[at]! < ctx.indent) popFrame();
        }
      }
    }
    // A `case` label owns the statements of its arm, up to the next label or the end of the block.
    const lead = nextSig[t]!;
    const label = model !== "lisp" && model !== "offside" && lead >= 0 && k[lead] === WORD && (keyword(lead) === "case" || keyword(lead) === "default");
    ctx.cur = newSeg(label || ctx.arm < 0 ? ctx.parent : ctx.arm);
    if (label) ctx.arm = ctx.cur;
    // GitLab #2431: a Python decorator is part of the function or class it sits on, as a Java annotation is. Stacked
    // decorators chain, so the whole run shares one set of names with the declaration and its suite below.
    if (ctx.decor >= 0) { alias[ctx.cur] = ctx.decor; ctx.decor = -1; }
    ctx.sig = 0; ctx.first = -1; ctx.keyed = false; ctx.last = 0; ctx.creates = false;
    return ctx.cur;
  };

  let firstSeg = -1;
  let pinned = -1;
  if (virtual) {
    for (let v = virtual.length - 1; v >= 0; v--) {
      const holder = seg(0);
      if (virtual[v] === BLOCK) pushFrame({ t: BLOCK, close: "}", ctx: { ...newContext(holder), chain: brace && chainVirtual(v) } });
      else if (virtual[v] === ELEMENT) pushFrame({ t: ELEMENT, close: "" });
      else {
        // The copy starts inside a call or a list: the statement around it has its name outside the copy.
        headless[holder] = true;
        pinned = holder;
        pushFrame({ t: GROUP, close: virtual[v] === IN_ROUND ? ")" : virtual[v] === IN_SQUARE ? "]" : "}" });
        ctx.depth++;
      }
    }
  }

  // A whole file has no opening statement to judge: the first token of the file starts its first statement.
  let seenSig = whole !== undefined;
  let directive = false;
  /** Book-keeping for a token that is neither a comment nor a line end. */
  const sig = (t: number, how: number): void => {
    const id = seg(t);
    if (stmtOf) stmtOf[t] = id;
    ctx.sig++;
    if (ctx.sig === 1) ctx.first = t;
    else if (ctx.sig === 2) {
      ctx.keyed = k[ctx.first]! !== PUNCT && k[t] === PUNCT && KEY_SEPARATOR.has(p[t]!);
      ctx.sep = p[t]!;
    }
    ctx.last = how;
    if (seenSig) return;
    seenSig = true;
    firstSeg = id;
    // (d) The opening statement: its name is taken to be outside the copy unless it starts as a statement does.
    const next = t + 1 < count ? t + 1 : -1;
    const adjacent = next >= 0 && s[next] === e[t];
    let own = false;
    if (k[t] === WORD) {
      // Go: `string = "…"` and `time.Duration = 5` can be the type and value left of a declaration whose name differs.
      let after = t + 1;
      while (lang === "go" && p[after] === "." && k[after + 1] === WORD) after += 2;
      const goTypedTail = lang === "go" && p[after] === "=";
      // JSX: `value="…"` can be an attribute of an element whose name, or whose credential-named attribute, differs.
      const attributeTail = jsxFormat && adjacent && p[next] === "=" && s[next + 1] === e[next];
      own = !TAIL_WORD.has(keyword(t)) && !goTypedTail && !attributeTail;
    }
    else if (k[t] === PUNCT && p[t] === "@") own = model !== "lisp" && adjacent && k[next] === WORD;
    else if (k[t] === PUNCT && p[t] === "#") own = (lang === "c" || lang === "rust" || lang === "csharp") && adjacent;
    else if (k[t] === PUNCT && p[t] === "(") own = model === "lisp" && adjacent && k[next] === WORD && LISP_START.has(text(next));
    else if (k[t] === STR && lang === "js" && JS_DIRECTIVE.has(src.slice(s[t]! + 1, e[t]! - 1))) { own = true; directive = true; }
    if (!own) headless[id] = true;
  };

  // JSX text: the tokens between tags and `{}` containers, hidden as one literal.
  let runFrom = -1, runTo = -1, runWord = false;
  const flushRun = (t: number): void => {
    if (runFrom >= 0 && runWord) {
      const id = seg(t);
      if (credentialName(src.slice(runFrom, runTo))) name(id);
      literals.push(runFrom, runTo, id);
    }
    runFrom = -1;
    runWord = false;
  };
  let previousWord = -1;

  for (let t = 0; t < count; t++) {
    meter.steps++;
    const kind = k[t]!;
    const punct = p[t]!;
    // The parser's word that a statement ended before this token. A comment or line end can be that token, so a
    // comment on the statement's own line still trails it.
    if (ends !== undefined && ends[t] === 1 && (top.t === ROOT || top.t === BLOCK) && ctx.depth === 0) endSeg(false);
    if (directive && seenSig && kind !== COMMENT && kind !== NL) {
      // A directive is a whole statement, with or without its semicolon.
      directive = false;
      if (punct === ";") { sig(t, 5); endSeg(false); continue; }
      endSeg(false);
    }
    if (treeOf !== undefined && treeOf[t]! >= 0 && (t === 0 || treeOf[t - 1] !== treeOf[t])) {
      // A JSX tree starts at this token. It stands in its statement as one value: `up` and the entry rule are the
      // two ways a string here would name a statement besides its own (see STR below).
      treeHolder = seg(t);
      treeNamed = false;
      treeCoded = false;
      treeUp = ctx.up >= 0 ? ctx.up : top.t === BLOCK && ctx.keyed && (ctx.sep === ":" || ctx.object) && ctx.parent >= 0 ? ctx.parent : -1;
    }
    if (top.t === TAG) {
      const fits = kind === WORD || kind === STR || kind === NL || kind === COMMENT || punct === "." || punct === "-" || punct === ":" || punct === "=" || punct === "/" || punct === "{" || punct === ">";
      if (!fits) {
        // Not a tag after all: `a <b && c`. Read as the operator it is.
        popFrame();
      } else if (punct === ">") {
        const tag = top;
        popFrame();
        sig(t, 5);
        out.jsx = true;
        if (tag.closing) {
          // (`top` was narrowed to the tag above; popFrame has since moved it.)
          const under = frames[frames.length - 1]!.t;
          if (under === ELEMENT) popFrame();
          else if (under === ROOT && !virtual) out.unmatched.push(ELEMENT);
          // An element closing while a bracket opened in its text is still open, or with nothing left to close.
          else { out.failed = "unpaired-brackets"; return out; }
        } else {
          const selfClosing = t - 1 > tag.start! && p[t - 1] === "/";
          // The opening statement starts at a whole element, which carries its own name.
          if (tag.start === nextSig[0] && firstSeg >= 0 && firstSeg !== pinned) headless[firstSeg] = false;
          const call = t + 1 < count && p[t + 1] === "(" && s[t + 1] === e[t];
          if (!selfClosing && !tag.rejected && !call) pushFrame({ t: ELEMENT, close: "" });
        }
        continue;
      } else if (kind === WORD && text(t) === "extends") top.rejected = true;
    }
    if (jsxFormat && punct === "<" && t + 1 < count && s[t + 1] === e[t] && (k[t + 1] === WORD || p[t + 1] === ">" || p[t + 1] === "/")) {
      const closing = p[t + 1] === "/";
      const before = s[t]! > 0 ? src[s[t]! - 1]! : " ";
      if (closing || !/[\p{L}\p{N}_$)\]]/u.test(before)) {
        if (top.t === ELEMENT) flushRun(t);
        // A tag opens the statement like any first token; it is cleared of `headless` when it closes as an element.
        sig(t, 5);
        pushFrame({ t: TAG, close: "", closing, start: t });
        continue;
      }
    }
    if (top.t === ELEMENT && punct !== "{" && punct !== "}") {
      // Markup text: only a tag and a `{}` container are structure here. A quote mark in it is plain text, and the
      // lexer has read it as a string (or, after a comma, a `/` as a regular expression): from there on its strings
      // are out of step with the text's, so the quote is withheld.
      if (kind === STR) { out.failed = "markup-quote"; return out; }
      if (kind !== NL && kind !== COMMENT && !seenSig) {
        // The copy opens in the text of an element whose tag, and so whose name, is outside it.
        sig(t, 5);
        headless[firstSeg] = true;
      }
      if (runFrom < 0) { if (kind === NL) continue; runFrom = s[t]!; }
      if (kind !== NL) runTo = e[t]!;
      if (kind === WORD || kind === NUM || kind === STR || kind === COMMENT) runWord = true;
      continue;
    }
    if (top.t === ELEMENT) flushRun(t);
    if (kind === NL) {
      if (top.t === TAG) continue;
      const open = (top.t === ROOT || top.t === BLOCK || top.t === SUITE) && ctx.depth === 0;
      if (open && ctx.cur >= 0 && ctx.sig > 0) {
        const at = nextSig[t]!;
        const nextPunct = at >= 0 && k[at] === PUNCT ? p[at]! : "";
        let split = false;
        if ((lang === "c" || lang === "csharp") && k[ctx.first] === PUNCT && p[ctx.first] === "#") {
          // A preprocessor line ends at its line end.
          split = true;
        } else if (model === "brace") {
          split = ends === undefined && ctx.last === 3 && !jsxSeen && !out.jsx && (at < 0 || (k[at] === WORD && !CONTINUES.has(keyword(at))) || nextPunct === "@" || nextPunct === "#");
        } else if (model === "go") {
          split = ctx.last >= 1 && ctx.last <= 3 && (nextPunct === "" || nextPunct === "(" || nextPunct === "[" || nextPunct === "{");
        } else if (model === "lisp") {
          split = top.t === ROOT;
        } else if (top.t !== BLOCK) {
          if (ctx.last === 4) {
            // A line that ends in `:` is a block header when it starts with a block keyword, or when the copy starts
            // partway through it. Any other trailing colon (a wrapped dictionary value) carries on.
            split = (k[ctx.first] === WORD && PYTHON_HEADER.has(text(ctx.first))) || ctx.cur === firstSeg;
            if (split) ctx.suite = ctx.cur;
          } else {
            split = ctx.last >= 1 && ctx.last <= 3 && (nextPunct === "" || nextPunct === "@" || nextPunct === "(" || nextPunct === "[" || nextPunct === "{");
          }
        }
        if (split) {
          const suite = ctx.suite;
          const decorator = model === "offside" && k[ctx.first] === PUNCT && p[ctx.first] === "@" ? ctx.cur : -1;
          endSeg(false);
          ctx.suite = suite;
          ctx.decor = decorator;
          if (model === "offside") ctx.lineStart = true;
        }
      }
      ctx.sameLine = false;
      previousWord = -1;
      continue;
    }
    if (kind === COMMENT) {
      // `value; // the api key`: a comment on the line of the statement before it describes that statement. Any other
      // comment leads the statement after it.
      const id = ctx.cur < 0 && ctx.sameLine && ctx.prev >= 0 ? ctx.prev : seg(t);
      if (credentialName(text(t))) { named[id]!++; carryName(true); nameTree(t, true); }
      literals.push(s[t]!, e[t]!, id);
      if (segOf) segOf[t] = id;
      if (stmtOf) stmtOf[t] = id;
      continue;
    }
    if (kind === WORD) {
      sig(t, 1);
      const word = text(t);
      if (keyword(t) === "new") ctx.creates = true;
      if (brace && doEnd[t]! > ctx.joinUntil) ctx.joinUntil = doEnd[t]!;
      // `signing key` and `api-key` are two words to the lexer and one name to a reader.
      const pair = previousWord >= 0 && (previousWord === t - 1 || (previousWord === t - 2 && p[t - 1] === "-"));
      if (isName(word) || (pair && isName(`${text(previousWord)} ${word}`))) {
        name(ctx.cur);
        if (ctx.up >= 0) name(ctx.up);
        nameTree(t);
      }
      previousWord = t;
      continue;
    }
    if (kind === STR || kind === NUM) {
      // A markup attribute has no escapes: `title="C:\"` ends at its second quote, which the lexer read past.
      if (kind === STR && top.t === TAG && text(t).includes("\\")) { out.failed = "markup-quote"; return out; }
      sig(t, 1);
      if (kind === STR && credentialName(text(t))) {
        nameTree(t);
        name(ctx.cur);
        if (ctx.up >= 0) name(ctx.up);
        // `{ name: "API_KEY", value: "…" }`: a string that names a credential as the VALUE of an object's entry labels
        // the entries beside it, so the statement that holds the object is named too. As a key it names its own entry.
        else if (top.t === BLOCK && ctx.keyed && ctx.first !== t && (ctx.sep === ":" || ctx.object) && ctx.parent >= 0) name(ctx.parent);
      }
      literals.push(s[t]!, e[t]!, ctx.cur);
      if (segOf) segOf[t] = ctx.cur;
      continue;
    }
    if (punct !== "-") previousWord = -1;
    if (punct === "(" || punct === "[" || (punct === "{" && model === "lisp")) {
      sig(t, 5);
      pushFrame({ t: GROUP, close: punct === "(" ? ")" : punct === "[" ? "]" : "}" });
      ctx.depth++;
      continue;
    }
    if (punct === "{") {
      // `call({ password }, "…")`: an object written as an argument or a list element shares the call's argument list.
      const before = t > 0 && k[t - 1] === PUNCT ? p[t - 1]! : "";
      const argument = ctx.depth > 0 && (before === "(" || before === "," || before === "[");
      sig(t, 5);
      const object = ctx.creates || before === "=" || before === "(" || before === "," || before === "[" || before === ":" || before === "?";
      pushFrame({ t: BLOCK, close: "}", ctx: { ...newContext(ctx.cur), up: argument ? ctx.cur : -1, object, chain: brace && chainBlock(t) } });
      continue;
    }
    if (punct === ")" || punct === "]" || punct === "}") {
      // An element still open at a closing brace was no element: `<T extends U>` in a signature.
      while (top.t === ELEMENT || top.t === TAG) popFrame();
      if (top.t === ROOT || top.t === SUITE) {
        // A closer with no opener in the copy: the copy starts inside that bracket. A whole file starts inside none.
        if (virtual || whole) { out.failed = "unpaired-brackets"; return out; }
        out.unmatched.push(punct === ")" ? IN_ROUND : punct === "]" ? IN_SQUARE : model === "lisp" ? IN_LISP_BRACE : BLOCK);
        if (punct === "}" && out.strayBrace < 0) out.strayBrace = t;
        endSeg(false);
        continue;
      }
      if (top.close !== punct) { out.failed = "unpaired-brackets"; return out; }
      if (top.t === BLOCK) {
        endSeg(false);
        popFrame();
        sig(t, 3);
      } else {
        popFrame();
        ctx.depth--;
        sig(t, 2);
      }
      continue;
    }
    const atStatementLevel = (top.t === ROOT || top.t === BLOCK || top.t === SUITE) && ctx.depth === 0;
    if (punct === ";" && model !== "lisp" && atStatementLevel) {
      sig(t, 5);
      if (t < ctx.joinUntil) continue;
      endSeg(false);
      continue;
    }
    if (punct === "," && top.t === BLOCK && ctx.depth === 0 && ctx.cur >= 0) {
      // Entries of a keyed literal are statements of their own; positional entries (`{"password", "…"}`) stay together.
      if (ctx.keyed || ctx.comma) { endSeg(true); continue; }
    }
    sig(t, punct === ":" ? 4 : 5);
  }
  if (top.t === ELEMENT) flushRun(count - 1);
  // A copy may end inside a bracket; a file that does has brackets this pass did not pair.
  if (whole && frames.some((frame) => frame.t === GROUP || frame.t === BLOCK)) out.failed = "unpaired-brackets";
  return out;
}

/**
 * Why each statement's literals are hidden: 1 a name in it or around it, 2 an opening statement with no name. `named` is the
 * count read (the walk's own, or its `coded` count, GitLab #2493); it is merged across aliases in place, so a count is read once.
 */
function reasonsOf(walked: Walk, meter: { steps: number }, named = walked.named): (id: number) => number {
  const { parent, headless, alias } = walked;
  const total = parent.length;
  const rep = new Int32Array(total);
  for (let id = 0; id < total; id++) {
    rep[id] = alias[id]! >= 0 ? rep[alias[id]!]! : id;
    if (rep[id] !== id) { named[rep[id]!]! += named[id]!; if (headless[id]) headless[rep[id]!] = true; }
  }
  const why = new Int8Array(total).fill(-1);
  const pending: number[] = [];
  return (id) => {
    let at = rep[id]!;
    while (why[at] === -1) {
      pending.push(at);
      if (parent[at]! < 0) break;
      at = rep[parent[at]!]!;
    }
    let inherited = why[at] === -1 ? 0 : why[at]!;
    while (pending.length > 0) {
      const next = pending.pop()!;
      meter.steps++;
      inherited |= (named[next]! > 0 ? 1 : 0) | (headless[next] ? 2 : 0);
      why[next] = inherited;
    }
    return inherited;
  };
}

// GitLab #2330, ruling 5 (2026-11-30): the JavaScript family quotes no text. Three security rounds each found another
// way to read a `/` wrongly (383-S6-1, 383-S7-1, 383-S8-1: a reserved-word property cut off from its `.` by a comment,
// a regular expression opening a `for await` body), and markup text in a copy that shows none of its element's tags
// reads as code. The ruling's answer to a further leak was no further patch. So:
//   javascript (.js, .mjs, .cjs, .es, .es6), jsx, tsx: a format that can mix markup with code;
//   typescript (.ts, .mts, .cts): no markup, and a `/` that starts either a division or a regular expression.
// GitLab #2400 settles both questions another way: when the two files are readable, TypeScript's own parser says
// where every string, template, regular expression and piece of markup text is (scriptTokens below), and these four
// formats are quoted from that reading. This table is what they get when a file is not readable. readCodeClone's own
// reading of the four (the slash rule, the markup reading) is still here and still tested, and no finding reaches it.
const WITHHELD_BY_FORMAT: Readonly<Record<string, Withheld>> = {
  javascript: "markup-format", jsx: "markup-format", tsx: "markup-format", typescript: "slash-format",
  // GitLab #2401, rounds 1 and 2: the three formats added there are quoted from the two files read whole. Each round found
  // a place where jscpd's tokenizer and the language disagree about where a string or comment ends (MEASURED 2026-12-10,
  // @jscpd/tokenizer 4.2.6): Dart splits a one-line string at a same-quote string in a `${}` hole, honours a backslash in a
  // raw `r'...'` string and ends a nested comment at its first `*/`; apex ends a SOQL `[...]` token at the first `]` even inside a string. A copy can start
  // inside what the language reads as one string or comment, and from the copied text alone that start is not visible;
  // read from the files it is a partial literal.
  dart: "text-only-format", solidity: "text-only-format", apex: "text-only-format",
};

/**
 * What a clone finding may quote of a clone's text when only the copied text is known: undefined when `format` is not a
 * code format this module reads, a withheld quote for a format on WITHHELD_BY_FORMAT, and otherwise what the rule
 * answers (readCodeClone). `byPath`: a file the clone is in has a path that names a credential (quoteClones).
 */
export function quoteCodeClone(fragment: string, format: string | undefined, byPath = false): CloneQuote | undefined {
  if (format === undefined || !Object.hasOwn(FORMATS, format)) return undefined;
  const byFormat = Object.hasOwn(WITHHELD_BY_FORMAT, format) ? WITHHELD_BY_FORMAT[format] : undefined;
  return byFormat ? { withheld: byFormat, named: -1, headless: -1 } : readCodeClone(fragment, format, undefined, byPath);
}

/**
 * The rule itself: the quotable text of a code clone in any format with a lexer here, the JavaScript family included
 * (see WITHHELD_BY_FORMAT for why a finding no longer asks for those). `meter.steps` counts the work done, so a test can
 * show it grows in step with the input. With `byPath` every string, number and comment is hidden, whatever its
 * statement names, and a quote that is withheld stays withheld.
 */
export function readCodeClone(fragment: string, format: string | undefined, meter: { steps: number } = { steps: 0 }, byPath = false): CloneQuote | undefined {
  if (format === undefined || !Object.hasOwn(FORMATS, format)) return undefined;
  const { lang, jsx } = FORMATS[format]!;
  const markup = jsx === true;
  const tokens = lex(fragment, lang, markup, meter);
  if (typeof tokens === "string") return { withheld: tokens, named: -1, headless: -1 };
  const probe = walk(fragment, tokens, lang, markup, undefined, false, meter);
  if (probe.failed) return { withheld: probe.failed, named: -1, headless: -1 };
  const runsOverLines = RUNS_OVER_LINES[lang];
  const isLongLiteral = (at: number): boolean => runsOverLines !== undefined && tokens.k[at] === STR && runsOverLines.test(fragment.slice(tokens.s[at]!, tokens.s[at]! + 8));
  if (runsOverLines) {
    // Where a reading "the copy starts inside an interpolation" would have the interpolation end or begin.
    const opening = tokens.k.findIndex((kind) => kind !== COMMENT && kind !== NL);
    const atOpener = opening >= 0 && (lang === "kotlin" || lang === "dart"
      ? tokens.k[opening] === WORD && fragment[tokens.s[opening]!] === "$"
      : (lang === "py" || lang === "csharp") && tokens.p[opening] === "{");
    // The copy starts AT such a literal: its first mark may be the closing one of a string that began above the copy
    // (the text before it differs between the files), and then everything after is read out of step.
    if (probe.strayBrace < 0 && opening >= 0 && isLongLiteral(opening)) return { withheld: "uncertain-start-at-opener", named: -1, headless: -1 };
    const from = probe.strayBrace >= 0 ? probe.strayBrace : atOpener ? opening : -1;
    if (from >= 0) {
      for (let t = from + 1; t < tokens.k.length; t++) {
        meter.steps++;
        if (isLongLiteral(t)) {
          return { withheld: probe.strayBrace >= 0 ? "uncertain-start" : "uncertain-start-at-opener", named: -1, headless: -1 };
        }
      }
    }
  }
  if (runsOverLines) {
    // 383-S7-1, the backstop. Every way found of reading a copy's strings out of step and still ending cleanly had the
    // copy end at the mark the lexer took for the close of its last long literal: read in step, that mark opens a
    // string that runs on below the copy. MEASURED 2026-11-30 with real jscpd: a clone that ends inside a template
    // ends after the first piece of its text (`…const last = \`tail staging text `), so plain words after that mark
    // count as the same shape. Whatever put the reading out of step, this shape withholds the quote.
    let closing = tokens.k.length - 1;
    while (closing >= 0 && tokens.k[closing] !== STR && tokens.k[closing] !== PUNCT) closing--;
    if (closing >= 0 && isLongLiteral(closing)) return { withheld: "ends-at-literal", named: -1, headless: -1 };
  }
  const walked = walk(fragment, tokens, lang, markup, probe.unmatched, probe.jsx, meter);
  if (walked.failed) return { withheld: walked.failed, named: -1, headless: -1 };
  const { literals } = walked;
  const reason = reasonsOf(walked, meter);
  const parts: string[] = [];
  let from = 0, length = 0, firstNamed = -1, firstHeadless = -1, firstByPath = -1;
  for (let l = 0; l < literals.length; l += 3) {
    meter.steps++;
    const start = literals[l]!, end = literals[l + 1]!;
    const because = byPath ? 4 : reason(literals[l + 2]!);
    if (because === 0 || start < from) continue;
    parts.push(fragment.slice(from, start), REDACTED);
    length += start - from;
    if (because & 4) { if (firstByPath < 0) firstByPath = length; }
    else if (because & 1) { if (firstNamed < 0) firstNamed = length; } else if (firstHeadless < 0) firstHeadless = length;
    length += REDACTED.length;
    from = end;
  }
  parts.push(fragment.slice(from));
  return { text: parts.join(""), named: firstNamed, headless: firstHeadless, ...(firstByPath >= 0 ? { path: firstByPath } : {}) };
}

// ---- GitLab #2400: the two files a clone names ----------------------------------------------------------------------
//
// What jscpd's report says of a clone (MEASURED 2026-11-30 on jscpd 4.3.0, @jscpd/core 4.2.5 and @jscpd/tokenizer 4.2.6,
// by reading their code and by running them): the first file's copied text (`fragment`), the two file names, and where
// each copy starts, as a 1-based line and a 1-based column counted in UTF-16 units from the last `\n`. Four things
// about it shape what follows.
//   - A fragment runs ONE TOKEN PAST the last token the two copies share: TokensMap.next hands the detector
//     `tokens[position + minTokens]` as a frame's end. MEASURED: two copies followed by `after = 1` and `after = 2`
//     gave a fragment ending `after = 1`.
//   - The second copy's END is not its own. The detector extends a clone while each next frame is in its store and
//     takes the second copy's end from whichever stored frame matched, which can sit elsewhere in that file or in a
//     third one. MEASURED: of four similar files, one clone's second copy was reported to end a line early, in the
//     middle of an indent. So the first file's text can run on past what the second file holds.
//   - Token values are compared, so as far as the copies do match they hold the same names, strings, numbers and
//     (unless the client set jscpd's `weak` mode) comments, up to letter case when the client set `ignoreCase`. Line
//     ends and indentation are not compared.
//   - Three or more matching copies are reported as PAIRS, and nothing in the report says they are one group: the
//     detector keeps the first copy of each frame it meets and pairs every later copy with a copy before it. MEASURED
//     (review 404-R2-1, and again here): copies A, B and C gave A-B and C-B, two clones that name the same lines of B.
// So the first copy is found in its file by its own text at the reported place, the second by its start alone, and what
// the second file's reading says is applied to the quoted text only as far as the two copies' tokens agree, counted
// from their starts. Past that point the quoted text is the first file's alone, and the first file's reading judges it.
// And what a file says of a literal holds for every clone that copies that literal, through however many pairs
// (TokenIds, sameLiterals): judged pair by pair, C-B printed a value that A-B hid under the name above A's copy.
//
// GitLab #2457, #2464: "as far as the two copies' tokens agree" was decided on this module's own tokens, and jscpd
// compared other ones. MEASURED 2026-12-02 on @jscpd/tokenizer 4.2.6 (tokenize, dist/index.js:11804-11908) and
// @jscpd/core 4.2.5 (the modes, dist/index.js:109-117): a Java text block, a Kotlin or C# `"""` string is a run of
// tokens (its words, and any `/* */` or `//` inside it as a comment), and white space is a token that the default mode
// leaves out, so two blocks that differ in indentation or line breaks match; every token on the lines from a
// `jscpd:ignore-start` marker to the end of the `jscpd:ignore-end` line has the type `ignore` and is left out in every
// mode (findIgnoreRegions, :11780-11797, applied at :11850-11858); `weak` leaves comments out, those inside a text
// block included. Each is a place where this module's walk stopped and jscpd's went on, and a later value whose twin
// sits in a statement that names a credential printed. Four rules in a row, each modelling one such difference, each
// opened a case that printed a value main hid (!412). So the agreement is no longer modelled:
//   - The caller hands in jscpd's own reading of each file (CloneSource.compared: the pinned tokenizer, the client's
//     format tables, jscpd's own mode function), and the two copies are walked together over THOSE tokens, from their
//     starts, for as long as type and text are equal (comparedAlike). Every string, number and comment of this module
//     that a matched token lies in is the same literal as the one its partner lies in.
//   - The reading is checked, not trusted: jscpd found the two starts by a frame of `minTokens` equal tokens, so a walk
//     that agrees on fewer than that many was not made on what jscpd compared. Then, and when the caller has no such
//     reading (a client `ignorePattern`, whose effect in jscpd depends on the order it read the files in; a tokenizer
//     that did not load), every literal of the quoted copy from the point where this module's own walk stops is hidden,
//     under a sentence that names no credential.
//   - Main's walk (sameLiterals) still runs, unchanged, and what it joins stays joined: the new walk only ever adds
//     to what is hidden.
//   - The fragment's last token, and any token jscpd left out, was compared with no token of the other copy, so no
//     partner carries a credential name to it. This module judges statements, so the name is carried by the statement:
//     when another literal of its statement is hidden because that one's partner sits in a statement that names a
//     credential, the two are one statement in two copies, and the literal is hidden too. A literal that has a partner
//     keeps its partner's answer. MEASURED 2026-12-02 through real jscpd
//     (412-S1-3, E12n, E13n, E15n): `var value = 1 + """...""" + g(...) + "Zk9..."` against the same under
//     `var password`, with one more line before the value in the second copy, ended the clone on the value, which
//     printed. (Tried first and dropped: hiding such a literal when any file read holds its value under a credential
//     name. On six corpus repositories it changed 60 of 4,400 previews, on values such as `1` and 'dialog'.)
//   - GitLab #2516: a literal jscpd left out BETWEEN two tokens it compared (a jscpd:ignore region, a comment in weak
//     mode) has no statement of the other copy to carry a name to it when its own statement holds no other literal. The
//     other copy's text between the same two compared tokens stands in for it: a name there hides it (gapNames).
//   - GitLab #2481: where the walk over jscpd's tokens matched fewer than `minTokens` tokens, or had none to walk, the
//     rest of the OTHER copy, from where this module's walk stopped in it, is hidden too. MEASURED 2026-12-01 by !418's
//     acceptance review (X1n with a client ignorePattern): hidden in the quoted copy only, the value printed in the clone
//     of a third file with the other copy.
//   - GitLab #2477: a verified walk that parts from the other copy before the quoted copy's last token means jscpd matched
//     the rest against another copy (the second copy's END above). MEASURED 2026-12-02 through real jscpd: `A.java`
//     X Y Z against `Z.java` X Y Q printed Z's value, which a third file held under `getSigningKey()`. That copy is looked
//     for in every file jscpd compared under the format (partedRests; GitLab #2509, not only the files a clone names) and
//     every place found is joined to the quoted copy, so a name at any of them hides the value; a rest that no compared
//     file holds, or that was not searched for in every one, is hidden, under a sentence that names no credential.
// A clone that names no way it was compared (a report built by hand) gets neither walk nor the hidden rest.

/** A file of the report as the caller read it: its text, `tooLarge` for one over the caller's limit, undefined when it is not readable inside the target. */
export type CloneFile = { text: string } | { tooLarge: true } | undefined;
/** How jscpd compared the copies of a clone: the settings of its run that decide which tokens it compared (runJscpd writes them on every clone). */
export interface CloneComparison {
  mode: string;
  ignoreCase: boolean;
  /** The length of the frame of equal tokens jscpd found the two starts by. */
  minTokens: number;
  ignorePattern: readonly string[];
  formatsExts?: unknown;
  formatsNames?: unknown;
}
/** One token jscpd compared: its type, its text, the format it is filed under, and where it lies in its file. */
export interface ComparedToken { type: string; value: string; format: string; range: readonly [number, number] }
/**
 * Reads one file of jscpd's report by the name the report gives it. `compared` answers the tokens jscpd compared in
 * that file under `how`, in file order, or undefined when the caller has no sure way to say.
 */
export type CloneSource = ((name: string) => CloneFile) & { compared?: (name: string, text: string, how: CloneComparison) => readonly ComparedToken[] | undefined };

/**
 * The most of one file this module reads, in bytes for a caller that checks before it reads and in UTF-16 units here
 * (a text over this many units is over this many bytes). jscpd itself leaves out a file over its `maxSize`, 100 kB
 * unless the client raised it. MEASURED 2026-11-30 at load 5 (Node 24.19, typescript 5.9.3), one file of this size read
 * from start to end and one clone in it quoted, median of five: typescript 130 ms, tsx 175 ms, and about 50 ms each for
 * the hand-lexed formats tried (Python, Java, Go).
 */
export const CLONE_FILE_LIMIT = 1_000_000;

// The extensions jscpd files under each format this module reads (@jscpd/tokenizer FORMATS; the test holds this table
// to it), without the two data extensions DATA_UNDER_A_CODE_FORMAT names. A file under any other name reached its
// format by the client's own `formatsExts`, or is a block of code inside a document (jscpd reads a fenced block in a
// Markdown file under the block's language), and is not source code from its first character: it is not read whole.
const NATIVE_EXTENSIONS: Readonly<Record<string, readonly string[]>> = {
  javascript: ["js", "es", "es6", "mjs", "cjs"], jsx: ["jsx"], typescript: ["ts", "mts", "cts"], tsx: ["tsx"],
  python: ["py", "pyx", "pxd", "pxi"], go: ["go"], java: ["java"], kotlin: ["kt", "kts"], csharp: ["cs"], rust: ["rs"],
  c: ["c"], cpp: ["cpp", "c++", "cc", "cxx"], "c-header": ["h"], "cpp-header": ["hpp", "h++", "hh", "hxx"],
  clojure: ["cljs", "clj", "cljc", "cljx"],
  dart: ["dart"], solidity: ["sol"], apex: ["cls", "trigger", "apex"],
};
// How TypeScript's parser is told to read each JavaScript-family extension. A `.js` file is read as JavaScript, not as
// TSX: in a JavaScript file the parser does not take `a < b > (c)` for a call with type arguments, so `a < b > /x/`
// keeps the regular expression JavaScript gives it (MEASURED 2026-11-30: one literal as TS, two as JS).
const SCRIPT_KIND: Readonly<Record<string, ts.ScriptKind>> = {
  js: ts.ScriptKind.JS, es: ts.ScriptKind.JS, es6: ts.ScriptKind.JS, mjs: ts.ScriptKind.JS, cjs: ts.ScriptKind.JS, jsx: ts.ScriptKind.JSX,
  ts: ts.ScriptKind.TS, mts: ts.ScriptKind.TS, cts: ts.ScriptKind.TS, tsx: ts.ScriptKind.TSX,
};
const extensionOf = (name: string): string => {
  const dot = name.lastIndexOf(".");
  return dot < 0 ? "" : name.slice(dot + 1).toLowerCase();
};

// The parser's token kinds that are a literal to the rule: each is one token here, hidden or quoted whole. A template
// with `${}` is its pieces (head, middle, tail), and the code between them is code.
const SCRIPT_LITERAL: ReadonlyMap<ts.SyntaxKind, number> = new Map([
  [ts.SyntaxKind.StringLiteral, STR], [ts.SyntaxKind.NoSubstitutionTemplateLiteral, STR], [ts.SyntaxKind.TemplateHead, STR],
  [ts.SyntaxKind.TemplateMiddle, STR], [ts.SyntaxKind.TemplateTail, STR], [ts.SyntaxKind.RegularExpressionLiteral, STR],
  [ts.SyntaxKind.NumericLiteral, NUM], [ts.SyntaxKind.BigIntLiteral, NUM],
]);
// 404-R1-1 and 404-S1-1, markup read from the files. To a reader an element tree is one thing: `<Input type={"password"}
// defaultValue="…" />`, `<dt>{labels.apiKey}</dt><dd>…</dd>` and `{t("apiKey")}: …` each put a credential's name beside
// its value. The statement walk reads a tree's `{}` containers as blocks of their own, and a name in a block names
// nothing outside it, so both reviews MEASURED the value printing beside the name through real jscpd. So a tree is
// judged whole: a credential name ANYWHERE inside the outermost element or fragment (a tag or attribute name, an
// attribute string, markup text, a comment, or code at any depth inside an attribute, spread or child container) names
// the statement that holds the tree, as a string in the tree's place would. Every string, number and comment of the
// tree is in that statement or in a block under it (a container opens a block whose parent is that statement), so each
// is hidden, and so is a value beside the tree. A second mark over the tree's own span was removed in round 2: MEASURED
// on 1,922 real markup files here and 3,626 in review, it hid nothing the statement had not.
const JSX_TREES: ReadonlySet<ts.SyntaxKind> = new Set([ts.SyntaxKind.JsxElement, ts.SyntaxKind.JsxSelfClosingElement, ts.SyntaxKind.JsxFragment]);
const isLineBreak = (c: number): boolean => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;
const isSpace = (c: number): boolean => c === 32 || (c >= 9 && c <= 13) || (c > 127 && /\s/.test(String.fromCharCode(c)));
const isScriptWord = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36 || c === 92 || (c > 127 && !isSpace(c));

/**
 * A JavaScript-family file as the rule's tokens, read by TypeScript's parser (the 383 reviews found three ways for a
 * hand-written lexer to misread a `/`, and ruling 5 on GitLab #2330 ended that line of patches). The parser says where
 * each literal and each piece of markup text is, and where each statement and class member ends; only the code between
 * the literals is tokenised here, where a quote mark is never code and `//` and `/*` only start comments. Anything that
 * does not fit that (a syntax error, nesting the parser overflows on, a quote mark outside every literal, a comment
 * that runs into a literal) gives no tokens at all.
 */
function scriptTokens(src: string, extension: string, meter: { steps: number }): { tokens: Tokens; ends: Uint8Array; treeOf: Int32Array } | Withheld {
  let file: ts.SourceFile;
  try {
    file = ts.createSourceFile(`copy.${extension}`, src, ts.ScriptTarget.Latest, false, SCRIPT_KIND[extension]!);
  } catch (error) {
    if (isStackOverflow(error)) return "file-syntax";
    throw error;
  }
  // Not `?? []`: a parser that no longer reports its errors here is not a parser that found none.
  const errors = (file as ts.SourceFile & { parseDiagnostics?: unknown }).parseDiagnostics;
  if (!Array.isArray(errors) || errors.length > 0) return "file-syntax";

  const spans: Array<[from: number, to: number, kind: number]> = [];
  const markup: Array<[from: number, to: number]> = [];
  const stops: number[] = [];
  // Its own stack: a long `a + b + …` is a tree as deep as it is long (GitLab #2020).
  const stack: ts.Node[] = [file];
  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    meter.steps++;
    const kind = SCRIPT_LITERAL.get(node.kind);
    if (kind !== undefined) spans.push([node.getStart(file), node.end, kind]);
    else if (node.kind === ts.SyntaxKind.JsxText || node.kind === ts.SyntaxKind.JsxTextAllWhiteSpaces) {
      // Markup text, without the line ends and indentation around it.
      let from = node.pos, to = node.end;
      while (from < to && isSpace(src.charCodeAt(from))) from++;
      while (to > from && isSpace(src.charCodeAt(to - 1))) to--;
      if (to > from) spans.push([from, to, STR]);
    }
    else if (JSX_TREES.has(node.kind)) markup.push([node.getStart(file), node.end]);
    const list: ts.NodeArray<ts.Node> | undefined =
      ts.isSourceFile(node) || ts.isBlock(node) || ts.isModuleBlock(node) || ts.isCaseOrDefaultClause(node) ? node.statements
        : ts.isClassLike(node) || ts.isInterfaceDeclaration(node) || ts.isTypeLiteralNode(node) ? node.members : undefined;
    if (list) for (const item of list) stops.push(item.end);
    ts.forEachChild(node, (child) => { stack.push(child); });
  }
  spans.sort((a, b) => a[0] - b[0]);

  const k: number[] = [], s: number[] = [], e: number[] = [], p: string[] = [], ind: number[] = [];
  const push = (kind: number, from: number, to: number): void => {
    k.push(kind); s.push(from); e.push(to); ind.push(0);
    p.push(kind === PUNCT ? src.slice(from, to) : "");
  };
  const n = src.length;
  // In a JavaScript file `<!--`, and `-->` at the start of a line, start a comment (ECMA-262 Annex B); TypeScript's
  // parser reads both as operators (MEASURED: `x = y <!--word` parses with no error and no comment).
  const htmlComments = SCRIPT_KIND[extension] === ts.ScriptKind.JS || SCRIPT_KIND[extension] === ts.ScriptKind.JSX;
  let next = 0, i = 0, codeOnLine = false;
  if (src.startsWith("#!")) {
    while (i < n && !isLineBreak(src.charCodeAt(i))) i++;
    push(COMMENT, 0, i);
  }
  while (i < n) {
    meter.steps++;
    const span = spans[next];
    if (span !== undefined && i >= span[0]) {
      // Two literals that overlap, or a literal that begins inside what was read as code.
      if (i > span[0]) return "file-syntax";
      push(span[2], span[0], span[1]);
      i = span[1];
      next++;
      codeOnLine = true;
      continue;
    }
    const limit = span === undefined ? n : span[0];
    const c = src.charCodeAt(i);
    if (isLineBreak(c)) {
      if (c !== 13 || src.charCodeAt(i + 1) !== 10) { push(NL, i, i + 1); codeOnLine = false; }
      i++;
      continue;
    }
    if (isSpace(c)) { i++; continue; }
    if (c === 47 && i + 1 < limit && src.charCodeAt(i + 1) === 47) {
      let end = i + 2;
      while (end < limit && !isLineBreak(src.charCodeAt(end))) { meter.steps++; end++; }
      if (end === limit && limit < n) return "file-syntax";
      push(COMMENT, i, end);
      i = end;
      continue;
    }
    if (c === 47 && i + 1 < limit && src.charCodeAt(i + 1) === 42) {
      const end = src.indexOf("*/", i + 2);
      if (end < 0 || end + 2 > limit) return "file-syntax";
      push(COMMENT, i, end + 2);
      i = end + 2;
      continue;
    }
    if (c === 34 || c === 39 || c === 96) return "file-syntax";
    if (htmlComments && ((c === 60 && src.startsWith("<!--", i)) || (c === 45 && !codeOnLine && src.startsWith("-->", i)))) return "file-syntax";
    codeOnLine = true;
    if (isScriptWord(c)) {
      let j = i + 1;
      while (j < limit && isScriptWord(src.charCodeAt(j))) { meter.steps++; j++; }
      push(c >= 48 && c <= 57 ? NUM : WORD, i, j);
      i = j;
      continue;
    }
    const three = src.slice(i, Math.min(i + 3, limit));
    const width = OPS3.has(three) ? 3 : OPS2.has(three.slice(0, 2)) ? 2 : 1;
    push(PUNCT, i, i + width);
    i += width;
  }
  // Each token that follows the end of a statement or member.
  stops.sort((a, b) => a - b);
  const ends = new Uint8Array(k.length + 1);
  let t = 0;
  for (const stop of stops) {
    while (t < k.length && s[t]! < stop) t++;
    ends[t] = 1;
  }
  // Each token's tree: the outermost element or fragment it is inside, so one tree holds every element, attribute
  // container, spread and child container written within it, however deep.
  markup.sort((a, b) => a[0] - b[0]);
  const treeOf = new Int32Array(k.length).fill(-1);
  let count = 0, open = -1;
  t = 0;
  for (const [from, to] of markup) {
    meter.steps++;
    if (from < open) continue;
    open = to;
    while (t < k.length && s[t]! < from) t++;
    for (; t < k.length && s[t]! < to; t++) treeOf[t] = count;
    count++;
  }
  return { tokens: { k, s, e, p, ind }, ends, treeOf };
}

/** One file read from its start to its end. */
interface FileReading {
  src: string; tokens: Tokens; segOf: Int32Array; why: (id: number) => number;
  /** GitLab #2493: as `why`, for a name in code only (Walk.coded); computed on first use. */ codedWhy: () => (id: number) => number;
  /** GitLab #2516: each token's statement (Walk.stmtOf). */ stmtOf: Int32Array;
  lineStarts: number[]; /** How many statements the file has, and the number of its first one across the files of a run (TokenIds). */ statements: number; firstStatement: number; /** The number a literal token got when a copy first held it (TokenIds), -1 until then. */ idOf: Int32Array }

function readWholeFile(src: string, format: string, extension: string, meter: { steps: number }): FileReading | Withheld {
  if (src.length > CLONE_FILE_LIMIT) return "file-too-large";
  const { lang } = FORMATS[format]!;
  // A byte-order mark is no part of the file's first word (`def`, `class`). Read as a space, so every offset stays put.
  const text = src.charCodeAt(0) === 0xfeff ? ` ${src.slice(1)}` : src;
  let tokens: Tokens;
  let whole: WholeFile = {};
  if (lang === "js") {
    const read = scriptTokens(text, extension, meter);
    if (typeof read === "string") return read;
    tokens = read.tokens;
    whole = { ends: read.ends, treeOf: read.treeOf };
  } else {
    const read = lex(text, lang, false, meter);
    if (typeof read === "string") return "file-unread";
    tokens = read;
  }
  const walked = walk(text, tokens, lang, false, undefined, false, meter, whole);
  if (walked.failed) return "file-unpaired";
  const lineStarts = [0];
  for (let at = src.indexOf("\n"); at >= 0; at = src.indexOf("\n", at + 1)) lineStarts.push(at + 1);
  let codedWhy: ((id: number) => number) | undefined;
  return { src, tokens, segOf: walked.segOf!, why: reasonsOf(walked, meter), codedWhy: () => (codedWhy ??= reasonsOf(walked, meter, walked.coded)), stmtOf: walked.stmtOf!, lineStarts, statements: walked.parent.length, firstStatement: 0, idOf: new Int32Array(tokens.k.length).fill(-1) };
}

/** The offset of a line and column as jscpd counts them, or -1 when the file has no such place. */
function offsetOf(file: FileReading, line: unknown, column: unknown): number {
  if (typeof line !== "number" || typeof column !== "number" || !Number.isInteger(line) || !Number.isInteger(column)) return -1;
  if (line < 1 || column < 1 || line > file.lineStarts.length) return -1;
  const at = file.lineStarts[line - 1]! + column - 1;
  const lineEnd = line < file.lineStarts.length ? file.lineStarts[line]! - 1 : file.src.length;
  return at <= lineEnd ? at : -1;
}

interface CloneFileRef { name: string; start: number; end?: number; startLoc?: { line: number; column: number } }

/**
 * Where the first copy starts in its file, or -1 when the file does not hold the fragment where the report says: the
 * report's place has to give back the fragment itself. A report without `startLoc` (one built by hand) names a start
 * line only, and the fragment has to start on it, once.
 */
function locateFirst(file: FileReading, ref: CloneFileRef, fragment: string): number {
  if (fragment.length === 0) return -1;
  if (ref.startLoc !== undefined) {
    const at = offsetOf(file, ref.startLoc.line, ref.startLoc.column);
    return at >= 0 && file.src.startsWith(fragment, at) ? at : -1;
  }
  const lineStart = offsetOf(file, ref.start, 1);
  if (lineStart < 0) return -1;
  const lineEnd = ref.start < file.lineStarts.length ? file.lineStarts[ref.start]! - 1 : file.src.length;
  const at = file.src.indexOf(fragment, lineStart);
  if (at < 0 || at > lineEnd) return -1;
  const again = file.src.indexOf(fragment, at + 1);
  return again >= 0 && again <= lineEnd ? -1 : at;
}

// A copy's tokens, seven numbers each: its kind with the flag below, a hash of its lower-cased text (a string by its decoded
// value, see literalHashes), where it starts and ends in the copy, for a string, number or comment the number of its
// token (TokenIds), -1 for any other token, a second hash (a string by its text as written, delimiters off) and a third
// (a string read as a Java text block). Line ends are left out. Numbers, not strings, so no copy keeps its file's text alive.
const KIND = 15, LITERAL_PARTIAL = 32, STRIDE = 7;

/**
 * The literal tokens that copies hold, numbered across the files of one run. A token of a file has one number in every
 * copy that holds it, so two clones that copy the same lines of a file speak of the same tokens. `named` lists the
 * tokens that their own file hides: a statement there, or one around it, names a credential. `pathed` lists the tokens
 * read from a file whose path names a credential (GitLab #2430). GitLab #2457: `unpaired` lists the tokens past the
 * point where a clone's copies stop reading alike when jscpd's own tokens were not there to walk, `unpartnered` the
 * tokens of a quoted copy that jscpd compared with no token of the other copy, and `statement` says which statement
 * each token is in, numbered across the files (`statements` so far). GitLab #2477: `parted` lists the tokens of a quoted
 * copy past the point where the two copies part on jscpd's own tokens, when no file read holds the rest (partedRests).
 */
interface TokenIds { next: number; named: number[]; pathed: number[]; unpaired: number[]; unpartnered: number[]; parted: number[]; /** 444-S2-1 */ leftOut: number[]; statement: number[]; statements: number }
// Why a literal is hidden, as bits: its statement or its partner's names a credential, its file's path does (or its
// partner's), it is an `unpaired` token or one's partner, a `parted` token or one's partner.
const NAMED = 1, PATHED = 2, UNPAIRED = 4, PARTED = 8, LEFT_OUT = 16;

/** Disjoint sets over the numbers below `size`: `unite` joins two numbers' sets, `find` names a number's set. */
function disjointSets(size: number): { find: (id: number) => number; unite: (a: number, b: number) => void } {
  const parent = new Int32Array(size);
  for (let id = 0; id < size; id++) parent[id] = id;
  const find = (id: number): number => {
    while (parent[id] !== id) { parent[id] = parent[parent[id]!]!; id = parent[id]!; }
    return id;
  };
  return { find, unite: (a, b) => { parent[find(a)] = find(b); } };
}

/**
 * A string literal's text between its delimiters, in the readings a copy may be matched by, or undefined when the text is
 * not a quoted string. The delimiters are the forms the lexed languages write: a prefix of up to three letters, digits,
 * `@` or `$` (C# `@"..."` and `$@"..."`, Rust `br"..."`, Python `rb'...'`, C++ `u8R"(...)"`), `#` marks (Rust `r#"..."#`),
 * one or three quote marks (Kotlin, Java and Python `"""`), a backtick (Go, JavaScript), and the C++ raw form `R"d(...)d"`.
 * `raw` is the text between the delimiters as written. `decoded` is the body as the language reads it, with nothing
 * taken off its start: escapes decoded except in a raw form (an `r` or `R` prefix, or `#` marks), a C# verbatim string's
 * doubled quote read as one. `block` differs from `decoded` only for a `"""` body that starts with a line break: it is
 * read as a Java text block (that break and the common leading indentation removed, then escapes decoded). Python keeps
 * that break and decodes escapes, so `decoded` is its value; a Kotlin `"""` string is raw, so `raw` is its value; `block`
 * is Java's. `csRaw` differs from `block` only for a `"""` body that starts with a line break and whose closing delimiter
 * is on a line of its own (GitLab #2455): it is read as a C# raw string (csRawString).
 */
function stringBodies(text: string): { raw: string; decoded: string; block: string; csRaw: string } | undefined {
  const open = /^([A-Za-z0-9@$]{0,3})(#*)("""|'''|"|'|`)/.exec(text);
  if (open === null) return undefined;
  const [, prefix, marks, quote] = open as unknown as [string, string, string, string];
  const closing = quote + marks;
  const after = text.slice(open[0].length);
  let raw = after.endsWith(closing) ? after.slice(0, -closing.length) : after;
  if (quote === '"' && /R/.test(prefix)) raw = /^([^()\\\s]{0,16})\(([\s\S]*)\)\1$/.exec(raw)?.[2] ?? raw;
  if (prefix.includes("@")) { const value = raw.replaceAll('""', '"'); return { raw, decoded: value, block: value, csRaw: value }; }
  if (/[rR]/.test(prefix) || marks !== "") return { raw, decoded: raw, block: raw, csRaw: raw };
  const decoded = decodeEscapes(raw);
  const block = quote === '"""' ? decodeEscapes(textBlock(raw)) : decoded;
  return { raw, decoded, block, csRaw: quote === '"""' && prefix === "" ? csRawString(raw) ?? block : block };
}

/**
 * A C# 11 raw string's value over several lines, or undefined when `raw` is not one: the body starts with a line break
 * and its last line, which holds the closing delimiter, is blanks only. That line's blanks are taken off the start of
 * every line, the first and last line breaks are dropped, and nothing is decoded.
 */
function csRawString(raw: string): string | undefined {
  const start = /^[ \t]*\r?\n/.exec(raw);
  if (start === null) return undefined;
  const lines = raw.slice(start[0].length).split(/\r?\n/);
  const indent = lines.pop()!;
  if (lines.length === 0 || !/^[ \t]*$/.test(indent)) return undefined;
  return lines.map((line) => line.startsWith(indent) ? line.slice(indent.length) : line.trimStart()).join("\n");
}

/** A Java text block's content: its first line break and the indentation its lines share removed, and trailing blanks off each line. */
function textBlock(raw: string): string {
  const start = /^[ \t]*\r?\n/.exec(raw);
  if (start === null) return raw;
  const lines = raw.slice(start[0].length).split(/\r?\n/);
  // The lines that count for the indentation are the ones with text and the last one, which holds the closing delimiter.
  // A loop, not Math.min(...lines): a spread of this many arguments throws past about 125,000 lines.
  let indent = Infinity;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim() === "" && i < lines.length - 1) continue;
    indent = Math.min(indent, /^[ \t]*/.exec(line)![0].length);
  }
  return lines.map((line) => withoutTrailingBlanks(line.slice(Number.isFinite(indent) ? indent : 0))).join("\n");
}

/**
 * The line without its trailing spaces and tabs, by a loop from the end. Not `.replace(/[ \t]+$/, "")`: that tries every
 * start of a long run of blanks that text follows, and the work grows with the square of the run (MEASURED in bare node:
 * 10k, 20k and 40k blanks took 461, 1,439 and 6,679 ms).
 */
function withoutTrailingBlanks(line: string): string {
  let end = line.length;
  while (end > 0 && (line.charCodeAt(end - 1) === 32 || line.charCodeAt(end - 1) === 9)) end--;
  return line.slice(0, end);
}

/**
 * A literal's three hashes, of its lower-cased text, which a copy and a skipped file match on any one of. A string is
 * hashed by its decoded value (without its quote marks or prefix, its escapes read as the language reads them: `\n`,
 * `\/`, `\u0041`, `\x41`), which is what JSON.parse gives for a JSON string; by its text as written between its
 * delimiters; and as a Java text block (stringBodies), which differs from the first only for a `"""` body that starts
 * with a line break. What that covers: quote marks and prefixes, escapes, Go and Kotlin raw strings, Rust `r#"..."#`,
 * C++ `R"d(...)d"`, a C# verbatim string with a doubled quote, a Java text block (an escaped line break included), a
 * Python `"""` string. A fourth hash reads a `"""` body as a C# raw string over several lines (GitLab #2455), and only a
 * skipped file's literals are hashed that way: a copy keeps three numbers per token (copyTokens), so a C# raw string in a
 * copy is still matched only by the first three. What it does not read: a Rust string with a line continuation. That,
 * and an interpolated C# `$"..."` (raw or not), still get every hash, each computed by the rules above, so they match
 * only a copy that gives one of the same. Anything that is not a quoted string is hashed by its text, four times.
 */
function literalHashes(kind: number, text: string): [decoded: number, raw: number, block: number, csRaw: number] {
  return literalTexts(kind, text).map(hashOf) as [number, number, number, number];
}

/** The four lower-cased texts literalHashes hashes. */
function literalTexts(kind: number, text: string): [decoded: string, raw: string, block: string, csRaw: string] {
  const bodies = kind === STR ? stringBodies(text) : undefined;
  if (bodies === undefined) { const whole = text.toLowerCase(); return [whole, whole, whole, whole]; }
  return [bodies.decoded.toLowerCase(), bodies.raw.toLowerCase(), bodies.block.toLowerCase(), bodies.csRaw.toLowerCase()];
}

const SIMPLE_ESCAPES: Readonly<Record<string, string>> = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", v: "\v", a: "\x07" };

/** A string literal's body with its backslash escapes read as the C family, JavaScript, Python, Java and Go read them. */
function decodeEscapes(body: string): string {
  if (!body.includes("\\")) return body;
  return body.replace(/\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-7]{1,3})|(\r\n|[\s\S]))/g, (match, braced: string | undefined, four: string | undefined, two: string | undefined, octal: string | undefined, other: string | undefined) => {
    const code = braced ?? four ?? two;
    if (code !== undefined) {
      const value = Number.parseInt(code, 16);
      return value <= 0x10ffff ? String.fromCodePoint(value) : match;
    }
    if (octal !== undefined) return String.fromCharCode(Number.parseInt(octal, 8));
    const joined = other!;
    return joined === "\n" || joined === "\r\n" ? "" : SIMPLE_ESCAPES[joined] ?? joined;
  });
}

function hashOf(text: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) hash = Math.imul(hash ^ text.charCodeAt(i), 0x01000193);
  return hash | 0;
}

/** The number of token `t` of `file` when it is a string, number or comment (given on first use), else -1. */
function literalId(file: FileReading, t: number, ids: TokenIds): number {
  const statement = file.segOf[t]!;
  if (statement < 0) return -1;
  let id = file.idOf[t]!;
  if (id < 0) {
    id = file.idOf[t] = ids.next++;
    ids.statement.push(file.firstStatement + statement);
    if (file.why(statement) & 1) ids.named.push(id);
  }
  return id;
}

/** The tokens of `file` from `from` up to `to`, at most `limit` of them, each cut to that range. */
function copyTokens(file: FileReading, from: number, to: number, limit: number, ids: TokenIds, meter: { steps: number }): Int32Array {
  const { k, s, e } = file.tokens;
  let low = 0, high = k.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (e[middle]! <= from) low = middle + 1; else high = middle;
  }
  const out: number[] = [];
  for (let t = low; t < k.length && s[t]! < to && out.length < STRIDE * limit; t++) {
    meter.steps++;
    if (k[t] === NL) continue;
    const start = Math.max(s[t]!, from), end = Math.min(e[t]!, to);
    const statement = file.segOf[t]!;
    const id = literalId(file, t, ids);
    const flags = statement >= 0 && (start > s[t]! || end < e[t]!) ? LITERAL_PARTIAL : 0;
    const [decoded, raw, block] = literalHashes(k[t]!, file.src.slice(start, end));
    out.push(k[t]! | flags, decoded, start - from, end - from, id, raw, block);
  }
  return Int32Array.from(out);
}

/**
 * Says of two copies of one clone that their literals are the same ones, as far as the copies agree from their starts,
 * and answers how many tokens agreed and where in `first` and in `second` the walk stopped (`first.length` when it read
 * all of the first). `first` is the quoted copy's tokens, `second` the other copy's from its start.
 */
function sameLiterals(first: Int32Array, second: Int32Array, unite: (a: number, b: number) => void, meter: { steps: number }): [agreed: number, stop: number, otherStop: number] {
  let i = 0, j = 0, agreed = 0;
  while (i < first.length && j < second.length) {
    meter.steps++;
    const a = first[i]! & KIND, b = second[j]! & KIND;
    if (a !== b || first[i + 1] !== second[j + 1]) {
      // A comment is the one token two copies may differ in: jscpd's `weak` mode leaves comments out of the comparison.
      if (a === COMMENT) { i += STRIDE; continue; }
      if (b === COMMENT) { j += STRIDE; continue; }
      break;
    }
    if (first[i + 4]! >= 0 && second[j + 4]! >= 0) unite(first[i + 4]!, second[j + 4]!);
    agreed++;
    i += STRIDE;
    j += STRIDE;
  }
  return [agreed, i, j];
}

// GitLab #2457, #2464: jscpd's own tokens of one file under one format, as numbers: where each starts and ends, and a
// hash of its type and text (the two things jscpd hashes, @jscpd/tokenizer createTokenHash), the text lower-cased when
// the client set `ignoreCase` (TokensMap does the same before it hashes).
interface ComparedIndex { start: Int32Array; end: Int32Array; hash: Int32Array }

function comparedIndex(tokens: readonly ComparedToken[], format: string, ignoreCase: boolean, meter: { steps: number }): ComparedIndex {
  const start: number[] = [], end: number[] = [], hash: number[] = [];
  for (const token of tokens) {
    meter.steps++;
    if (token.format !== format) continue;
    start.push(token.range[0]);
    end.push(token.range[1]);
    hash.push(hashOf(`${token.type}\0${ignoreCase ? token.value.toLocaleLowerCase() : token.value}`));
  }
  return { start: Int32Array.from(start), end: Int32Array.from(end), hash: Int32Array.from(hash) };
}

// A copy as jscpd compared it, four numbers a token: its hash, where it starts in the copy, and the range of `literals`
// that holds the numbers (TokenIds) of the strings, numbers and comments of this module that the token lies in or over.
const COMPARED = 4;
/** `at` is the copy's first token's place in its file's ComparedIndex; `ends` says where each token ends in the copy. */
interface ComparedCopy { tokens: Int32Array; literals: Int32Array; at: number; ends: Int32Array }

/**
 * jscpd's tokens of `file` from `from` up to `to`, at most `limit` of them, or undefined when none of them starts at
 * `from`: jscpd reports a copy's start as the start of a token it compared, so the tokens are then not the ones it read.
 */
function comparedCopy(file: FileReading, index: ComparedIndex, from: number, to: number, limit: number, ids: TokenIds, meter: { steps: number }): ComparedCopy | undefined {
  let low = 0, high = index.start.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (index.start[middle]! < from) low = middle + 1; else high = middle;
  }
  if (index.start[low] !== from) return undefined;
  const { s, e } = file.tokens;
  let t = 0, last = s.length;
  while (t < last) {
    const middle = (t + last) >> 1;
    if (e[middle]! <= from) t = middle + 1; else last = middle;
  }
  const tokens: number[] = [], literals: number[] = [], ends: number[] = [];
  for (let c = low; c < index.start.length && index.start[c]! < to && tokens.length < COMPARED * limit; c++) {
    meter.steps++;
    const begin = index.start[c]!, stop = index.end[c]!;
    while (t < s.length && e[t]! <= begin) { meter.steps++; t++; }
    const literalsFrom = literals.length;
    // The last of this module's tokens that the compared token lies in can hold the next compared token too, so `t`
    // stays on it: each of this module's tokens is passed once, and looked at once more for each compared token in it.
    for (let u = t; u < s.length && s[u]! < stop; u++) {
      meter.steps++;
      const id = literalId(file, u, ids);
      if (id >= 0) literals.push(id);
      if (e[u]! <= stop) t = u + 1;
    }
    tokens.push(index.hash[c]!, begin - from, literalsFrom, literals.length);
    ends.push(stop - from);
  }
  return { tokens: Int32Array.from(tokens), literals: Int32Array.from(literals), at: low, ends: Int32Array.from(ends) };
}

/** How many tokens two copies match on, walked over the tokens jscpd compared from their starts while type and text are equal. */
function alikeCount(first: ComparedCopy, second: ComparedCopy, meter: { steps: number }): number {
  const count = Math.min(first.tokens.length, second.tokens.length);
  let at = 0;
  for (; at < count && first.tokens[at] === second.tokens[at]; at += COMPARED) meter.steps++;
  return at / COMPARED;
}

/** Says of the literals that `count` matched tokens lie in, `first`'s from its token `from` and `second`'s from its start, that they are the same ones. */
function uniteMatched(first: ComparedCopy, from: number, second: ComparedCopy, count: number, unite: (a: number, b: number) => void, meter: { steps: number }): void {
  for (let k = 0; k < count; k++) {
    meter.steps++;
    const a = (from + k) * COMPARED, b = k * COMPARED;
    const end = first.tokens[a + 3]!, otherEnd = second.tokens[b + 3]!;
    for (let i = first.tokens[a + 2]!, j = second.tokens[b + 2]!; i < end && j < otherEnd; i++, j++) {
      meter.steps++;
      unite(first.literals[i]!, second.literals[j]!);
    }
  }
}

/**
 * Walks two copies over the tokens jscpd compared, from their starts, while type and text are equal, says of the
 * literals the matched tokens lie in that they are the same ones, and answers how many tokens matched.
 */
function comparedAlike(first: ComparedCopy, second: ComparedCopy, unite: (a: number, b: number) => void, meter: { steps: number }): number {
  const matched = alikeCount(first, second, meter);
  uniteMatched(first, 0, second, matched, unite, meter);
  return matched;
}

/**
 * GitLab #2516: which literals of the quoted copy, lying between two tokens jscpd compared and touched by none (a
 * `jscpd:ignore` region, a comment in `weak` mode), are named by the other copy. Between its compared tokens `j - 1` and `j`
 * the other copy holds the text jscpd skipped at the same point of the walk, and that text corresponds to the quoted
 * copy's: when it names a credential (a word, string or comment there names one, a literal there is in a statement its file
 * hides for a name, or the statement holding either bounding token does), the quoted copy's literals in that gap are
 * hidden as named. MEASURED 2026-12-03 through real jscpd on main e71c35a04: `h("<value>")` inside ignore markers printed
 * while the other copy returned the same value from `getSigningKey()` between the same markers. This reads the other copy
 * of this clone only, up to the first token the walk did not match (`matched`). 444-S1-2: so the literals in each gap are
 * also joined, in quoteFromFiles, to the literals the other copy holds in the same gap, and to those each place found for
 * a parted rest (partedRests) holds between the same two compared tokens, through the union that joins compared literals.
 * A name in any copy of the text, in this clone, another clone, or a rest copy the search found and walked, then reaches
 * them, the gap right after its last matched token included (444-S3-1). A rest copy the search did not walk (it ended as
 * not found, too many places, rounds used up, or not searched) joins nothing; instead every literal from the END of the
 * last token the search covered is hidden as parted (444-S2-1), and so is every literal jscpd left out between the tokens
 * of the frame it could not place (444-S3-1). Where the walk did not part, a literal in the gap before the copy's last
 * token is hidden as left out only when a compared file whose tokens this report has no reading of may hold that frame
 * (444-R3-1). Each gap's text is read once.
 */
function gapNames(quoted: ComparedCopy, other: ComparedCopy, matched: number, second: { file: FileReading; at: number }, meter: { steps: number }): (start: number, end: number) => boolean {
  const quotedLength = quoted.ends.length, otherLength = other.ends.length;
  const { file, at } = second;
  const { k, s, e } = file.tokens;
  const known = new Map<number, boolean>();
  /** The statement of the token of `file` that holds offset `offset`, or -1. */
  const statementAt = (offset: number): number => {
    let low = 0, high = k.length;
    while (low < high) { const middle = (low + high) >> 1; if (e[middle]! <= offset) low = middle + 1; else high = middle; }
    return low < k.length && s[low]! <= offset ? file.stmtOf[low]! : -1;
  };
  const named = (j: number): boolean => {
    const from = at + other.ends[j - 1]!, to = j < otherLength ? at + other.tokens[j * COMPARED + 1]! : file.src.length;
    for (const statement of [statementAt(at + other.tokens[(j - 1) * COMPARED + 1]!), j < otherLength ? statementAt(to) : -1]) {
      if (statement >= 0 && (file.why(statement) & 1) !== 0) return true;
    }
    let low = 0, high = k.length;
    while (low < high) { const middle = (low + high) >> 1; if (e[middle]! <= from) low = middle + 1; else high = middle; }
    for (let t = low; t < k.length && s[t]! < to; t++) {
      meter.steps++;
      if (k[t] === NL) continue;
      if ((k[t] === WORD || k[t] === STR || k[t] === COMMENT) && credentialName(file.src.slice(s[t], e[t]))) return true;
      if (file.segOf[t]! >= 0 && (file.why(file.segOf[t]!) & 1) !== 0) return true;
    }
    return false;
  };
  return (start, end) => {
    let low = 0, high = quotedLength;
    while (low < high) { const middle = (low + high) >> 1; if (quoted.tokens[middle * COMPARED + 1]! < end) low = middle + 1; else high = middle; }
    const j = low;
    if (j < 1 || j > matched || j >= quotedLength || j > otherLength || quoted.ends[j - 1]! > start) return false;
    let answer = known.get(j);
    if (answer === undefined) known.set(j, answer = named(j));
    return answer;
  };
}

/** The literals of a copy (copyTokens) that lie wholly between its compared tokens `g - 1` and `g` (444-S1-2). */
function copyGap(copy: Int32Array, compared: ComparedCopy, g: number, meter: { steps: number }): number[] {
  const from = compared.ends[g - 1]!, to = compared.tokens[g * COMPARED + 1]!;
  if (to <= from) return [];
  let low = 0, high = copy.length / STRIDE;
  while (low < high) { const middle = (low + high) >> 1; if (copy[middle * STRIDE + 2]! < from) low = middle + 1; else high = middle; }
  const out: number[] = [];
  for (let t = low * STRIDE; t < copy.length && copy[t + 2]! < to; t += STRIDE) {
    meter.steps++;
    if (copy[t + 4]! >= 0 && copy[t + 3]! <= to) out.push(copy[t + 4]!);
  }
  return out;
}

/**
 * For a place found for a parted rest, the literals of `file` between each two of its first `count` compared tokens (444-S1-2),
 * and (444-S3-1) between its last matched token and the next one, which starts at `next` in the file when there is one: the
 * place's text where the walk ended corresponds to the quoted copy's at the same point, the copy's last token among them.
 */
function fileGaps(file: FileReading, origin: number, compared: ComparedCopy, count: number, next: number | undefined, ids: TokenIds, meter: { steps: number }): GapLiterals {
  const { k, s, e } = file.tokens;
  const out: GapLiterals = [];
  for (let g = 1; g <= count && g <= compared.ends.length; g++) {
    if (g === count && next === undefined) break;
    const from = origin + compared.ends[g - 1]!, to = g === count ? next! : origin + compared.tokens[g * COMPARED + 1]!;
    if (to <= from) continue;
    let low = 0, high = k.length;
    while (low < high) { const middle = (low + high) >> 1; if (s[middle]! < from) low = middle + 1; else high = middle; }
    const held: number[] = [];
    for (let t = low; t < k.length && s[t]! < to; t++) {
      meter.steps++;
      if (e[t]! <= to) { const id = literalId(file, t, ids); if (id >= 0) held.push(id); }
    }
    if (held.length > 0) out.push([g, held]);
  }
  return out;
}

/** Joins every number of `list` into one set. */
function uniteAll(list: readonly number[], unite: (a: number, b: number) => void): void {
  for (let i = 1; i < list.length; i++) unite(list[0]!, list[i]!);
}

/** A file read whole together with jscpd's tokens of it, under the comparison `key` and the jscpd `format` they were asked for. */
interface ComparedFile { file: FileReading; index: ComparedIndex; key: string; format: string; /** Its path names a credential, so every literal numbered in it is `pathed`. */ pathed: boolean }
/**
 * GitLab #2509: a file the search for a parted copy's rest looks in. `reading` gives the file read whole (read on first
 * call, for a file no clone names), or undefined when it was not read through, so a place found in it is not joined.
 */
interface SearchedFile { name: string; index: ComparedIndex; key: string; format: string; pathed: boolean; reading: () => FileReading | undefined }
/**
 * Where the rest of a parted quoted copy was found: runs of `count` tokens from the copy's token `from`, the token from which
 * none was found, and why the search ended there (GitLab #2477, 435-R1-1): no file searched holds it, its frame has more than
 * PARTED_PLACES places, PARTED_ROUNDS rounds were used up, or (GitLab #2509) a compared file was not searched or a place was
 * found in one not read through. `cause` is "found" when nothing is left open.
 */
interface PartedRest { found: Array<[from: number, copy: ComparedCopy, count: number, gaps: GapLiterals]>; uncovered: number; cause: PartedCause }
/** 444-S1-2: for a copy's compared tokens `g - 1` and `g`, the numbers (TokenIds) of the literals that lie wholly between them. */
type GapLiterals = Array<[g: number, ids: number[]]>;
type PartedCause = "found" | "not-found" | "too-many" | "rounds" | "unsearched";
/** A quoted copy whose verified walk parts from the other copy at its token `from`. */
/** A text with each CRLF read as LF (444-S1-1). */
const asLf = (text: string): string => (text.includes("\r\n") ? text.replaceAll("\r\n", "\n") : text);

/** `text` is the quoted copy's text from its start (to read a frame's tokens as text), lower-cased under `ignoreCase`. */
interface Parted { clone: number; copy: ComparedCopy; file: string; key: string; format: string; frame: number; from: number; text: string }
interface PartedQuery { one: Parted; from: number }
interface FrameAsked { query: PartedQuery; at: number; places: Array<[SearchedFile, number]>; over: boolean }

// GitLab #2477: rounds of the search for the rest of a parted copy (each a chain through one more copy), and the most
// places one frame may match before the search gives that frame up. A rest not found by then is hidden.
const PARTED_ROUNDS = 4, PARTED_PLACES = 32;

/** The hash of `frame` hashes of `hashes` from `at`, read with stride `stride` (a ComparedCopy's tokens, or a ComparedIndex's hashes). */
function frameHash(hashes: Int32Array, at: number, frame: number, stride: number): number {
  let hash = 0;
  for (let k = 0; k < frame; k++) hash = (Math.imul(hash, 0x01000193) + hashes[(at + k) * stride]!) | 0;
  return hash;
}

/**
 * GitLab #2477: where the files read hold the rest of each parted quoted copy. jscpd extends a clone while each next frame
 * of `minTokens` tokens is in its store, from whichever file put it there (see the module note: the second copy's END
 * is not its own), so past the point where the two copies part the quoted copy was matched against another copy, the
 * frame that straddles that point first. That frame is looked up in jscpd's tokens of every file searched under the same
 * comparison, each place is walked on for as long as the tokens are equal, and the furthest walk's end is where the next
 * round looks again. Every place walked is returned, so the caller joins each to the quoted copy (a credential name
 * there then hides the literal). A copy's own place is not a match for itself; a frame with more than PARTED_PLACES
 * places, a rest still open after PARTED_ROUNDS rounds, and one no file searched holds give `uncovered`: from that token on,
 * the caller hides every literal, and `cause` says which of them ended the search. The work: one pass over the
 * tokens of the files searched per round, a rolling hash, and a walk per place found.
 *
 * GitLab #2509: `files` is every file jscpd compared under the copy's format (the report's own list), not only the files a
 * clone names. MEASURED 2026-12-03 through real jscpd on main e71c35a04 (the !435 round-1 security review's shapes): with
 * the copy jscpd chained through under `getSigningKey()` in a file no clone names, and a plain copy of the same tokens in
 * the quoted file or in a fourth file, the plain copy was taken for the rest and the value printed. Searching every compared
 * file joins every place, the credential-named one among them. The search fails closed (`unsearched`, every literal from
 * that token hidden) when a compared file of the comparison was not searched (`blind`: not readable, over the size limit,
 * or a report that does not list its compared files), when a file with no tokens to search holds every token of the frame
 * as text (`opaque`), and when a place is found in a file that was not read through, whose literals are then not joined.
 */
/**
 * Whether one of `texts` (files of a comparison whose tokens are not to be had) may hold the `frame` tokens of `copy` from its
 * token `at`: its text holds the text of every one of them. `text` is the copy's text from its start.
 */
function frameMayBeIn(texts: readonly string[] | undefined, copy: ComparedCopy, text: string, at: number, frame: number, meter: { steps: number }): boolean {
  if (texts === undefined || at < 0) return false;
  const values = new Set<string>();
  for (let k = at; k < at + frame; k++) values.add(asLf(text.slice(copy.tokens[k * COMPARED + 1]!, copy.ends[k]!)));
  const longest = [...values].sort((a, b) => b.length - a.length);
  return texts.some((held) => longest.every((value) => { meter.steps++; return held.includes(value); }));
}

function partedRests(parted: readonly Parted[], files: readonly SearchedFile[], blind: ReadonlySet<string>, opaque: ReadonlyMap<string, readonly string[]>, ids: TokenIds, meter: { steps: number }): Map<number, PartedRest> {
  /** Whether a file whose tokens are not to be had may hold the frame of `query` at `at`. */
  const mayHold = (query: PartedQuery, at: number): boolean =>
    frameMayBeIn(opaque.get(`${query.one.key}\0${query.one.format}`), query.one.copy, query.one.text, at, query.one.frame, meter);
  const rests = new Map<number, PartedRest>();
  for (const one of parted) rests.set(one.clone, { found: [], uncovered: one.from, cause: "not-found" });
  let open: PartedQuery[] = [];
  for (const one of parted) {
    if (blind.has(`${one.key}\0${one.format}`)) rests.get(one.clone)!.cause = "unsearched";
    else open.push({ one, from: one.from });
  }
  for (let round = 0; round < PARTED_ROUNDS && open.length > 0; round++) {
    // Each open rest asks for its straddling frame, by its hash, under its comparison and frame length.
    const asked = new Map<string, Map<number, FrameAsked[]>>();
    const queries: FrameAsked[] = [];
    for (const query of open) {
      const at = query.from - query.one.frame + 1;
      const group = `${query.one.key}\0${query.one.format}\0${query.one.frame}`;
      let byHash = asked.get(group);
      if (byHash === undefined) asked.set(group, byHash = new Map());
      const hash = frameHash(query.one.copy.tokens, at, query.one.frame, COMPARED);
      const entry: FrameAsked = { query, at, places: [], over: false };
      queries.push(entry);
      const list = byHash.get(hash);
      if (list === undefined) byHash.set(hash, [entry]); else list.push(entry);
    }
    for (const [group, byHash] of asked) {
      const [key, format, frameText] = group.split("\0") as [string, string, string];
      const frame = Number(frameText);
      // A rolling hash: frameHash's sum over a frame, each hash scaled by the multiplier to the power of its distance from the frame's end.
      let power = 1;
      for (let k = 1; k < frame; k++) power = Math.imul(power, 0x01000193);
      for (const compared of files) {
        const name = compared.name;
        if (compared.key !== key || compared.format !== format) continue;
        const hashes = compared.index.hash;
        if (hashes.length < frame) continue;
        let hash = frameHash(hashes, 0, frame, 1);
        for (let place = 0; ; place++) {
          meter.steps++;
          const list = byHash.get(hash);
          if (list !== undefined) {
            for (const entry of list) {
              if (name === entry.query.one.file && place === entry.query.one.copy.at + entry.at) continue;
              if (entry.places.length >= PARTED_PLACES) entry.over = true; else entry.places.push([compared, place]);
            }
          }
          if (place + frame >= hashes.length) break;
          hash = (Math.imul((hash - Math.imul(hashes[place]!, power)) | 0, 0x01000193) + hashes[place + frame]!) | 0;
        }
      }
    }
    const next: PartedQuery[] = [];
    for (const { query, at, places, over } of queries) {
      const rest = rests.get(query.one.clone)!;
      const tokens = query.one.copy.tokens, length = tokens.length / COMPARED;
      let reach = query.from, unjoined = false;
      if (!over) {
        for (const [compared, place] of places) {
          let k = 0;
          while (at + k < length && place + k < compared.index.hash.length && tokens[(at + k) * COMPARED] === compared.index.hash[place + k]) { meter.steps++; k++; }
          // A hash that matched by chance, not a frame of equal tokens.
          if (k < query.one.frame) continue;
          const file = compared.reading();
          // A place in a file not read through: its literals are not joined, so the rest is hidden from this token.
          if (file === undefined) { unjoined = true; continue; }
          const before = ids.next;
          const copy = comparedCopy(file, compared.index, compared.index.start[place]!, file.src.length, k, ids, meter);
          if (compared.pathed) for (let id = before; id < ids.next; id++) { meter.steps++; ids.pathed.push(id); }
          if (copy === undefined) { unjoined = true; continue; }
          rest.found.push([at, copy, k, fileGaps(file, compared.index.start[place]!, copy, k, compared.index.start[place + k], ids, meter)]);
          reach = Math.max(reach, at + k);
        }
      }
      // GitLab #2509: a compared file jscpd read with a tokenizer of its own (a fenced block in Markdown, MEASURED 2026-12-03 on
      // documenso, AoP and inbox-zero) gives no tokens to search; it may be where the rest came from only when it holds every
      // token of the frame, and then the rest is hidden from here.
      if (unjoined || mayHold(query, at)) { rest.uncovered = query.from; rest.cause = "unsearched"; }
      // The fragment's last token is one past the frames jscpd matched (see the module note), so it need not be found.
      else if (reach >= length - 1) { rest.uncovered = length; rest.cause = "found"; }
      else if (reach > query.from) { rest.uncovered = reach; next.push({ one: query.one, from: reach }); }
      else { rest.uncovered = query.from; rest.cause = over ? "too-many" : "not-found"; }
    }
    open = next;
  }
  // A rest still open here was walked on in every round and not to its end.
  for (const query of open) rests.get(query.one.clone)!.cause = "rounds";
  return rests;
}

/**
 * The quote of a clone whose two files were read, from the quoted copy's tokens. A literal is hidden when `why`
 * gives a reason for it (NAMED: a statement names a credential, in a file that holds this literal; UNPAIRED; PARTED), when
 * the copy cuts through it, and with `byPath` whatever its statement names. One reason is recorded for each hidden
 * literal, the first that holds of: the path, the cut, the name, the unpaired rest, the parted rest. 435-R1-1: an unpaired or
 * parted reason that `ownWhy` says this clone's own walks gave is told apart from one carried in from another clone (shared),
 * and an own parted reason carries `cause`, why the search for the rest ended.
 */
function quoteCopy(fragment: string, copy: Int32Array, why: (id: number) => number, ownWhy: (id: number) => number, cause: PartedCause, byPath: boolean, meter: { steps: number }): CloneQuote {
  const parts: string[] = [];
  let from = 0, length = 0, firstNamed = -1, firstPartial = -1, firstByPath = -1, firstUnpaired = -1, firstParted = -1;
  let firstUnpairedShared = -1, firstPartedShared = -1, firstLeftOut = -1, firstLeftOutShared = -1;
  for (let t = 0; t < copy.length; t += STRIDE) {
    meter.steps++;
    const id = copy[t + 4]!;
    if (id < 0) continue;
    const partial = (copy[t]! & LITERAL_PARTIAL) !== 0;
    const reasons = why(id) & (NAMED | UNPAIRED | PARTED | LEFT_OUT);
    if (!byPath && !partial && reasons === 0) continue;
    const start = copy[t + 2]!, end = copy[t + 3]!;
    parts.push(fragment.slice(from, start), REDACTED);
    length += start - from;
    if (byPath) { if (firstByPath < 0) firstByPath = length; }
    else if (partial) { if (firstPartial < 0) firstPartial = length; }
    else if (reasons & NAMED) { if (firstNamed < 0) firstNamed = length; }
    else {
      // 444-R3-2: this clone's own reasons first, then one carried in from another clone, so a carried one never takes an own
      // one's place.
      const mine = ownWhy(id) & reasons;
      if (mine & UNPAIRED) { if (firstUnpaired < 0) firstUnpaired = length; }
      else if (mine & PARTED) { if (firstParted < 0) firstParted = length; }
      else if (mine & LEFT_OUT) { if (firstLeftOut < 0) firstLeftOut = length; }
      else if (reasons & UNPAIRED) { if (firstUnpairedShared < 0) firstUnpairedShared = length; }
      else if (reasons & PARTED) { if (firstPartedShared < 0) firstPartedShared = length; }
      else if (firstLeftOutShared < 0) firstLeftOutShared = length;
    }
    length += REDACTED.length;
    from = end;
  }
  parts.push(fragment.slice(from));
  return {
    text: parts.join(""), named: firstNamed, headless: -1, inFiles: true,
    ...(firstPartial >= 0 ? { partial: firstPartial } : {}), ...(firstByPath >= 0 ? { path: firstByPath } : {}),
    ...(firstUnpaired >= 0 ? { unpaired: firstUnpaired } : {}), ...(firstParted >= 0 ? { parted: firstParted, partedCause: cause } : {}),
    ...(firstUnpairedShared >= 0 ? { unpairedShared: firstUnpairedShared } : {}), ...(firstPartedShared >= 0 ? { partedShared: firstPartedShared } : {}),
    ...(firstLeftOut >= 0 ? { leftOut: firstLeftOut } : {}), ...(firstLeftOutShared >= 0 ? { leftOutShared: firstLeftOutShared } : {}),
  };
}

/**
 * GitLab #2430, each clone's verdict: 1 when one of its own two files has a path that names a credential, 2 when it
 * shares copied lines, directly or through other clones, with a clone that does, and 0 otherwise.
 *
 * 404-R2-1: jscpd reports three matching copies as pairs. MEASURED by the review through real jscpd: with the same
 * text in `config/secrets.ts` and two ordinary files, one pair named the secrets file and was hidden, and the pair
 * between the two ordinary files printed the same value in the same report. So clones are grouped: two clones that name
 * the same file over lines that overlap copy some of the same text, a group is every clone joined that way, and one
 * credential-named path hides every literal of every clone in its group. A second copy's reported end is not its own
 * (see above), so each copy is taken to run at least as many lines as the fragment has.
 *
 * 404-S3-1: that is still a guess at the second copy's lines, and it falls short when the second copy has more line
 * breaks than the first. So where the files are read the group is decided on their tokens (quoteFromFiles), and the
 * lines here are what is left for a clone whose files are not read. The two only ever add to each other.
 */
function pathVerdicts(clones: readonly QuotedClone[], meter: { steps: number }): Uint8Array {
  const own = clones.map((clone) => credentialPathName(clone.firstFile.name) || credentialPathName(clone.secondFile.name));
  const verdicts = Uint8Array.from(own, (named) => (named ? 1 : 0));
  if (!own.includes(true)) return verdicts;
  const regions = new Map<string, Array<[from: number, to: number, clone: number]>>();
  clones.forEach((clone, index) => {
    let lines = 0;
    for (let at = clone.fragment.indexOf("\n"); at >= 0; at = clone.fragment.indexOf("\n", at + 1)) lines++;
    for (const ref of [clone.firstFile, clone.secondFile]) {
      if (!Number.isFinite(ref.start)) continue;
      const list = regions.get(ref.name) ?? [];
      if (list.length === 0) regions.set(ref.name, list);
      list.push([ref.start, Math.max(Number.isFinite(ref.end) ? ref.end! : ref.start, ref.start + lines), index]);
    }
  });
  const groups = disjointSets(clones.length);
  for (const list of regions.values()) {
    list.sort((a, b) => a[0] - b[0]);
    // In order of their first lines, a copy that starts no later than the last line reached so far overlaps the run.
    let reach = -Infinity, holder = -1;
    for (const [from, to, index] of list) {
      meter.steps++;
      if (from <= reach) groups.unite(index, holder); else holder = index;
      reach = Math.max(reach, to);
    }
  }
  const named = new Uint8Array(clones.length);
  own.forEach((byOwnPath, index) => { if (byOwnPath) named[groups.find(index)] = 1; });
  for (let index = 0; index < clones.length; index++) if (!own[index] && named[groups.find(index)] === 1) verdicts[index] = 2;
  return verdicts;
}

/** What the quote needs of jscpd's record of one clone. */
interface QuotedClone { format: string; fragment: string; firstFile: CloneFileRef; secondFile: CloneFileRef; compared?: CloneComparison }

/**
 * What each clone's finding may quote, in the order given. With `source`, a clone whose two files are both readable
 * source files of its format is judged on what the files show; a file over the limit, or one this module did not read
 * from its start to its end, withholds the quote. Without `source`, or when a file is not readable or does not hold
 * the copy where the report says, the copied text is judged alone (quoteCodeClone). Each file is read once, however
 * many clones name it.
 *
 * GitLab #2430 (operator ruling 2026-12-01, "Hide by path"): a clone in a file whose PATH names a credential
 * (`config/secrets.ts`, `auth/keys.js`, `lib/api-keys.py`) has every string, number and comment of its quote hidden,
 * in every format and whether or not its files were read. Such a file holds values by design, under names that say
 * nothing (`stripe`, `primary`), which no statement rule sees. The path is read with the same vocabulary as a name in
 * the code, less a few words that are ordinary in paths (credentialPathName), over the whole path the report gives, so a folder counts as its file name does. Either
 * file's path is enough: the quoted text is the first file's, and the second copy holds the same values. So does every
 * other copy of that text, which the report gives as further clones: the verdict is one for the whole group of clones
 * that share copied lines (pathVerdicts) or, where the files are read, copied tokens (quoteFromFiles). The words and
 * structure of the quote stay, and so do the finding, its files and its line ranges.
 *
 * 404-R3-1: a group is made of every clone given here, so the caller gives every clone the report holds, the ones it
 * writes no finding for included, and uses the quotes of the ones it does. MEASURED by the review through real jscpd:
 * a 6-line block in `api-keys/stripe.ts` and at the top of two longer files gave a 7-line clone that named the keys
 * file and a 21-line clone between the other two, and with only the longer one given its values printed.
 */
export function quoteClones(clones: readonly QuotedClone[], source?: CloneSource, meter: { steps: number } = { steps: 0 }, skipped?: readonly string[] | "unlisted", ignored: readonly string[] = [], compared?: ComparedFiles, readings?: CredentialFileReadings): Array<CloneQuote | undefined> {
  const byPath = pathVerdicts(clones, meter);
  const quotes = clones.map((clone, index) => quoteCodeClone(clone.fragment, clone.format, byPath[index] !== 0));
  if (source !== undefined) quoteFromFiles(clones, quotes, byPath, source, meter, skipped, ignored, compared, readings);
  quotes.forEach((quote, index) => { if (quote?.path !== undefined && byPath[index] === 2) quote.pathShared = true; });
  return quotes;
}

/** GitLab #2509: per jscpd format, the files jscpd compared under it (its report's `statistics.formats[format].sources`). */
type ComparedFiles = Readonly<Record<string, readonly string[]>>;

/** Replaces, in `quotes`, the quote of each clone whose two files `source` reads with what the files show. */
function quoteFromFiles(clones: readonly QuotedClone[], quotes: Array<CloneQuote | undefined>, byPath: Uint8Array, source: CloneSource, meter: { steps: number }, skipped: readonly string[] | "unlisted" | undefined, ignored: readonly string[], compared: ComparedFiles | undefined, readings: CredentialFileReadings | undefined): void {
  const uses = new Map<string, Array<{ clone: number; second: boolean }>>();
  const planned: number[] = [];
  clones.forEach((clone, index) => {
    if (quotes[index] === undefined || !Object.hasOwn(NATIVE_EXTENSIONS, clone.format)) return;
    const native = NATIVE_EXTENSIONS[clone.format]!;
    const refs = [clone.firstFile, clone.secondFile];
    if (!refs.every((ref) => native.includes(extensionOf(ref.name)))) return;
    planned.push(index);
    refs.forEach((ref, side) => {
      const list = uses.get(ref.name) ?? [];
      if (list.length === 0) uses.set(ref.name, list);
      list.push({ clone: index, second: side === 1 });
    });
  });
  // Per clone: its copy's tokens, why its file was not read through, or undefined when the file or the copy is not there.
  const firsts: Array<Int32Array | Withheld | undefined> = [], seconds: Array<Int32Array | Withheld | undefined> = [];
  // GitLab #2457, per clone: its copy as jscpd compared it, undefined when the caller has no such reading of the file
  // or the copy does not start at one of its tokens.
  const firstsCompared: Array<ComparedCopy | undefined> = [], secondsCompared: Array<ComparedCopy | undefined> = [];
  // GitLab #2481, per clone: where the second copy ends by the report's end line, from the copy's start (0 when not said).
  const secondsEnd: number[] = [];
  // GitLab #2516, #2509, per clone: each file's reading and where its copy starts in it.
  const firstsAt: Array<{ file: FileReading; at: number } | undefined> = [], secondsAt: Array<{ file: FileReading; at: number } | undefined> = [];
  // GitLab #2477: every file read with jscpd's tokens of it, by name, where the rest of a parted copy is looked for.
  const read = new Map<string, ComparedFile>();
  const comparisonKeys = new Map<CloneComparison, string>();
  // GitLab #2509: one comparison per key, for asking jscpd's tokens of a file no clone names.
  const howOf = new Map<string, CloneComparison>();
  const keyOf = (how: CloneComparison): string => {
    let key = comparisonKeys.get(how);
    if (key === undefined) comparisonKeys.set(how, key = JSON.stringify([how.mode, how.ignoreCase, how.ignorePattern, how.formatsExts, how.formatsNames]));
    if (!howOf.has(key)) howOf.set(key, how);
    return key;
  };
  const ids: TokenIds = { next: 0, named: [], pathed: [], unpaired: [], unpartnered: [], parted: [], leftOut: [], statement: [], statements: 0 };
  // GitLab #3178: the files of a clone that were not there to read, or no longer held the copy where the report places it.
  const notThere = new Set<string>();
  for (const [name, list] of uses) {
    const got = source(name);
    if (got === undefined) notThere.add(name);
    const before = ids.next;
    // An extension belongs to one format, so every clone that names this file names it under the same one.
    const file = got === undefined ? undefined
      : "tooLarge" in got ? "file-too-large" : readWholeFile(got.text, clones[list[0]!.clone]!.format, extensionOf(name), meter);
    if (typeof file === "object") { file.firstStatement = ids.statements; ids.statements += file.statements; }
    // jscpd's tokens of this file, asked for once, under the settings of the first clone that names how it was compared.
    let compared: { key: string; index: ComparedIndex | undefined } | undefined;
    for (const use of list) {
      const clone = clones[use.clone]!;
      let copy: Int32Array | Withheld | undefined;
      let alike: ComparedCopy | undefined;
      if (typeof file !== "object") copy = file;
      else {
        const at = use.second ? offsetOf(file, clone.secondFile.startLoc?.line, clone.secondFile.startLoc?.column) : locateFirst(file, clone.firstFile, clone.fragment);
        if (at >= 0) {
          // No more tokens of the second copy than the fragment has characters: its own end is not known.
          const to = use.second ? file.src.length : at + clone.fragment.length, limit = use.second ? clone.fragment.length : Infinity;
          copy = copyTokens(file, at, to, limit, ids, meter);
          (use.second ? secondsAt : firstsAt)[use.clone] = { file, at };
          if (use.second) {
            const line = clone.secondFile.end;
            secondsEnd[use.clone] = typeof line === "number" && Number.isInteger(line) && line >= 1 ? (line < file.lineStarts.length ? file.lineStarts[line]! : file.src.length) - at : 0;
          }
          const how = clone.compared;
          if (how !== undefined && source.compared !== undefined) {
            const key = keyOf(how);
            if (compared === undefined) {
              const tokens = source.compared(name, file.src, how);
              compared = { key, index: tokens === undefined ? undefined : comparedIndex(tokens, clone.format, how.ignoreCase, meter) };
            }
            // A clone of another run, compared under other settings, has no reading here: one is kept for a file.
            if (compared.index !== undefined && compared.key === key) alike = comparedCopy(file, compared.index, at, to, limit, ids, meter);
          }
        } else notThere.add(name);
      }
      (use.second ? seconds : firsts)[use.clone] = copy;
      (use.second ? secondsCompared : firstsCompared)[use.clone] = alike;
    }
    if (typeof file === "object" && compared?.index !== undefined) {
      read.set(name, { file, index: compared.index, key: compared.key, format: clones[list[0]!.clone]!.format, pathed: credentialPathName(name) });
    }
    // A token gets its number in the file that holds it, so every number given since `before` is this file's.
    if (credentialPathName(name)) for (let id = before; id < ids.next; id++) { meter.steps++; ids.pathed.push(id); }
  }
  // 404-S3-1: a credential-path file that was not read through (a syntax error, too large, nested too deep) numbers no
  // token, so the copy in the other file of its clone carries the mark, and sameLiterals takes it to every copy matched
  // to that one. Only then: where both files were read the copies are matched (below), and a second copy's tokens run
  // on past where it ends, as its own end is not known, so here its mark can reach past the copy and hide more.
  // MEASURED by the review through real jscpd at 14a051eaa: 12 lines in `zz/secrets.ts` above a syntax error, and in
  // `lib/b.ts` under a preamble spread over 25 lines, gave `lib/a.ts:2-14 <-> lib/b.ts:2-13`, whose values printed.
  for (const index of planned) {
    const copies = [firsts[index], seconds[index]];
    if (byPath[index] !== 1 || copies.every((copy) => typeof copy === "object")) continue;
    for (const copy of copies) {
      if (typeof copy !== "object") continue;
      for (let t = 4; t < copy.length; t += STRIDE) { meter.steps++; if (copy[t]! >= 0) ids.pathed.push(copy[t]!); }
    }
  }
  // GitLab #2477: a verified clone whose copies part before the quoted copy's end. The rest is looked for in the files read
  // here, before the literals' numbers are counted, as a place found numbers the literals of its file.
  const parted: Parted[] = [];
  for (const index of planned) {
    const one = firstsCompared[index], other = secondsCompared[index], how = clones[index]!.compared;
    if (how === undefined || one === undefined || other === undefined) continue;
    const matched = alikeCount(one, other, meter);
    if (matched >= how.minTokens && matched < one.tokens.length / COMPARED - 1) {
      const at = firstsAt[index]!, text = at.file.src.slice(at.at);
      parted.push({ clone: index, copy: one, file: clones[index]!.firstFile.name, key: keyOf(how), format: clones[index]!.format, frame: how.minTokens, from: matched, text: how.ignoreCase ? text.toLocaleLowerCase() : text });
    }
  }
  // 444-S2-1, 444-R3-1: a verified walk that matched every token but the copy's last one did not part, and a literal jscpd left
  // out just before that last token has a counterpart only where jscpd read it beside another copy. It is hidden only where
  // that copy may be one this report does not walk: the comparison is blind, or a compared file of it that gives no tokens holds
  // every token of the last frame jscpd matched. Elsewhere it keeps the gap rules' answer, as on main.
  const tails: Array<{ clone: number; copy: ComparedCopy; group: string; frame: number; text: string }> = [];
  for (const index of planned) {
    const one = firstsCompared[index], other = secondsCompared[index], how = clones[index]!.compared, first = firsts[index];
    if (how === undefined || one === undefined || other === undefined || typeof first !== "object") continue;
    const matched = alikeCount(one, other, meter);
    if (matched < how.minTokens || matched !== one.ends.length - 1 || copyGap(first, one, matched, meter).length === 0) continue;
    const at = firstsAt[index]!, text = at.file.src.slice(at.at);
    tails.push({ clone: index, copy: one, group: `${keyOf(how)}\0${clones[index]!.format}`, frame: how.minTokens, text: how.ignoreCase ? text.toLocaleLowerCase() : text });
  }
  const groups = new Map<string, [key: string, format: string]>();
  for (const one of parted) groups.set(`${one.key}\0${one.format}`, [one.key, one.format]);
  for (const tail of tails) groups.set(tail.group, tail.group.split("\0") as [string, string]);
  const [files, blind, opaque] = groups.size > 0 ? searchedFiles(groups, read, compared, source, howOf, ids, meter) : [[], new Set<string>(), new Map<string, string[]>()];
  const rests = parted.length > 0 ? searchRests(parted, read.size, files, blind, opaque, ids, meter) : new Map<number, PartedRest>();
  const leftOutClones = new Set(tails.filter((tail) => blind.has(tail.group)
    || frameMayBeIn(opaque.get(tail.group), tail.copy, tail.text, tail.copy.ends.length - 1 - tail.frame, tail.frame, meter)).map((tail) => tail.clone));
  const withheld = (why: Withheld): CloneQuote => ({ withheld: why, named: -1, headless: -1 });
  const same = disjointSets(ids.next);
  const quoted: Array<[clone: number, copy: Int32Array]> = [];
  // 435-R1-1, per clone: the literals its own walks hid as `unpaired` (in either copy) and as `parted`, and why the parted
  // search ended, so its note can tell its own reason from one a literal carries in from another clone's walk.
  const own = new Map<number, { unpaired: number[]; parted: number[]; leftOut: number[]; cause: PartedCause }>();
  // GitLab #2457: the clone whose walks last gave each literal of a quoted copy a partner, as its index plus one.
  const partnered = new Int32Array(ids.next);
  for (const index of planned) {
    const first = firsts[index], second = seconds[index];
    // A file that was read and not understood withholds the quote, whichever copy it holds; only then does a file
    // that is not there leave the copied text to be judged alone.
    if (typeof first === "string") quotes[index] = withheld(first);
    else if (typeof second === "string") quotes[index] = withheld(second);
    else if (first !== undefined && second !== undefined) {
      // A hand-written lexer reads a string that carries code (an f-string, a raw string with `${}`) as one token, so a
      // copy that starts or ends inside one has no reading of the code in it, and a file read out of step shows up as
      // exactly this. The parser's tokens are exact, and a template's code is not inside its pieces: there the cut
      // piece is hidden.
      let cut = false;
      if (FORMATS[clones[index]!.format]!.lang !== "js") for (let t = 0; t < first.length && !cut; t += STRIDE) cut = (first[t]! & LITERAL_PARTIAL) !== 0;
      // Before either answer: a clone that gets no quote still says which literals of its two files are the same ones.
      const unite = (mine: number, other: number): void => { partnered[mine] = index + 1; same.unite(mine, other); };
      const [agreed, stop, otherStop] = sameLiterals(first, second, unite, meter);
      const how = clones[index]!.compared;
      if (how !== undefined) {
        // GitLab #2457, #2464: the same question over the tokens jscpd compared. It adds to what sameLiterals joined.
        const one = firstsCompared[index], other = secondsCompared[index];
        const matched = one !== undefined && other !== undefined ? comparedAlike(one, other, unite, meter) : 0;
        const verified = matched >= how.minTokens;
        // GitLab #2477: past where the copies part, each place found for the rest is joined to the quoted copy, and a rest
        // no file read holds (from `partedAt` in the copy) is hidden. A place found gives no partner: a literal of the rest
        // is still held to the statement rule below, as it was when the place was not looked for, so this only adds.
        const rest = rests.get(index);
        if (rest !== undefined) {
          for (const [from, copy, count, restGaps] of rest.found) {
            uniteMatched(one!, from, copy, count, same.unite, meter);
            // 444-S1-2: and so are the literals jscpd left out between the same two compared tokens of each.
            for (const [g, held] of restGaps) if (from + g < one!.ends.length) uniteAll([...copyGap(first, one!, from + g, meter), ...held], same.unite);
          }
        }
        // 444-S1-2: the literals each copy holds between the same two matched compared tokens are one gap in two copies, so
        // they are joined like the literals jscpd compared: a name in any copy of the text, in this clone or another, reaches them.
        // On a verified walk only, as gapNames: a shorter one was not made on what jscpd compared.
        if (verified) {
          for (let g = 1; g <= matched && g < one!.ends.length && g < other!.ends.length; g++) {
            const quotedGap = copyGap(first, one!, g, meter);
            if (quotedGap.length > 0) uniteAll([...quotedGap, ...copyGap(second, other!, g, meter)], same.unite);
          }
        }
        // 444-S2-1: the hidden part starts where the last token the search covered ENDS, so a literal jscpd left out just before
        // the first token it did not cover (a jscpd:ignore region, a weak-mode comment) is hidden with the rest: that gap was
        // matched against the copy the search did not walk, whose literals were never joined. `uncovered` is never 0 here (a
        // verified walk matched at least `minTokens` tokens before it).
        const partedAt = rest !== undefined && rest.uncovered < one!.tokens.length / COMPARED - 1 ? one!.ends[rest.uncovered - 1]! : -1;
        const mine = { unpaired: [] as number[], parted: [] as number[], leftOut: [] as number[], cause: rest?.cause ?? "found" };
        own.set(index, mine);
        // 444-S2-1: see `tails` above. MEASURED 2026-12-04 through real jscpd: a Markdown block held the same region under
        // `signingKey` and jscpd reported it as a clone of its own, so a.ts's region was compared with nothing it walks.
        if (leftOutClones.has(index)) for (const id of copyGap(first, one!, matched, meter)) { ids.leftOut.push(id); mine.leftOut.push(id); }
        // 444-S3-1: a rest the search did not walk was matched, from the start of the frame it could not place (`uncovered -
        // minTokens + 1`), against a copy whose literals were never joined; the literals jscpd left out between the tokens of
        // that frame are hidden with the rest, as a found place's would have been joined.
        if (verified && rest !== undefined && rest.cause !== "found") {
          for (let g = Math.max(1, rest.uncovered - how.minTokens + 1); g <= rest.uncovered && g < one!.ends.length; g++) {
            for (const id of copyGap(first, one!, g, meter)) { ids.parted.push(id); mine.parted.push(id); }
          }
        }
        const gaps = verified && secondsAt[index] !== undefined ? gapNames(one!, other!, matched, secondsAt[index]!, meter) : undefined;
        for (let t = verified ? 0 : stop; t < first.length; t += STRIDE) {
          meter.steps++;
          const id = first[t + 4]!;
          if (id < 0) continue;
          if (verified && partedAt >= 0 && first[t + 3]! > partedAt) { ids.parted.push(id); mine.parted.push(id); }
          // The tokens walked were jscpd's: a literal neither walk gave a partner was compared with nothing. GitLab #2516: one
          // in a gap the other copy's text names is hidden as named.
          else if (verified) {
            if (partnered[id] !== index + 1) {
              ids.unpartnered.push(id);
              if (gaps!(first[t + 2]!, first[t + 3]!)) ids.named.push(id);
            }
          }
          // They were not (jscpd matched a frame of `minTokens` from these two starts), or there were none to walk.
          // Where this module's own walk stops is then no evidence of where the copies part, so nothing after it is shown.
          else { ids.unpaired.push(id); mine.unpaired.push(id); }
        }
        // GitLab #2481: nor is the rest of the other copy, so a clone of a third file that copies it hides what it holds too.
        // Its own end is not known: as many tokens as the quoted copy has left, or to the report's end line when that is further.
        if (!verified && stop < first.length) {
          const left = (first.length - stop) / STRIDE, end = secondsEnd[index] ?? 0;
          for (let t = otherStop, n = 0; t < second.length && (n < left || second[t + 2]! < end); t += STRIDE, n++) {
            meter.steps++;
            if (second[t + 4]! >= 0) { ids.unpaired.push(second[t + 4]!); mine.unpaired.push(second[t + 4]!); }
          }
        }
      }
      if (cut) quotes[index] = withheld("partial-literal");
      // jscpd matched at least its first frame of tokens from these two starts, so copies that share no token at all
      // were not read here as jscpd read them.
      else if (agreed === 0) quotes[index] = withheld("copies-unmatched");
      else quoted.push([index, first]);
    }
  }
  // GitLab #3178: read for any preview that quotes text, a copy judged on its own text included (a clone in a document's code block).
  const fromFile = literalsOfSkippedCredentialFiles(planned.length > 0 || quotes.some((quote) => quote?.text !== undefined), skipped, ignored, source, meter, readings);
  const byFile = new Uint8Array(clones.length);
  if (fromFile.hashes.size > 0 || fromFile.unread) {
    const holds = valueFinder(fromFile.inside, meter);
    // Per literal that no copy cuts: whether it holds a value inside it (2) or not (1), as many clones can copy one literal.
    const looked = new Uint8Array(ids.next);
    const holdsInside = (copy: Int32Array, t: number, { file, at }: { file: FileReading; at: number }): boolean => {
      const id = copy[t + 4]!, cut = (copy[t]! & LITERAL_PARTIAL) !== 0;
      if (!cut && looked[id] !== 0) return looked[id] === 2;
      const text = file.src.slice(at + copy[t + 2]!, at + copy[t + 3]!);
      // A string in each of its readings, quote marks off as literalHashes has them. A comment, a piece of a template or markup
      // text with an apostrophe near its start is also taken as written and with its escapes read.
      const texts = [...literalTexts(copy[t]! & KIND, text), ...(/^[^"'`]{0,4}["'`][^]*["'`]#*$/.test(text) ? [] : [text.toLowerCase(), decodeEscapes(text).toLowerCase()])];
      const found = [...new Set(texts)].some(holds);
      if (!cut) looked[id] = found ? 2 : 1;
      return found;
    };
    for (const index of planned) {
      for (const [copy, place] of [[firsts[index], firstsAt[index]], [seconds[index], secondsAt[index]]] as const) {
        if (typeof copy !== "object") continue;
        for (let t = 0; t < copy.length; t += STRIDE) {
          meter.steps++;
          if (copy[t + 4]! >= 0 && (fromFile.unread || fromFile.hashes.has(copy[t + 1]!) || fromFile.hashes.has(copy[t + 5]!) || fromFile.hashes.has(copy[t + 6]!) || holdsInside(copy, t, place!))) { ids.pathed.push(copy[t + 4]!); byFile[index] = 1; }
        }
      }
    }
    // GitLab #3178: the hiding above reaches only a copy read from its two files. A copy judged on its own text (a file not
    // readable, one that no longer holds the copy, a document's code block) printed a value the files hold, and printed every
    // value while those files were not all read (MEASURED on main 09e71091b through runJscpd and cloneSourceIn, in the
    // findings, the HTML report and the SARIF). Its preview is withheld; the finding keeps its files, line ranges and size.
    const fromFiles = new Set(quoted.map(([index]) => index));
    const because: Withheld = fromFile.unread ? "credential-values-unknown" : "copy-unchecked";
    clones.forEach((clone, index) => {
      if (fromFiles.has(index) || quotes[index]?.text === undefined) return;
      quotes[index] = withheld(because);
      for (const { name } of [clone.firstFile, clone.secondFile]) if (notThere.has(name) && readings !== undefined && !readings.cloneFiles.includes(name)) readings.cloneFiles.push(name);
    });
  }
  // Every pair has spoken: a literal is hidden when its own file hides it, or the file of any copy it was matched to.
  const hidden = new Uint8Array(ids.next);
  for (const id of ids.named) { meter.steps++; hidden[same.find(id)]! |= NAMED; }
  // 404-S3-1, the path verdict on the tokens: a literal read from a file whose path names a credential is that file's
  // value in every copy it was matched to, through however many pairs, wherever jscpd says a copy ends and however
  // its lines are broken. MEASURED by the review through real jscpd: 12 lines in `zz/secrets.ts`, and in two files
  // under a preamble on 1 line in one and over 25 in the other, gave `lib/a.ts:2-14 <-> lib/b.ts:2-13` for a copy
  // that ends on line 38; no line of it met the clone that named the secrets file, and its values printed.
  for (const id of ids.pathed) { meter.steps++; hidden[same.find(id)]! |= PATHED; }
  // GitLab #2457: like a name, this holds for a literal in every clone that copies it and for every copy matched to it.
  // 412-S1-3 (X1, X2): hidden in the one clone whose walk stopped, a value printed in another clone of the same lines.
  for (const id of ids.unpaired) { meter.steps++; hidden[same.find(id)]! |= UNPAIRED; }
  // GitLab #2477: so does a parted rest that no file read holds.
  for (const id of ids.parted) { meter.steps++; hidden[same.find(id)]! |= PARTED; }
  for (const id of ids.leftOut) { meter.steps++; hidden[same.find(id)]! |= LEFT_OUT; }
  // The statement rule (see the module): a literal that was compared with nothing is hidden when another literal of its
  // statement is hidden for a credential name, which then came through that one's partner (a name in the literal's own
  // file hides its whole statement already). One round: a statement counts as named by what the walks joined, not by
  // what this rule adds.
  if (ids.unpartnered.length > 0) {
    const namedStatement = new Uint8Array(ids.statements);
    for (let id = 0; id < ids.next; id++) { meter.steps++; if ((hidden[same.find(id)]! & NAMED) !== 0) namedStatement[ids.statement[id]!] = 1; }
    for (const id of ids.unpartnered) { meter.steps++; if (namedStatement[ids.statement[id]!] === 1) hidden[same.find(id)]! |= NAMED; }
  }
  const why = (id: number): number => hidden[same.find(id)]!;
  for (const [index, copy] of quoted) {
    for (let t = 0; t < copy.length && byPath[index] === 0; t += STRIDE) {
      meter.steps++;
      if (copy[t + 4]! >= 0 && (hidden[same.find(copy[t + 4]!)]! & PATHED) !== 0) byPath[index] = 2;
    }
    // 435-R1-1: a reason this clone's own walks gave a literal (it, or a literal of either copy matched to it, was hidden
    // by them) is told apart from one carried in from another clone, which its note calls shared.
    const mine = own.get(index);
    const roots = new Map<number, number>();
    for (const id of mine?.unpaired ?? []) { meter.steps++; roots.set(same.find(id), UNPAIRED); }
    for (const id of mine?.parted ?? []) { meter.steps++; const root = same.find(id); roots.set(root, (roots.get(root) ?? 0) | PARTED); }
    for (const id of mine?.leftOut ?? []) { meter.steps++; const root = same.find(id); roots.set(root, (roots.get(root) ?? 0) | LEFT_OUT); }
    const ownWhy = (id: number): number => roots.get(same.find(id)) ?? 0;
    quotes[index] = quoteCopy(clones[index]!.fragment, copy, why, ownWhy, mine?.cause ?? "found", byPath[index] !== 0, meter);
    if (byFile[index] === 1 && byPath[index] === 2) quotes[index]!.pathFile = fromFile.unlisted ? "unlisted" : true;
  }
}

/**
 * GitLab #2509: the rest of each parted copy, searched for twice: in the files read for the clones, as before #2509, and in
 * every file jscpd compared. Every place either search found is joined, so a credential name at any of them hides the
 * literal; where the rest is left open is the second search's answer, as it looked everywhere the first did and further.
 * With the second search alone, three previews of the carbon pin hid less than main (MEASURED 2026-12-03): it walks other
 * places and other frames, and stops at a frame with too many places or a comparison it did not search, so it need not
 * join every place the first search joined.
 */
function searchRests(parted: readonly Parted[], readCount: number, files: readonly SearchedFile[], blind: ReadonlySet<string>, opaque: ReadonlyMap<string, readonly string[]>, ids: TokenIds, meter: { steps: number }): Map<number, PartedRest> {
  const before = partedRests(parted, files.slice(0, readCount), new Set(), new Map(), ids, meter);
  const every = partedRests(parted, files, blind, opaque, ids, meter);
  for (const [clone, rest] of every) rest.found.push(...before.get(clone)!.found);
  return every;
}

/**
 * GitLab #2509: the files the search for parted rests looks in (those read for the clones first, in the order they were read), and the comparisons it may not trust: every file jscpd
 * compared under a parted copy's format, the files read for the clones first and then the others, each read here and asked
 * for jscpd's tokens under the parted copy's comparison. A comparison is `blind` when a compared file of its format gave no
 * text (not readable, over the size limit), or when the report does not list its compared files. A file that gave text and
 * no tokens (jscpd reads Markdown, Vue, Svelte and Astro files with a tokenizer of its own) is `opaque`: its text is kept,
 * and partedRests fails closed on it only for a frame whose every token it holds.
 */
function searchedFiles(groups: ReadonlyMap<string, [key: string, format: string]>, read: ReadonlyMap<string, ComparedFile>, compared: ComparedFiles | undefined, source: CloneSource, howOf: ReadonlyMap<string, CloneComparison>, ids: TokenIds, meter: { steps: number }): [SearchedFile[], Set<string>, Map<string, string[]>] {
  const files: SearchedFile[] = [];
  const blind = new Set<string>();
  // Per comparison, the text of each compared file jscpd gave no tokens of here (lower-cased under ignoreCase).
  const opaque = new Map<string, string[]>();
  for (const [name, file] of read) files.push({ name, index: file.index, key: file.key, format: file.format, pathed: file.pathed, reading: () => file.file });
  for (const [group, [key, format]] of groups) {
    const names = compared?.[format];
    if (names === undefined || source.compared === undefined) { blind.add(group); continue; }
    const how = howOf.get(key)!;
    for (const name of names) {
      meter.steps++;
      const held = read.get(name);
      if (held !== undefined && held.key === key && held.format === format) continue;
      const got = source(name);
      if (got === undefined || "tooLarge" in got) { blind.add(group); break; }
      const tokens = source.compared(name, got.text, how);
      // 444-S1-1: jscpd turns CRLF into LF before it tokenizes Markdown, Astro and Svelte (@jscpd/tokenizer 4.2.6
      // tokenizeMarkdown, tokenizeAstro, tokenizeSvelte), so line ends are compared as LF on both sides. Vue keeps CRLF, and
      // reading it as LF too only makes the check fail closed more often.
      if (tokens === undefined) { (opaque.get(group) ?? opaque.set(group, []).get(group)!).push(asLf(how.ignoreCase ? got.text.toLocaleLowerCase() : got.text)); continue; }
      const text = got.text;
      let file: FileReading | null | undefined;
      const native = NATIVE_EXTENSIONS[format]?.includes(extensionOf(name)) === true;
      files.push({
        name, index: comparedIndex(tokens, format, how.ignoreCase, meter), key, format, pathed: credentialPathName(name),
        reading: () => {
          if (file === undefined) {
            const whole = native ? readWholeFile(text, format, extensionOf(name), meter) : undefined;
            file = typeof whole === "object" ? whole : null;
            if (file !== null) { file.firstStatement = ids.statements; ids.statements += file.statements; }
          }
          return file ?? undefined;
        },
      });
    }
  }
  return [files, blind, opaque];
}

/** The most skipped credential-named files read for their values; with more, every literal of every clone is hidden. */
const SKIPPED_CREDENTIAL_FILE_LIMIT = 100;

/** The jscpd format a file extension is filed under, for the formats this module lexes. */
const FORMAT_OF_EXTENSION: ReadonlyMap<string, string> = new Map(
  Object.entries(NATIVE_EXTENSIONS).flatMap(([format, extensions]) => extensions.map((extension): [string, string] => [extension, format])),
);

/**
 * GitLab #2446, the path rule for a credential-named file that jscpd did not compare. `skipped` is such a file's name:
 * one jscpd was asked to consider and left out for its size or line limit (or one under its minimum). runJscpd
 * lists the credential-named files jscpd was asked to consider, in a format it reads, and the report says which jscpd
 * compared. No clone names a skipped file, so the clones that carry its values are between two other files, where
 * nothing above marks them. Each is read here from its start to its end and the hashes of each string (decoded and as
 * written, see literalHashes), number and comment in it is kept, in one set for every language: a value in one file is
 * copied into code of any language (a `.ts` secret in a `.py` file, a JSON value in either). A `.json` file's string
 * values and (GitLab #2615) its keys are hashed decoded, as JSON.parse gives them, and its numbers by their source text (the reviver's
 * `source`), so a number past 2^53 or with trailing zeros is the text the code copy has. A clone that copies one of
 * them hides every literal, as it does for a file of its own whose path names a credential. A file that is not read
 * (over the limit, gone, not read through as source, not parsed, or past the cap) is `unread` and named in `readings`
 * with why (GitLab #2498), and every literal of
 * every clone is hidden, since what the file holds is not known; so is every literal when the files could not be listed
 * (`skipped` is "unlisted", GitLab #2469). A hash is the whole match, so a short value shared by
 * chance hides a quote it need not: the quote loses text, never the finding. GitLab #3601: `inside` holds the values also
 * looked for inside a longer string, number or comment (valueFinder), such as a password in a connection address: those that
 * count in a gitignored file (isIgnoredFileValue), of a skipped file too. Credential-named files jscpd did compare
 * are not read here: a UI component under `auth/` shares most of its strings with ordinary components, and hiding on
 * those would blank most previews (MEASURED 2026-12-01 on the pins, see the MR).
 */
function literalsOfSkippedCredentialFiles(
  any: boolean, skipped: readonly string[] | "unlisted" | undefined, ignored: readonly string[], source: CloneSource, meter: { steps: number },
  readings?: CredentialFileReadings,
): { hashes: Set<number>; inside: Set<string>; unread: boolean; unlisted: boolean } {
  const out = { hashes: new Set<number>(), inside: new Set<string>(), unread: false, unlisted: false };
  if (!any || skipped === undefined) return out;
  // GitLab #2469: the credential-named files could not be listed, so what they hold is not known.
  if (skipped === "unlisted") { out.unread = true; out.unlisted = true; return out; }
  // GitLab #2498: a file in a format that is read but was not read hides every literal; each is named for the report, and
  // so is a file in a format that is not read, whose values print as on main.
  const notRead = (name: string, why: CredentialFileUnread): void => { out.unread = true; readings?.unread.push({ name, why }); };
  let files = 0;
  for (const [name, isIgnored] of [...skipped.map((name) => [name, false] as const), ...ignored.map((name) => [name, true] as const)]) {
    if (!readForValues(name)) { readings?.otherFormat.push(name); continue; }
    if (files++ >= SKIPPED_CREDENTIAL_FILE_LIMIT) { notRead(name, "past-limit"); continue; }
    const got = source(name);
    if (got === undefined) { notRead(name, "not-readable"); continue; }
    if ("tooLarge" in got) { notRead(name, "too-large"); continue; }
    // 453-S5-2: the YAML parser's work grows with the text past what one scan should spend; past the bound it is not read.
    if (YAML_EXTENSIONS.has(extensionOf(name)) && got.text.length > YAML_READ_LIMIT) { notRead(name, "too-large"); continue; }
    // GitLab #3178: bytes that are not UTF-8 text (a UTF-16 file, a binary one) read as NUL or U+FFFD, and a dotenv file read so
    // gave no value while the file held one (MEASURED: a UTF-16 `.env` was read through with no value, and its value printed).
    if (got.text.includes("\u0000") || got.text.includes("\uFFFD")) { notRead(name, "not-decoded"); continue; }
    // 453-S1-1: a file read through in which no string or number was found is not reported as read for its values. A
    // gitignored file's literals that the length rule turns down still count as found: the report says that rule.
    let found = 0;
    const keep = isIgnored ? (kind: number, text: string, owned: boolean): boolean => { found++; return isIgnoredFileValue(kind, text, owned); } : undefined;
    const own = new Set<number>();
    const whole: TakeText = (text) => own.add(hashOf(text));
    // GitLab #3601: a value that counts in a gitignored file is looked for inside longer literals too, and a skipped file's under
    // the same rule: matched whole, each of its literals counts, but its `0` or `id` is inside most literals of any code. A
    // blank value is no secret, and is inside every indented comment. A data file's value over several lines (a key block) is
    // looked for by each line of 8 characters or more too, a rule of dashes left out, as code often holds one line to a string.
    const inside: TakeText = (text) => {
      for (const one of dataFile(name) && /[\r\n]/.test(text) ? [text, ...text.split(/[\r\n]+/).map((line) => line.trim()).filter((line) => line.length >= IGNORED_VALUE_LENGTH && /[\p{L}\p{N}]/u.test(line))] : [text]) {
        if (one.trim() !== "") out.inside.add(one.slice(0, INSIDE_LENGTH));
      }
    };
    if (!addFileLiteralHashes(name, got.text, isIgnored ? (text) => { whole(text); inside(text); } : whole, meter, keep)) { notRead(name, "not-parsed"); continue; }
    // GitLab #3734: a skipped file is read a second time for those values, and that reading can fail when the first did not.
    if (!isIgnored && !addFileLiteralHashes(name, got.text, inside, meter, isIgnoredFileValue)) { notRead(name, "not-parsed"); continue; }
    // 453-S5-1: a data file's parser can miss a value another reader of the format gives; the plain reading adds each line's.
    if (dataFile(name)) addPlainLineHashes(got.text, whole, meter, keep, readAsDotenv(name) ? inside : undefined);
    if (!isIgnored) found = own.size;
    for (const hash of own) out.hashes.add(hash);
    (found === 0 ? readings?.noValue : readings?.read)?.push(name);
  }
  return out;
}

/**
 * GitLab #3601: the most characters of a value looked for inside a longer literal. A longer value is looked for by its start,
 * which finds it wherever the whole value is, so the work at each place of a literal does not grow with the value.
 */
const INSIDE_LENGTH = 64;

/**
 * GitLab #3601: whether a lower-cased text holds one of `values` anywhere in it. A value that starts with another is left out, as
 * the shorter one is found wherever it is. No value left then starts with another, so the one value that can start at
 * a place is the last one sorted at or before the text there (whatever sorts between a value and a text starting with
 * it starts with that value too), and each place takes one binary search however many values there are.
 */
function valueFinder(values: ReadonlySet<string>, meter: { steps: number }): (text: string) => boolean {
  const sorted: string[] = [];
  for (const value of [...values].sort()) if (sorted.length === 0 || !value.startsWith(sorted.at(-1)!)) sorted.push(value);
  const starts = new Set(sorted.map((value) => value.charCodeAt(0)));
  return (text) => {
    for (let at = 0; at < text.length; at++) {
      meter.steps++;
      if (!starts.has(text.charCodeAt(at))) continue;
      const here = text.slice(at, at + INSIDE_LENGTH);
      let low = 0, high = sorted.length;
      while (low < high) {
        meter.steps++;
        const middle = (low + high) >> 1;
        if (sorted[middle]! <= here) low = middle + 1; else high = middle;
      }
      if (low > 0 && here.startsWith(sorted[low - 1]!)) return true;
    }
    return false;
  };
}

/** 453-S5-2: the most characters of a YAML file read for its values (yaml 2.9.1 with uniqueKeys off is linear in them). */
const YAML_READ_LIMIT = 400_000;
const YAML_EXTENSIONS: ReadonlySet<string> = new Set(["yml", "yaml"]);

/** GitLab #2498: why a credential-named file left out of the comparison was not read for its values. */
export type CredentialFileUnread = "past-limit" | "not-readable" | "too-large" | "not-parsed" | "not-decoded";
/**
 * GitLab #2498, filled by quoteClones: the credential-named files left out of the comparison that were read for their values,
 * the ones in a format that is read that were not (with why), the ones in a format that is not read (readForValues), and
 * the ones read through that gave no value this module counts (`noValue`, 453-S1-1). GitLab #3178: `cloneFiles`, the files
 * of a clone whose preview was withheld because the file could not be read, or no longer held the copy where the report
 * places it.
 */
export interface CredentialFileReadings { read: string[]; unread: Array<{ name: string; why: CredentialFileUnread }>; otherFormat: string[]; noValue: string[]; cloneFiles: string[] }

/** What takes each lower-cased text of a value read from a credential-named file. */
type TakeText = (text: string) => void;

/**
 * Gives `into` the values of one credential-named file (see literalsOfSkippedCredentialFiles), by its format; false when
 * the file could not be read through. JSON by JSON.parse, YAML by the yaml package, a dotenv file by its assignments, JSONC
 * and JSON5 as the JavaScript expression each is, and a programming language this module lexes as source code.
 */
function addFileLiteralHashes(name: string, text: string, into: TakeText, meter: { steps: number }, keep?: (kind: number, text: string, owned: boolean) => boolean): boolean {
  const extension = extensionOf(name);
  if (extension === "json") return addJsonLiteralHashes(text, into, meter, keep);
  if (extension === "yml" || extension === "yaml") return addYamlLiteralHashes(text, into, meter, keep);
  // A JSONC or JSON5 text is a JavaScript expression once in brackets; the line break ends a comment on its last line.
  const script = extension === "jsonc" || extension === "json5";
  // 453-S1-1: a dotenv-shaped name in a format read as source (`secrets/.env.ts`) is read as that source, as on main.
  if (!script && !FORMAT_OF_EXTENSION.has(extension) && dotenvFileName(name)) return addDotenvLiteralHashes(text, into, meter, keep);
  const file = readWholeFile(script ? `(${text}\n)` : text, script ? "javascript" : FORMAT_OF_EXTENSION.get(extension)!, script ? "js" : extension, meter);
  if (typeof file === "string") return false;
  const { k, s, e } = file.tokens;
  const owned = keep === undefined ? undefined : file.codedWhy();
  for (let t = 0; t < k.length; t++) {
    meter.steps++;
    // GitLab #2615: a word in a JSON5 text is a key written without quote marks, or a constant.
    if (script && k[t] === WORD) {
      const key = decodeEscapes(file.src.slice(s[t], e[t]));
      if (JSON5_CONSTANTS.has(key)) continue;
      if (keep === undefined || keep(STR, JSON.stringify(key), !credentialName(key) && (owned!(file.stmtOf[t]!) & 1) !== 0)) addValueHashes(into, STR, key);
      continue;
    }
    // GitLab #3728: a JSONC or JSON5 string shaped as an assignment, and a commented-out entry, give the value assigned too.
    // GitLab #3758: and so does a string or a comment of any source file that is read (`["DB_PASSWORD=..."]`, `# PASSWORD = "..."`).
    if (keep !== undefined && (k[t] === STR || k[t] === COMMENT)) {
      const written = file.src.slice(s[t], e[t]);
      const around = k[t] === STR && file.segOf[t]! >= 0 && (owned!(file.segOf[t]!) & 1) !== 0;
      for (const [name, value, later] of assignedValues(k[t] === STR ? stringBodies(written)?.decoded ?? written : written, meter)) {
        if (keep(STR, JSON.stringify(value), (around && !later) || credentialName(name))) addValueHashes(into, STR, value);
      }
    }
    if (k[t] === NL || file.segOf[t]! < 0) continue;
    if (keep !== undefined && !keep(k[t]!, file.src.slice(s[t], e[t]), (owned!(file.segOf[t]!) & 1) !== 0)) continue;
    for (const one of literalTexts(k[t]!, file.src.slice(s[t], e[t]))) into(one);
  }
  return true;
}

/**
 * GitLab #3728: a line shaped as an assignment: a name (after a comment mark, a list dash or `export`, in quote marks or with
 * brackets after it), an equals sign or a colon, and the rest of the line. A Compose `environment` item, a line of a ConfigMap
 * block, a YAML line with no space after its colon and a commented-out entry are each one text to their parser, and the
 * credential is the part after the name.
 */
const ASSIGNED = /^[#/* \t]*(?:-[ \t]+)?(?:export[ \t]+)?["'`]?([\w.-]+(?:\[[^\]]*\])*)["'`]?[ \t]*[=:]([^]*)$/;

/**
 * GitLab #3728: for each line of `text` shaped as an assignment (ASSIGNED), its name and the value assigned: whole, up to a
 * ` #`, ` //` or ` /*` tail, and (when it starts with a quote mark) up to that mark's partner; each without a block comment's
 * closing mark, a trailing comma, one pair of quote marks around it or a number's sign, and both with and without a closing
 * quote mark that has no partner (the pair is around the whole assignment, `"NAME=value"`, or the mark is the value's own).
 * 369-R1-1: only a value that holds a letter or digit, so a piece of syntax after a name (`{`, `|`, the `=` that ends a base64 text) is none. The caller holds each value to the length rule
 * (isIgnoredFileValue) before it is looked for inside longer text.
 * GitLab #3743: and, marked `later`, the value after every name on the line (laterValues) and the parts of an address's
 * user-info (addressValues). A key around the text owns the first value alone: a later one has a name of its own.
 */
function assignedValues(text: string, meter: { steps: number }): Array<[name: string, value: string, later: boolean]> {
  const out: Array<[string, string, boolean]> = [];
  for (const line of text.split(/\r\n?|\n/)) {
    meter.steps++;
    const match = ASSIGNED.exec(line);
    // The place of the sign the pattern reads: the line's first value, which a key around the text can own (387-S1-1).
    laterValues(line, match === null ? -1 : line.length - match[2]!.length - 1, meter, out);
    addressValues(line, meter, out);
    shapedValues(line, meter, out);
    if (match === null) continue;
    const rest = match[2]!.trim();
    const cuts = [rest, rest.split(/[ \t]#/, 1)[0]!, rest.split(/[ \t]\/[/*]/, 1)[0]!];
    const partner = /^["'`]/.test(rest) ? rest.indexOf(rest[0]!, 1) : -1;
    if (partner > 0) cuts.push(rest.slice(0, partner + 1));
    for (const value of cleanedValues(cuts)) out.push([match[1]!, value, false]);
  }
  return out;
}

/**
 * The values of `cuts`, each one reading of where a value ends: without a block comment's closing mark, a trailing comma, one
 * pair of quote marks around it or a number's sign, and both with and without a closing quote mark that has no partner.
 * 369-R1-1: only a value that holds a letter or digit.
 */
function cleanedValues(cuts: readonly string[]): Set<string> {
  const values = new Set<string>();
  for (const cut of cuts) {
    // A comment's closing mark by its two characters: a pattern with `\*+` tries every start of a long run of stars.
    const closed = cut.trim();
    const bare = (closed.endsWith("*/") ? closed.slice(0, -2) : closed).trim().replace(/,$/, "").trim();
    const last = bare.at(-1) ?? "";
    // 382-S2-1: a closing quote mark with no partner can be the value's own last character, so the text with it is kept too.
    const unpaired = bare.length > 1 && /^["'`]$/.test(last) && !bare.startsWith(last) && bare.indexOf(last) === bare.length - 1;
    const value = unpaired ? bare.slice(0, -1) : bare.length > 1 && /^["'`]$/.test(last) && bare.startsWith(last) ? bare.slice(1, -1) : bare;
    values.add(value);
    if (unpaired) values.add(bare);
    if (/^[-+]\d/.test(value)) values.add(value.slice(1));
  }
  for (const value of values) if (!/[\p{L}\p{N}]/u.test(value)) values.delete(value);
  return values;
}

/** GitLab #3743: a sign that assigns: an equals sign or a colon, a colon-equals sign, or an arrow. */
const ASSIGNS = /=>|->|:=|[=:]/g;
/** GitLab #3743: a character of a name anywhere on a line: a letter of any script, a digit, or one of `_ . / -`. */
const NAME_CHARACTER = /[\p{L}\p{N}_./-]/u;
/** GitLab #3743: the most characters read back for a name, and (past INSIDE_LENGTH, which is all the search uses) on for a value. */
const NAME_WINDOW = 64;
const VALUE_WINDOW = INSIDE_LENGTH + 16;
/** GitLab #3743: where the value after a name can end, beside a `#` and the partner of an opening quote mark: at a space, a `;`, a `,` or a `&`. */
const VALUE_ENDS: readonly RegExp[] = [/\s/, /;/, /,/, /&/];
/**
 * GitLab #3758: a mark that closes what a value stands in, with the mark that opens it: a round bracket, a square bracket or
 * a brace, read when its opening mark stands before the name; and a pipe, which has none, so what ends at one counts as a
 * word of the text does (8 characters or more).
 */
const VALUE_CLOSES: ReadonlyArray<readonly [close: string, open: string]> = [[")", "("], ["]", "["], ["}", "{"], ["|", ""]];
/** GitLab #3758: a word that says how a credential is presented, before the credential itself (`Authorization: Bearer ...`). */
const SCHEME_WORD = /^["'`]?(?:bearer|basic|token|digest|bot|apikey|api-key|negotiate|ssws)[ \t]+/i;
/** GitLab #3758: a default inside a variable expansion, `${NAME:-default}` (and the `-`, `:=`, `=`, `:?`, `:+` forms). */
const EXPANSION_DEFAULT = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-=?+])([^}]*)\}/g;
/** GitLab #3758: an option and its value as two words, `--password value`. */
const OPTION_PAIR = /(?:^|[ \t"'`])--?([A-Za-z][\w.-]*)[ \t]+(?=[^-\s])/g;
/** 387-R1-1: the text after a value's end mark starts another name and its sign (one or two words; a scheme's colon is no sign). */
const NEXT_NAME = /^["'`]?(?:[\p{L}\p{N}_.$/-]+ )?[\p{L}\p{N}_.$/-]+(?:\[[^\]]*\])?["'`]?[ \t]*(?:=>|->|:=|=|:(?!\/\/))/u;

/**
 * GitLab #3743: every name on a line with the value after it, not only the first: `-Dhost=db -Dpassword=...`, a connection
 * string's `Server=db;Password=...;`, a name after other words (`set NAME=...`, a long option after a program name), a name
 * of two words or with a slash or a letter outside ASCII, and one assigned with `:=`, `=>` or `->`. The name is the run of
 * name characters before the sign (quote marks or brackets after it or not), with one word before it when a single space
 * parts them (`api key`); the value is read to the end of the line, to a `#`, to the partner of an opening quote mark and
 * to each mark a value can end at (VALUE_ENDS), each reading kept beside the others. A scheme's colon (`https://`) assigns
 * nothing. Each name and value is read within a fixed window, so the work on a line grows with its length alone.
 *
 * 387-R1-1: a line of prose is shaped the same way (`the token: change it, then restart`), and its first word is no value.
 * A reading that ends at a space, `;`, `,` or `&` is one of a list when the line ends there or another name and sign
 * follows (NEXT_NAME); then it counts as any value does. When neither holds but the sign has no space on either side
 * (`--password=ab now`), it counts under its own name. Otherwise it is a word of a sentence: after a credential name it
 * counts only at 8 characters or more (given with no name), and after any other name it is no value.
 *
 * 387-S1-1: `first` is the place of the sign the anchored pattern reads. Its readings to the end of the line, to a `#`, to a
 * quote mark's partner and as one of a list are marked not later, so a credential key around the text owns them as it owns
 * the uncut value; every other reading is marked later and has its own name alone.
 */
function laterValues(line: string, first: number, meter: { steps: number }, out: Array<[string, string, boolean]>): void {
  ASSIGNS.lastIndex = 0;
  for (let sign = ASSIGNS.exec(line); sign !== null; sign = ASSIGNS.exec(line)) {
    meter.steps++;
    let end = sign.index;
    while (end > 0 && sign.index - end < 16 && (line[end - 1] === " " || line[end - 1] === "\t")) end--;
    if (end > 0 && (line[end - 1] === '"' || line[end - 1] === "'" || line[end - 1] === "`")) end--;
    if (end > 0 && line[end - 1] === "]") {
      const open = line.slice(Math.max(0, end - 32), end).lastIndexOf("[");
      if (open >= 0) end = Math.max(0, end - 32) + open;
      // GitLab #3758: a space between a name and its bracket (`NAME [primary]=...`).
      while (end > 0 && sign.index - end < 48 && (line[end - 1] === " " || line[end - 1] === "\t")) end--;
    }
    let start = end;
    while (start > 0 && end - start < NAME_WINDOW && NAME_CHARACTER.test(line[start - 1]!)) start--;
    if (start === end) continue;
    let wide = start;
    if (start > 1 && line[start - 1] === " " && NAME_CHARACTER.test(line[start - 2]!)) {
      wide = start - 1;
      while (wide > 0 && end - wide < NAME_WINDOW && NAME_CHARACTER.test(line[wide - 1]!)) wide--;
    }
    let from = sign.index + sign[0].length;
    if (sign[0] === ":" && line.startsWith("//", from)) continue;
    while (from < line.length && (line[from] === " " || line[from] === "\t")) from++;
    const rest = line.slice(from, from + VALUE_WINDOW);
    if (rest === "") continue;
    const cuts = [rest, rest.split("#", 1)[0]!];
    const partner = rest[0] === '"' || rest[0] === "'" || rest[0] === "`" ? rest.indexOf(rest[0], 1) : -1;
    if (partner > 0) cuts.push(rest.slice(0, partner + 1));
    const name = line.slice(start, end);
    const owner = credentialName(name) || credentialName(line.slice(wide, end));
    const named = credentialName(name) ? name : line.slice(wide, end);
    const later = sign.index !== first;
    // A reading that ends at a scheme (`https://` before a `,`) is the start of every address, and no value.
    const give = (values: Set<string>, under: string, asLater: boolean): void => {
      for (const value of values) {
        if (value.endsWith("://")) continue;
        out.push([under, value, asLater]);
        // GitLab #3758: written with percent escapes, the text it stands for too.
        if (value.includes("%")) {
          try {
            const decoded = decodeURIComponent(value);
            if (decoded !== value && /[\p{L}\p{N}]/u.test(decoded)) out.push([under, decoded, true]);
          } catch { /* not percent-encoded text: as written alone */ }
        }
      }
    };
    give(cleanedValues(cuts), named, later);
    // GitLab #3758: after a scheme word the credential is the next word, under the same name.
    const scheme = SCHEME_WORD.exec(rest);
    if (scheme !== null) {
      const after = rest.slice(scheme[0].length);
      give(cleanedValues([after, after.split(/\s/, 1)[0]!]), named, true);
    }
    for (const [close, open] of VALUE_CLOSES) {
      const at = rest.indexOf(close);
      // The mark stands right after the value (`login(password=...)`): after a space it is a mark of the sentence around it.
      if (at <= 0 || /\s/.test(rest[at - 1]!)) continue;
      if (open === "") give(cleanedValues([rest.slice(0, at)]), "", true);
      // The opening mark is looked for in a fixed window before the sign, so a long line costs no more a sign.
      else if (line.slice(Math.max(0, sign.index - 4 * INSIDE_LENGTH), sign.index).includes(open)) give(cleanedValues([rest.slice(0, at)]), named, true);
    }
    const before = line[sign.index - 1], behind = line[sign.index + sign[0].length];
    const tight = before !== undefined && before !== " " && before !== "\t" && behind !== undefined && behind !== " " && behind !== "\t";
    for (const mark of VALUE_ENDS) {
      const at = rest.search(mark);
      if (at < 0) continue;
      const after = rest.slice(at + 1).trimStart();
      const values = cleanedValues([rest.slice(0, at)]);
      if (after === "" || (NEXT_NAME.test(after) && !(mark === VALUE_ENDS[0] && proseAfter(after)))) give(values, named, later);
      else if (tight) give(values, named, true);
      else if (owner) give(values, "", true);
    }
  }
}

/**
 * GitLab #3758 (from the second review of the change for #3743): after a value that ends at a space, what looks like the next
 * name and its sign is prose when it is a clock time (`at 10:30 the job runs`), or a colon and a space with more than one word
 * after them (`see docs: the setup page`); a list's next entry is one word (`token: ab user: app`).
 */
function proseAfter(after: string): boolean {
  if (/^\d{1,2}:\d{2}(?!\d)/.test(after)) return true;
  const colon = /^[^=:]*:[ \t]+/.exec(after);
  return colon !== null && /^\S+[ \t]+[^\s=:]+(?:[ \t]|$)/.test(after.slice(colon[0].length)) && !NEXT_NAME.test(after.slice(colon[0].length).replace(/^\S+[ \t]+/, ""));
}

/**
 * GitLab #3758: the further shapes of a value on a line. A default inside a variable expansion (under the variable's name);
 * an option and its value as two words (`--password value`), which counts under a credential name alone, as any two words
 * of a command are shaped so; and the user-info before an `@` with no scheme in front of it (`user:value@host`, the
 * Go driver's `user:value@tcp(host)`, the Oracle `user/value@host`), held to the length rule as a word of the text is.
 */
function shapedValues(line: string, meter: { steps: number }, out: Array<[string, string, boolean]>): void {
  EXPANSION_DEFAULT.lastIndex = 0;
  for (let match = EXPANSION_DEFAULT.exec(line); match !== null; match = EXPANSION_DEFAULT.exec(line)) {
    meter.steps++;
    for (const value of cleanedValues([match[2]!.slice(0, VALUE_WINDOW)])) out.push([match[1]!, value, true]);
  }
  OPTION_PAIR.lastIndex = 0;
  for (let match = OPTION_PAIR.exec(line); match !== null; match = OPTION_PAIR.exec(line)) {
    meter.steps++;
    if (!credentialName(match[1]!)) continue;
    const from = match.index + match[0].length;
    const rest = line.slice(from, from + VALUE_WINDOW);
    const partner = rest[0] === '"' || rest[0] === "'" || rest[0] === "`" ? rest.indexOf(rest[0], 1) : -1;
    for (const value of cleanedValues(partner > 0 ? [rest.slice(0, partner + 1)] : [rest.split(/\s/, 1)[0]!])) out.push([match[1]!, value, true]);
  }
  for (let at = line.indexOf("@"); at >= 0; at = line.indexOf("@", at + 1)) {
    meter.steps++;
    // What follows is a host: a name, an address in brackets, or the Go driver's `tcp(`.
    if (!/[\p{L}\p{N}[]/u.test(line[at + 1] ?? "")) continue;
    let start = at;
    while (start > 0 && at - start < VALUE_WINDOW + NAME_WINDOW && !/[\s"'`=,;(){}<>@]/.test(line[start - 1]!)) start--;
    const before = line.slice(start, at);
    // An address with a scheme is read by addressValues; one that starts at two slashes has the same place for a password.
    if (before.includes("://")) continue;
    const relative = before.startsWith("//");
    const info = relative ? before.slice(2) : before;
    const cut = relative ? info.indexOf(":") : Math.max(info.lastIndexOf(":"), info.lastIndexOf("/"));
    if (cut <= 0) continue;
    const value = info.slice(cut + 1);
    if (/[\p{L}\p{N}]/u.test(value)) out.push([relative ? "password" : "", value, true]);
  }
}

/**
 * GitLab #3743: the user-info part of an address on a line (`scheme://user:password@host`): the part whole and its user
 * under the length rule, and the password (as written and percent-decoded) as a value a credential name owns, which the
 * place before the `@` is.
 */
function addressValues(line: string, meter: { steps: number }, out: Array<[string, string, boolean]>, nested = false): void {
  for (let at = line.indexOf("://"); at >= 0; at = line.indexOf("://", at + 3)) {
    meter.steps++;
    const window = line.slice(at + 3, at + 3 + USER_INFO_WINDOW);
    const space = window.search(/\s/);
    // GitLab #3758: a password can hold a slash, a hash, a question mark, a space or a quote mark as written, so the part
    // is also read up to the last `@` before a space, and up to the last `@` of the window that a host follows; and the
    // window is wide enough for a long user.
    // A URL parser reads the text before the first slash as the host when no `@` is in it, so the wider readings are taken
    // only when that text has a colon with something other than a port number after it (`app:pa/ss@db`, not `localhost:3000/@scope`).
    const plainly = window.slice(0, 4 * INSIDE_LENGTH).split(/[/?#\s"'`]/, 1)[0]!;
    const opening = window.split(/[/?#]/, 1)[0]!;
    const wider = opening.includes(":") && !/^[^:@]*:\d*$/.test(opening);
    const authorities = new Set(wider ? [plainly, space < 0 ? window : window.slice(0, space), window] : [plainly]);
    let first = true;
    for (const authority of authorities) {
      let mark = authority.lastIndexOf("@");
      if (!first) while (mark > 0 && !/[\p{L}\p{N}[]/u.test(authority[mark + 1] ?? "")) mark = authority.lastIndexOf("@", mark - 1);
      if (mark > 0) {
        const info = authority.slice(0, mark);
        const colon = info.indexOf(":");
        if (first) {
          const plain = colon < 0 ? [info] : [info, info.slice(0, colon)];
          for (const value of plain) if (/[\p{L}\p{N}]/u.test(value)) out.push(["", value, true]);
        }
        if (colon >= 0) {
          const password = info.slice(colon + 1);
          let decoded = password;
          try { decoded = decodeURIComponent(password); } catch { /* not percent-encoded text: as written alone */ }
          for (const value of new Set([password, decoded])) if (/[\p{L}\p{N}]/u.test(value)) out.push(["password", value, true]);
        }
      }
      first = false;
    }
  }
  // GitLab #3758: an address written with percent escapes inside a query (`?target=postgres%3A%2F%2Fuser%3A...%40host`).
  if (nested || !/%3a%2f%2f/i.test(line)) return;
  ENCODED_ADDRESS.lastIndex = 0;
  for (let match = ENCODED_ADDRESS.exec(line); match !== null; match = ENCODED_ADDRESS.exec(line)) {
    meter.steps++;
    try { addressValues(decodeURIComponent(match[0]), meter, out, true); } catch { /* not percent-encoded text */ }
  }
}
/** GitLab #3758: the most characters after a scheme that the user-info part is looked for in. */
const USER_INFO_WINDOW = 1024;
/** GitLab #3758: a run of text with a percent-encoded `://` in it, as far as a query value goes. */
const ENCODED_ADDRESS = /[^\s"'`&=?#]{0,64}%3[aA]%2[fF]%2[fF][^\s"'`&#]{0,1024}/g;

/** GitLab #3758: the credential after a scheme word at the start of a value (`Bearer ...`), which the value's key owns as it owns the value. */
function afterSchemeWord(value: string): string | undefined {
  const scheme = SCHEME_WORD.exec(value);
  if (scheme === null) return undefined;
  const rest = value.slice(scheme[0].length).trim();
  return /[\p{L}\p{N}]/u.test(rest) ? rest : undefined;
}

const BASE64_TEXT = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true });
/**
 * GitLab #3758: the text a base64 value of a Kubernetes Secret's `data` entry stands for, or undefined when the value is
 * not base64 as written (its alphabet, its length and its padding, and the same text when encoded again) or does not
 * decode to text (well-formed UTF-8 with no control character but a tab or a line break). Only asked for such an entry: a
 * word that merely has the alphabet of base64 anywhere else is never decoded.
 */
function secretDataText(value: string): string | undefined {
  const written = value.replace(/\s+/g, "");
  if (written.length < 4 || written.length > 4 * YAML_READ_LIMIT || !BASE64_TEXT.test(written)) return undefined;
  const bytes = Buffer.from(written, "base64");
  if (bytes.toString("base64") !== written) return undefined;
  try {
    const text = STRICT_UTF8.decode(bytes);
    // Text, not bytes that happen to decode: a control character other than a tab or a line end says it is no text.
    for (let at = 0; at < text.length; at++) {
      const code = text.charCodeAt(at);
      if (code === 127 || (code < 32 && code !== 9 && code !== 10 && code !== 13)) return undefined;
    }
    return text;
  } catch {
    return undefined;
  }
}
/** GitLab #3758: gives the decoded text of a Secret's data entry: whole (trimmed too) under the entry's key, and each assignment in it under its own name. */
function addSecretDataHashes(key: string, value: string, into: TakeText, meter: { steps: number }, keep: (kind: number, text: string, owned: boolean) => boolean): void {
  const text = secretDataText(value);
  if (text === undefined) return;
  for (const [name, part] of assignedValues(text, meter)) if (keep(STR, JSON.stringify(part), credentialName(name))) addValueHashes(into, STR, part);
  for (const whole of new Set([text, text.trim()])) if (keep(STR, JSON.stringify(whole), credentialName(key))) addValueHashes(into, STR, whole);
}
/** GitLab #3758: whether `name` is the sibling entry of a `value` in a two-entry pair and names a credential (`- name: DB_PASSWORD` / `value: ...`). */
const SIBLING_KEYS: ReadonlySet<string> = new Set(["name", "value"]);

const JSON5_CONSTANTS: ReadonlySet<string> = new Set(["true", "false", "null", "Infinity", "NaN"]);

/** Gives `into` a string value, decoded and (when given) as written between its quote marks; a number's, by its text, unsigned. */
function addValueHashes(into: TakeText, kind: number, value: string, written?: string): void {
  if (kind === STR) {
    into(value.toLowerCase());
    if (written !== undefined) into(written.toLowerCase());
  } else {
    // A code literal is a number token after a unary minus, so the sign is no part of the value.
    into(value.replace(/^[-+]/, "").toLowerCase());
  }
}

/**
 * GitLab #2498: the values of a YAML file, every document of it: each string and number scalar, the string decoded and as
 * written inside its quote marks, the number by its text. GitLab #2615: a key is read as a value is, as a secret can be one,
 * and each comment is read as written (addPlainLineHashes takes only one on a line of its own); with `keep` a comment counts
 * only for the value of an entry commented out in it, and a string shaped as an assignment for the value assigned too (GitLab #3728).
 * With `keep`, a value is owned when the key of the pair it is in, or of a pair around it, names a credential; a key, only
 * when the key of a pair around its own does. False when the text does not parse; an alias is not followed.
 */
function addYamlLiteralHashes(text: string, into: TakeText, meter: { steps: number }, keep?: (kind: number, text: string, owned: boolean) => boolean): boolean {
  // GitLab #3596: the answer of each node around a scalar is kept, so a deep file's many scalars judge each key once.
  const answer = new Map<unknown, boolean>();
  /** Whether the key of the pair at `last` in `path`, or of one around it, names a credential. */
  const namedAt = (path: readonly unknown[], last: number): boolean => {
    let at = last, found = false;
    for (; at >= 0 && !found; at--) {
      meter.steps++;
      const node = path[at], known = answer.get(node);
      if (known !== undefined) { found = known; break; }
      found = isPair(node) && isScalar(node.key) && credentialName(String(node.key.value));
    }
    for (let i = last; i > at; i--) answer.set(path[i], found);
    return found;
  };
  /** GitLab #3758: whether a map is a Kubernetes Secret (`kind: Secret` among its entries), asked once a map. */
  const secrets = new Map<unknown, boolean>();
  const secretMap = (map: { items: readonly unknown[] }): boolean => {
    let known = secrets.get(map);
    if (known === undefined) {
      known = map.items.some((item) => { meter.steps++; return isPair(item) && isScalar(item.key) && item.key.value === "kind" && isScalar(item.value) && item.value.value === "Secret"; });
      secrets.set(map, known);
    }
    return known;
  };
  // A text nested deeper than the parser's or the visit's stack also ends here, as not parsed.
  try {
    // 453-S5-2: with uniqueKeys on, the parser compares every key with every other (80,000 keys took 27 s); off, a key that
    // comes twice keeps both values, and both are read.
    const documents = parseAllDocuments(text, { uniqueKeys: false });
    const all = Array.isArray(documents) ? documents : [];
    if (all.some((document) => document.errors.length > 0)) return false;
    for (const document of all) {
      visit(document, {
        Scalar(key, node, path) {
          meter.steps++;
          const written = node.range === undefined || node.range === null ? undefined : text.slice(node.range[0], node.range[1]);
          if (key === "key" && node.value === "") return;
          let owned = keep !== undefined && namedAt(path, key === "key" ? path.length - 2 : path.length - 1);
          const pair = path[path.length - 1], map = path[path.length - 2];
          if (keep !== undefined && key === "value" && isPair(pair) && isScalar(pair.key) && isMap(map)) {
            // GitLab #3758: the value of a pair whose only sibling is a `name` entry that names a credential is owned by it.
            if (!owned && pair.key.value === "value" && map.items.length === 2) {
              const sibling = map.items[0] === pair ? map.items[1]! : map.items[0]!;
              owned = isScalar(sibling.key) && sibling.key.value === "name" && isScalar(sibling.value) && typeof sibling.value.value === "string" && credentialName(sibling.value.value);
            }
            // GitLab #3758: an entry under the `data` key of a Kubernetes Secret is base64 text.
            const around = path[path.length - 3], top = path[path.length - 4];
            if (typeof node.value === "string" && isPair(around) && isScalar(around.key) && around.key.value === "data" && isMap(top) && secretMap(top)) {
              addSecretDataHashes(String(pair.key.value), node.value, into, meter, keep);
            }
          }
          if (typeof node.value === "string") {
            // GitLab #3758: the credential after a scheme word, under the value's key.
            const credential = keep === undefined ? undefined : afterSchemeWord(node.value);
            if (credential !== undefined && keep!(STR, JSON.stringify(credential), owned)) addValueHashes(into, STR, credential);
            // GitLab #3728: before the whole text is judged, as `PIN=1234` is short where its value under that name counts. The
            // lines of a `>` block, and of an unquoted or quoted value over several lines (`user:app` above `password:...`), are
            // one line in its value, so they are read as written too.
            if (keep !== undefined) {
              for (const lines of written !== undefined && /[\r\n]/.test(written) ? [node.value, written] : [node.value]) {
                for (const [name, value, later] of assignedValues(lines, meter)) if (keep(STR, JSON.stringify(value), (owned && !later) || credentialName(name))) addValueHashes(into, STR, value);
              }
            }
            if (keep !== undefined && !keep(STR, JSON.stringify(node.value), owned)) return;
            addValueHashes(into, STR, node.value, written !== undefined && (node.type === "QUOTE_DOUBLE" || node.type === "QUOTE_SINGLE") ? written.slice(1, -1) : undefined);
            // 369-R1-1: a `>` block or an unquoted value over several lines is folded into one, and its lines are given as written.
            if ((node.type === "BLOCK_FOLDED" || node.type === "PLAIN") && written !== undefined && /[\r\n]/.test(written)) into((node.type === "PLAIN" ? written : written.replace(/^[^\r\n]*/, "")).toLowerCase());
            // 453-S5-1: a `|` or `>` block keeps its last line break, which no copy in code has.
            const bare = node.value.replace(/[\r\n]+$/, "");
            if (bare !== node.value && bare !== "") addValueHashes(into, STR, bare);
          } else if ((typeof node.value === "number" || typeof node.value === "bigint") && written !== undefined) {
            if (keep !== undefined && !keep(NUM, written.trim().replace(/^[-+]/, ""), owned)) return;
            addValueHashes(into, NUM, written.trim());
          } else if (node.value !== null && typeof node.value !== "boolean" && typeof node.value !== "number" && typeof node.value !== "bigint") {
            // 453-S5-1: a `!!binary` scalar (bytes), a timestamp or a custom tag's object: by its text, and bytes decoded too.
            if (written === undefined) throw new Error("a scalar of another type with no source text");
            const values = [written.trim(), written.replace(/\s+/g, ""), ...(node.value instanceof Uint8Array ? [Buffer.from(node.value).toString("utf8")] : [])];
            for (const value of values) if (value !== "" && (keep === undefined || keep(STR, JSON.stringify(value), owned))) addValueHashes(into, STR, value);
          }
        },
      });
    }
    // The lexer gives a comment as one lexeme from its `#`, and marks a scalar that could start with one by the lexeme before it.
    let before = "";
    for (const lexeme of new Lexer().lex(text)) {
      meter.steps++;
      if (lexeme.startsWith("#") && before !== YAML_SCALAR_MARK) {
        if (keep === undefined) { into(lexeme.toLowerCase()); into(lexeme.trimEnd().toLowerCase()); }
        // GitLab #3728: with `keep` a comment is no value, and the value of an entry commented out is one all the same.
        else for (const [name, value] of assignedValues(lexeme, meter)) if (keep(STR, JSON.stringify(value), credentialName(name))) addValueHashes(into, STR, value);
      }
      before = lexeme;
    }
  } catch {
    return false;
  }
  return true;
}

/** What yaml's Lexer gives before a plain or block scalar's text (its CST.SCALAR). */
const YAML_SCALAR_MARK = "\u001f";

// A dotenv assignment, `NAME=value` or `export NAME=value`, at the start of a line.
const DOTENV_ASSIGNMENT = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*/gm;

/**
 * GitLab #2498: the values of a dotenv file, as the dotenv package reads them: a value in double quotes (over several lines,
 * `\n` a line break), single quotes or backticks as written, an unquoted one up to a ` #` comment, trimmed. With `keep`, a
 * value is owned when its name names a credential. False when a quoted value does not close.
 */
function addDotenvLiteralHashes(raw: string, into: TakeText, meter: { steps: number }, keep?: (kind: number, text: string, owned: boolean) => boolean): boolean {
  // 453-S5-1: the dotenv package reads a lone CR as a line end, as CRLF is; a byte order mark is no part of the first name.
  const text = raw.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  DOTENV_ASSIGNMENT.lastIndex = 0;
  for (let match = DOTENV_ASSIGNMENT.exec(text); match !== null; match = DOTENV_ASSIGNMENT.exec(text)) {
    meter.steps++;
    const start = match.index + match[0].length;
    const quote = text[start];
    let value: string, written: string, end: number;
    if (quote === '"' || quote === "'" || quote === "`") {
      end = start + 1;
      while (end < text.length && text[end] !== quote) end += quote === '"' && text[end] === "\\" ? 2 : 1;
      if (end >= text.length) return false;
      written = text.slice(start + 1, end);
      value = quote === '"' ? written.replace(/\\(?:n|r|(["\\]))/g, (escape, kept: string | undefined) => kept ?? (escape === "\\n" ? "\n" : "\r")) : written;
    } else {
      end = text.indexOf("\n", start);
      if (end < 0) end = text.length;
      // One pass over the line for a ` #` or tab-`#` comment: a pattern with `[ \t]+#` backtracks over a long run of spaces.
      const line = text.slice(start, end);
      const comment = line.startsWith("#") ? 0 : line.search(/[ \t]#/);
      value = written = (comment < 0 ? line : line.slice(0, comment)).trim();
    }
    DOTENV_ASSIGNMENT.lastIndex = Math.max(end, DOTENV_ASSIGNMENT.lastIndex);
    if (value === "") continue;
    if (keep !== undefined && !keep(STR, JSON.stringify(value), credentialName(match[1]!))) continue;
    addValueHashes(into, STR, value, written === value ? undefined : written);
    if (/^[-+]?\d/.test(value)) addValueHashes(into, NUM, value);
  }
  return true;
}

const STRUCTURED_EXTENSIONS: ReadonlySet<string> = new Set(["json", "jsonc", "json5", "yml", "yaml"]);
/** Whether `name` is read as a dotenv file: a `.env.yml` is YAML, a `.env.ts` source. */
function readAsDotenv(name: string): boolean {
  const extension = extensionOf(name);
  return !STRUCTURED_EXTENSIONS.has(extension) && !FORMAT_OF_EXTENSION.has(extension) && dotenvFileName(name);
}

/** Whether `name` is a data file whose parser the plain line reading backs (453-S5-1): JSON, JSONC, JSON5, YAML or dotenv. */
function dataFile(name: string): boolean {
  return STRUCTURED_EXTENSIONS.has(extensionOf(name)) || readAsDotenv(name);
}

/**
 * 453-S5-1: a second, deliberately plain reading of a data file, added to its parser's. Each line, split at CR, LF and CRLF
 * with a byte order mark dropped, gives its text and its right-hand side after the first `=` and after the first `:`; each
 * of those with and without a `#` tail (from the first `#`, and from the first space or tab before one), a trailing comma,
 * a leading `- ` or YAML tag, and one pair of quote marks around it. A parser can miss a value another reader of the format
 * gives (dotenv's `K=v#note` and lone-CR line ends, a YAML block's last line break); this reading takes every one-line
 * value whatever the syntax around it, and a value over several lines is the parser's, with each of its lines here too.
 * With `keep`, a value counts as a gitignored file's does, owned when the text before its `=` or `:` names a credential.
 *
 * 369-R1-1: what this gives is often a piece of the file's syntax (the `{` of an object, a block's `|`, the `=` that ends a
 * base64 text, a line's `version:`), which hides nothing it need not when matched whole and most code when looked for inside a
 * literal. So `inside` is given for a dotenv file alone, whose `K=v#note` has two readings, and takes only a text
 * right after the line's name that holds a letter or digit before any quote mark (the parser gives a quoted value). Any
 * other data file's values come to that search from its parser. GitLab #3728: the name may be commented out or have brackets
 * after it (DOTENV_LINE_NAME), which the dotenv parser reads as no assignment.
 */
/** GitLab #3728: the name of a dotenv line whose value is looked for inside longer text: commented out or not, brackets after it or not. */
const DOTENV_LINE_NAME = /^(?:#[#\s]*)?(?:export\s+)?[\w.-]+(?:\[[^\]]*\])*$/;

function addPlainLineHashes(text: string, into: TakeText, meter: { steps: number }, keep: ((kind: number, text: string, owned: boolean) => boolean) | undefined, inside: TakeText | undefined): void {
  for (const line of text.replace(/^\uFEFF/, "").split(/\r\n?|\n/)) {
    meter.steps++;
    const whole = line.trim();
    if (whole === "") continue;
    // GitLab #3728: an assignment commented out after a value (`A=1 # OLD_KEY=...`) is read as one on a line of its own is.
    // And each text after a later ` #`, as the first one can be inside a quoted value (`A="x #y" # OLD_KEY=...`). 382-S2-1: the
    // whole text from the first is read as well, as the value commented out can hold a ` #` itself.
    if (inside !== undefined) {
      const tail = whole.search(/[ \t]#/);
      for (const piece of tail > 0 ? [whole.slice(tail), ...whole.slice(tail).split(/[ \t]#/).slice(2)] : []) {
        for (const [name, value] of assignedValues(piece, meter)) if (isIgnoredFileValue(STR, JSON.stringify(value), credentialName(name))) addValueHashes(inside, STR, value);
      }
      // GitLab #3743: and the line whole, for each name on it, an address in it, and a commented line's second note or quote marks.
      for (const [name, value] of assignedValues(whole, meter)) if (isIgnoredFileValue(STR, JSON.stringify(value), credentialName(name))) addValueHashes(inside, STR, value);
    }
    const sides: Array<[name: string, value: string]> = [["", whole]];
    for (const separator of ["=", ":"]) {
      const at = whole.indexOf(separator);
      if (at > 0) sides.push([whole.slice(0, at).trim(), whole.slice(at + 1)]);
    }
    for (const [name, side] of sides) {
      const owned = credentialName(name.replace(/^[#\s]+/, "").replace(/^export\s+/, "").replace(/^["'`]|["'`]$/g, ""));
      const cuts = [side, side.split("#")[0]!, side.split(/[ \t]#/)[0]!];
      for (const cut of cuts) {
        const trimmed = cut.trim().replace(/,$/, "").trim().replace(/^- /, "").replace(/^!\S*\s+/, "").trim();
        for (const value of [trimmed, /^(["'`]).*\1$/s.test(trimmed) ? trimmed.slice(1, -1) : trimmed]) {
          meter.steps++;
          if (value === "" || (keep !== undefined && !keep(STR, JSON.stringify(value), owned))) continue;
          addValueHashes(into, STR, value);
          if (/^[-+]?\d/.test(value)) addValueHashes(into, NUM, value);
          if (inside !== undefined && DOTENV_LINE_NAME.test(name) && /^[^"'`]*[\p{L}\p{N}]/u.test(value) && isIgnoredFileValue(STR, JSON.stringify(value), owned)) addValueHashes(inside, STR, value);
        }
      }
    }
  }
}

/**
 * GitLab #2455: which literals of a file that only the target's .gitignore kept from jscpd count as its values: a string
 * whose decoded value, or a number whose text, has at least IGNORED_VALUE_LENGTH characters. Not a comment, and not every
 * short literal: such a file is often a copy of a compared one (AoP's gitignored supabase/functions/_vendor/shared/secrets.ts
 * is packages/shared/src/secrets.ts), and its `0`, `2` and `''` hid every literal of 110 of AoP's 258 previews (MEASURED
 * 2026-12-02 through runJscpd at cbb790b94 plus this change, before this rule).
 *
 * GitLab #2493: a short credential value (a PIN, a short password) is the other half. A shorter string or number that is not
 * empty counts too when a credential name in CODE owns it: its statement, or one around it, names a credential through a
 * word, a string or markup text (Walk.coded), or in a JSON file its key or a key around it does. A name in a comment does not
 * count: AoP's copy has `secret` in the comment above `timingSafeEqual`, whose body holds `0`. A short value no such name owns
 * prints, as on main, and M4-CRED-00 says so in the report (426-R1-1).
 */
export const IGNORED_VALUE_LENGTH = 8;

/**
 * Whether a skipped or gitignored credential-named file is read for its values: a JSON, JSONC, JSON5, YAML or dotenv file, or
 * one in a format this module lexes. Any other (SQL, Markdown, markup, styles, TOML, INI, a language this module does not
 * lex) is not read, and M4-CRED-00 names it (GitLab #2498): hiding every literal for it would blank the previews of most
 * targets, whose migrations and docs under an `auth` folder are such files (MEASURED 2026-12-04, see the MR).
 */
function readForValues(name: string): boolean {
  const extension = extensionOf(name);
  return ["json", "jsonc", "json5", "yml", "yaml"].includes(extension) || dotenvFileName(name) || FORMAT_OF_EXTENSION.has(extension);
}
/** Whether a literal of a gitignored credential-named file counts as a value (see IGNORED_VALUE_LENGTH); `owned`: a credential name in code owns it. */
function isIgnoredFileValue(kind: number, text: string, owned: boolean): boolean {
  let value: string;
  if (kind === NUM) value = text.replace(/^-/, "");
  else if (kind === STR) {
    const bodies = stringBodies(text);
    if (bodies === undefined) return false;
    value = bodies.decoded;
  } else return false;
  return value.length >= IGNORED_VALUE_LENGTH || (owned && value.trim() !== "");
}

/**
 * Gives `into` every string value (decoded, and as written) and number (source text, unsigned) in a JSON text, and of
 * its keys (addJsonKeyHashes); false when it does not parse. With `keep`, only the values it accepts (STR with the value as a JSON string, NUM
 * with the number's text), told whether the value's key or a key around it names a credential (GitLab #2493). The reviver
 * meets each value after everything inside it, so the keys around a value are known only once the parse is over: each
 * value is kept with its holder, each object and array with its own holder and key, and the keys are read afterwards,
 * with each holder's answer kept so every holder is looked at once.
 */
function addJsonLiteralHashes(text: string, into: TakeText, meter: { steps: number }, keep?: (kind: number, text: string, owned: boolean) => boolean): boolean {
  const add = (kind: number, value: string, written: string | undefined): void => addValueHashes(into, kind, value, written?.slice(1, -1));
  // Values `keep` turned down as not long enough, kept with their holder and key until the keys around them are known.
  const waiting: Array<[holder: object, key: string, kind: number, value: string, written: string | undefined]> = [];
  const placeOf = new Map<object, [holder: object, key: string]>();
  try {
    JSON.parse(text, function (this: object, key: string, value: unknown, context?: { source?: string }) {
      meter.steps++;
      if (typeof value === "string") {
        // GitLab #3728: a string shaped as an assignment gives the value assigned too, under its own name or a key around it.
        if (keep !== undefined) {
          for (const [name, part, later] of assignedValues(value, meter)) {
            if (keep(STR, JSON.stringify(part), credentialName(name))) add(STR, part, undefined);
            else if (!later && keep(STR, JSON.stringify(part), true)) waiting.push([this, key, STR, part, undefined]);
          }
        }
        // GitLab #3758: the credential after a scheme word, under the value's key as the value is.
        const credential = keep === undefined ? undefined : afterSchemeWord(value);
        if (credential !== undefined) {
          if (keep!(STR, JSON.stringify(credential), false)) add(STR, credential, undefined);
          else if (keep!(STR, JSON.stringify(credential), true)) waiting.push([this, key, STR, credential, undefined]);
        }
        // GitLab #3758: the value of a pair whose only sibling is a `name` entry that names a credential is owned by it.
        const holder = this as Record<string, unknown>;
        const sibling = keep !== undefined && key === "value" && !Array.isArray(holder) && typeof holder["name"] === "string" && credentialName(holder["name"]) && Object.keys(holder).every((one) => SIBLING_KEYS.has(one));
        if (keep === undefined || keep(STR, JSON.stringify(value), sibling)) add(STR, value, context?.source);
        else if (keep(STR, JSON.stringify(value), true)) waiting.push([this, key, STR, value, context?.source]);
      } else if (typeof value === "number" && context?.source !== undefined) {
        if (keep === undefined || keep(NUM, context.source, false)) add(NUM, context.source, undefined);
        else if (keep(NUM, context.source, true)) waiting.push([this, key, NUM, context.source, undefined]);
      } else if (value !== null && typeof value === "object") {
        if (waiting.length > 0) placeOf.set(value, [this, key]);
        // GitLab #3758: an entry under the `data` key of a Kubernetes Secret is base64 text.
        const secret = value as Record<string, unknown>, data = secret["data"];
        if (keep !== undefined && secret["kind"] === "Secret" && data !== null && typeof data === "object" && !Array.isArray(data)) {
          for (const [name, entry] of Object.entries(data)) {
            meter.steps++;
            if (typeof entry === "string") addSecretDataHashes(name, entry, into, meter, keep);
          }
        }
      }
      return value;
    });
  } catch {
    return false;
  }
  const answer = new Map<object, boolean>();
  const climb: object[] = [];
  /** Whether the key of `holder`, or of a holder around it, names a credential. */
  const namedAround = (holder: object): boolean => {
    let at: object | undefined = holder, found = false;
    while (at !== undefined) {
      meter.steps++;
      const known = answer.get(at);
      if (known !== undefined) { found = known; break; }
      const place = placeOf.get(at);
      if (place === undefined) break;
      climb.push(at);
      if (credentialName(place[1])) { found = true; break; }
      at = place[0];
    }
    for (const done of climb) answer.set(done, found);
    climb.length = 0;
    return found;
  };
  for (const [holder, key, kind, value, written] of waiting) {
    meter.steps++;
    if (credentialName(key) || namedAround(holder)) add(kind, value, written);
  }
  addJsonKeyHashes(text, into, meter, keep);
  return true;
}

/**
 * GitLab #2615: gives `into` every key of a JSON text that parses, decoded and as written, as a secret can be stored as
 * one. Read from the text, not the reviver, which gives no key as written and only the last of a key that comes twice. With
 * `keep`, a key is owned when a key around its object names a credential; its own name says what its value is, not that it is one.
 */
function addJsonKeyHashes(text: string, into: TakeText, meter: { steps: number }, keep?: (kind: number, text: string, owned: boolean) => boolean): void {
  const around: boolean[] = [];
  let inside = false, named = false;
  // Whole strings are taken, so a quote mark or bracket inside one is never read as structure.
  for (const [token, written, colon] of text.matchAll(/"([^"\\]*(?:\\.[^"\\]*)*)"(\s*:)?|[{}[\],]/g)) {
    meter.steps++;
    if (token === "{" || token === "[") { around.push(inside); inside ||= named; named = false; }
    else if (token === "}" || token === "]") { inside = around.pop()!; named = false; }
    else if (token === ",") named = false;
    else if (colon !== undefined) {
      const key = JSON.parse(`"${written}"`) as string;
      named = credentialName(key);
      if (key !== "" && (keep === undefined || keep(STR, JSON.stringify(key), inside))) addValueHashes(into, STR, key, written);
    }
  }
}

// GitLab #2330, operator rulings 2026-11-29 on !383. A clone of code keeps a quoted preview with every credential-named
// value hidden (quoteCodeClone above, which reads statements, not lines), then redactSecrets over the whole text. A
// clone of any other format (YAML, JSON, INI, properties, XML, HTML, SQL, a format this module does not read,
// or none) quotes no text: !383's rounds 1 and 2 MEASURED credentials printing through every key/value parser tried
// (`passphrase:`, a short `password:`, `<password>v</password>`, `<add key="ClientSecret" value="…"/>`, an inline map,
// a keyless list item). The finding names the two files and line ranges instead. Accepted residual (the operator's
// ruling): a secret inside an ordinary code string, in a statement that names no credential, is hidden only by
// redactSecrets. GitLab #2430 (ruling 2026-12-01) takes one case out of that residual: a clone in a file whose path
// names a credential has every string, number and comment hidden (quoteClones). GitLab #2446 takes a second: a
// credential-named file that jscpd was asked to consider and did not compare (over its 1,000 lines or 100 kB) hides a
// clone that copies one of its literals, in any language that reads the copy; a string matches by its decoded value and
// by its text as written between its delimiters, and (for a """ body that starts with a line break) as a Java text block,
// and in a skipped file also as a C# raw string (GitLab #2455), and a copy matches on any one of its readings
// (literalHashes says what each covers: quote marks, escapes, Go and Kotlin raw strings, Rust r#"..."#, C++ R"(...)", a
// C# verbatim doubled quote, a Java text block, a Python """ string). NOT read as a value, so matching only a copy spelled
// the same: a C# raw string over several lines in a copy, a Rust string with a line continuation, an interpolated C#
// $"...". GitLab #2455 takes a third: a credential-named file that only the target's .gitignore or .git/info/exclude
// kept from jscpd is read the same way, for its strings and numbers of 8 characters or more and (GitLab #2493) its
// shorter ones, not empty, that a credential name in its code or JSON keys owns (isIgnoredFileValue); a short value under
// no such name, or under one written only in a comment, prints. GitLab #3601: a value under that same length rule, of either
// kind of file, is found inside a longer string, number or comment of a copy too (valueFinder), so a shorter one of a skipped
// file, or a comment of it, prints when the copy has more text around it. GitLab #3728: in a JSON, JSONC, JSON5, YAML or dotenv
// file, a string, a line of a block or a comment shaped as an assignment (assignedValues: a Compose `environment` item, a line of
// a ConfigMap block, `key:value`, an entry commented out, a dotenv name with brackets) gives the value after its name to that
// search as well, under the same length rule, the name being the credential name that can own a shorter one. GitLab #2488: a dotenv-style JSON file (`.env.json`,
// `.env.<name>.json`) counts as credential-named for both of those readings (credentialFileName). GitLab #2498: such a
// file is read in YAML, JSONC, JSON5 and a plain dotenv file (`.env`, `.env.local`, `production.env`) too, a gitignored
// dotenv file being listed although jscpd has no format for it (dotenvFileName); one of those that could not be read
// hides every literal of every clone quoted from its files, and M4-CRED-00 names it with why. NOT read at all, and so
// printing as on main: a listed credential-named file in any other format (readForValues; M4-CRED-00 names it), one
// that the client's jscpd ignore, pattern or format
// setting left out (operator ruling 2026-12-02 on GitLab #2455; M4-CRED-00 names it in the report), one Harvey's own
// ignore globs or the inventory's excluded directories left out, a gitignored one in a tool copy, build output or
// dependency folder (TOOL_COPY_GLOBS and any folder holding its own .git, in src/scan/duplication.ts), one reached
// through a symbolic link (the gitignored listing follows none; the other drops a link whose real path is outside the
// target). A listing of the gitignored ones that stopped at its limit, or a folder of them that was not readable, hides every
// preview value instead (GitLab #2499, #3178; M4-CRED-00 says which). Reading tool copies and agent worktrees blanked most previews on real working trees, and a
// link out of the target every preview (MEASURED by !409's round-3 reviews). Also in
// the residual: a credential copy under jscpd's minimum (the client's minLines or minTokens, default 5 lines or 50
// tokens) in a file jscpd did compare, so that no clone names the file and the clone between two ordinary files that
// hold the same lines prints them; a secret in a file whose path names nothing, among them an ordinary file that a
// credential-named symbolic link points at; a dotenv file git keeps (a template a negation takes back, a tracked file),
// which jscpd never compares; and a value written in pieces (`"ab" + "cd"`) in the skipped file and whole in the copy, or a
// number written in another base.
// jscpd files two non-code extensions under a code format (@jscpd/tokenizer FORMATS, MEASURED 2026-11-29): `.edn`, a
// data notation, under clojure, and `.z80` assembly under c. Both are held to the data rule.
const DATA_UNDER_A_CODE_FORMAT = /\.(?:edn|z80)$/i;
const NOT_QUOTED_BECAUSE: Record<Withheld, string> = {
  "incomplete-literal": "a string or comment in the copied text is not complete (the copy starts or ends partway through one, or a quote mark has no partner), so the check that hides credential values had no sure way to tell this copy's strings from its code",
  "ambiguous-slash": "a `/` in the copied text has no one sure reading where it stands (a division, the start of a regular expression, or part of markup), and the readings differ in where this copy's strings and brackets fall, so the check that hides credential values had no sure way to tell which of them is right",
  "markup-format": "this is source code in a format that can mix markup with code, and without the lines above the copy this report has no sure way to tell markup text from the strings in it",
  "slash-format": "this is JavaScript-family source code, in which a `/` starts either a division or a regular expression, and without the lines above the copy this report has no sure way to tell strings from code in it",
  "text-only-format": "this is source code in a language where the duplication engine can start a copy inside a string or comment that the language reads as one piece, and without the files this report has no sure way to tell whether this copy starts inside one",
  "markup-quote": "the markup in the copied text holds a quote mark or a backslash that is plain text there and reads as part of a string, so the check that hides credential values had no sure way to tell where this copy's strings begin and end",
  "ends-at-literal": "the copy ends at the closing mark of a multi-line string, or a few plain words after it, and that mark can as well be the opening mark of a string that runs on below the copy, so the check that hides credential values had no sure way to tell whether the text before it was read in step",
  "uncertain-start": "the copy closes a brace that it does not open and later holds a multi-line string that can carry code inside it, so the check that hides credential values had no sure way to tell whether this copy starts inside such a string",
  "uncertain-start-at-opener": "the copy starts at a point where a multi-line string from above it could end, or where the code embedded in one could begin, so the check that hides credential values had no sure way to tell whether this copy starts inside such a string",
  "unpaired-brackets": "the brackets in the copied text do not pair up (a closing bracket does not match the bracket open before it), so the check that hides credential values had no sure way to tell where this copy's statements begin and end",
  // GitLab #2400: what happened when the two files were read. Each says what this report found, not what the file is.
  "file-too-large": `a file this clone is in is over ${CLONE_FILE_LIMIT.toLocaleString("en-US")} bytes, the most this report reads of one file to tell a copy's strings from its code, so the check that hides credential values was not run on this copy`,
  "file-unread": "this report did not tell strings and comments from code in a file this clone is in when it read that file from its start (a string or comment there does not close, or is written in a form this report does not read), so the check that hides credential values had no sure way to tell this copy's strings from its code",
  "file-unpaired": "this report did not find the brackets in a file this clone is in to pair up when it read that file from its start to its end, so the check that hides credential values had no sure way to tell where the statements around this copy begin and end",
  "file-syntax": "this report did not read a file this clone is in as JavaScript or TypeScript from its start to its end (the file has a syntax error, is nested too deeply, or uses a form this report does not read), so the check that hides credential values had no sure way to tell this copy's strings and markup text from its code",
  "partial-literal": "read from the start of its file, this copy starts or ends partway through a string or comment, and this report reads such a string as one piece, any code inside it included, so the check that hides credential values had no sure way to tell strings from code in the part that was copied",
  "copies-unmatched": "read from the start of their files, the two copies do not begin with the same code, so the check that hides credential values had no sure way to apply what the second file shows around its copy",
  // GitLab #3178: each says why this copy had no file reading to hide values in, and what the check lacked for it.
  "copy-unchecked": "this copy was not read from its two files (a file was not readable to this report, no longer held the copy where the duplication engine found it, or is not source code from its first character, such as a block of code inside a document), so the check that hides credential values could not compare it with the values this report read from the project's credential-named files",
  "credential-values-unknown": "the check that hides credential values could not read every credential-named file of the project on this scan, so which values are credentials is not known, and this copy was not read from its two files, where each of its strings, numbers and comments would have been hidden instead",
};

// 383-R4-1: one sentence per reason, each stating only what happened to this clone.
function notQuotedEvidence(dup: ClonedCopy, withheld: Withheld | undefined): string {
  const kind = /^[a-z0-9][a-z0-9+#.-]{0,29}$/i.test(dup.format ?? "") ? `format: ${dup.format}` : "format not named";
  // 383-R5-2: source code in a language with no lexer here is not a data file, and is not told it is one.
  const why = withheld !== undefined
    ? `The cloned text is not quoted (${kind}): ${NOT_QUOTED_BECAUSE[withheld]}`
    : isUnreadCodeFormat(dup.format) && !DATA_UNDER_A_CODE_FORMAT.test(dup.firstFile.name) && !DATA_UNDER_A_CODE_FORMAT.test(dup.secondFile.name)
      ? `The cloned text is not quoted (${kind}): this is source code in a language whose string and comment syntax this report does not read yet, and code is quoted only after the credential values in it have been hidden`
      : `The cloned text is not quoted for this kind of file (${kind}). Configuration, data, markup and query files hold credentials in many shapes that a quote may not hide reliably`;
  return `${why}, so this finding identifies the clone by its two files and line ranges instead: the copies match over ${dup.lines} lines (${dup.tokens} tokens).`;
}

// GitLab #2477, 435-R1-1: how the parted sentence ends, by why the search for the rest of the quoted copy ended. GitLab #2509:
// only "not-found" looked at every place the copy could be, so only it says no credential name was found; in the others the
// copies were not all checked for one, and the sentence says that instead.
const PARTED_ENDED: Readonly<Record<PartedCause, string>> = {
  "not-found": " that this report did not find in any file the duplication engine compared (no credential name was found for them)",
  "too-many": `, and the files the duplication engine compared hold that text in more than ${PARTED_PLACES} places, more than this report traces, so it did not tell which copy that was (those copies were not checked for a credential name)`,
  rounds: `, and the rest ran on through more copies in a row than the ${PARTED_ROUNDS} this report follows, so it did not trace where it ends (the copies past that point were not checked for a credential name)`,
  unsearched: ", and this report did not search every file the duplication engine compared for that copy (a file was not readable to it, was over the size it reads, had no reading of the engine's own, or was not read through where the text was found), so the copy was not checked for a credential name",
  // Not reached: a rest found to its end hides nothing as parted.
  found: " that this report did not find in any file the duplication engine compared (no credential name was found for them)",
};

// What this pass hid in the quote, said only for the kinds it hid there (383-R2-1: a placeholder with no explanation
// reads as "a secret was here"). It describes this pass and makes no claim about a placeholder redactSecrets wrote.
function hiddenNote(named: boolean, headless: boolean, partial: boolean, inFiles: boolean, path: boolean, pathShared: boolean, pathFile: boolean | "unlisted", unpaired: boolean, parted: boolean, cause: PartedCause | undefined, unpairedShared: boolean, partedShared: boolean, leftOut = false, leftOutShared = false): string {
  // A quote hidden by path has every string, number and comment hidden, so that one reason covers each placeholder.
  if (path) {
    const because = pathFile === "unlisted" ? "the listing of this target's credential-named files that jscpd did not compare did not complete, so whether such a file holds a string, number or comment of this copy is not known"
      : pathFile ? "a file of this target whose path names a credential, and that jscpd did not compare, holds a string, number or comment of this copy, or a value that is inside one, or could not be read to tell" : pathShared ? "this clone shares copied lines, directly or through other clones, with a clone in a file whose path names a credential" : "the path of a file this clone is in names a credential";
    return `(Hidden as ${REDACTED} in this quote: each string, number and comment, because ${because}.)`;
  }
  const hidden = [
    ...(named ? [`each string, number and comment in a statement that names a credential${inFiles ? " (statements are read whole from the files this text is copied in, so the name can be outside the quoted lines or in another copy)" : ""}`] : []),
    ...(headless ? ["each string, number and comment in the statement the copy opens partway through, whose name is outside the copied text"] : []),
    ...(partial ? ["the part of a string or comment that the copy starts or ends partway through"] : []),
    // GitLab #2457: this one names no credential, as none was found.
    // 435-R1-1: each sentence below is true of every way its literal was hidden. This clone's own walk hid the literal, or one
    // of either copy matched to it, past where that walk stopped (#2481 hides the rest of both copies when the walk is short).
    ...(unpaired ? ["each string, number and comment past the point where this report's reading of the two copies stops matching, in either copy, or matched to one there, because this report did not have the duplication engine's own reading of these files, or that reading agreed on fewer tokens than the engine's frame, to tell which value of the other copy each one stands for (no credential name was found for them)"] : []),
    // GitLab #2477: nor does this one, worded for why the search for the rest ended.
    ...(parted ? [`each string, number and comment after the point where the two copies this finding names stop matching as the duplication engine compared them, because the engine matched the rest of this copy against another copy${PARTED_ENDED[cause ?? "not-found"]}`] : []),
    // Another clone's walk hid it, and it reached this quote through literals matched across clones, or two clones quote
    // the very same text (GitLab #2509, the !435 round-2 wording note).
    ...(unpairedShared ? ["each string, number and comment that is, or is matched directly or through other clones to, one that this report hides for another clone, past the point where this report's reading of that clone's two copies stops matching, a reading the duplication engine's own did not confirm (no credential name was found for them)"] : []),
    ...(partedShared ? ["each string, number and comment that is, or is matched directly or through other clones to, one that this report hides for another clone, past the point where that clone's two copies stop matching as the duplication engine compared them, the rest of that clone's copy not being traced to the one copy it was matched against (the copies it could be were not all checked for a credential name)"] : []),
    // 444-S2-1, 444-R3-2: each says only what was not done.
    ...(leftOut ? ["each string, number and comment that the duplication engine left out of its comparison (a jscpd:ignore region, or a comment in its weak mode) just before the copy's last token, where a compared file whose tokens this report could not read may hold the same text beside it, and that copy was not checked for a credential name"] : []),
    ...(leftOutShared ? ["each string, number and comment that is, or is matched directly or through other clones to, one that this report hides for another clone because a compared file whose tokens this report could not read may hold it beside that clone's copy, and that copy was not checked for a credential name"] : []),
  ];
  return `(Hidden as ${REDACTED} in this quote: ${hidden.join("; and ")}.)`;
}

/** What a clone finding needs of jscpd's record of one clone. */
interface ClonedCopy { format: string; lines: number; tokens: number; firstFile: { name: string }; secondFile: { name: string } }

/**
 * The evidence text of a clone finding: the quote with redactSecrets over it, cut to `previewLength` and followed by a
 * note on what was hidden, or the sentence that says why there is no quote. `quote` is what the rule answered for the
 * clone's text; undefined means its format is not one this module reads.
 */
export function cloneEvidence(dup: ClonedCopy, quote: CloneQuote | undefined, previewLength: number): string {
  if (quote?.text === undefined || DATA_UNDER_A_CODE_FORMAT.test(dup.firstFile.name) || DATA_UNDER_A_CODE_FORMAT.test(dup.secondFile.name)) {
    return notQuotedEvidence(dup, DATA_UNDER_A_CODE_FORMAT.test(dup.firstFile.name) || DATA_UNDER_A_CODE_FORMAT.test(dup.secondFile.name) ? undefined : quote?.withheld);
  }
  // Redacted whole and before the cut, so a value the cut would shorten is still recognised.
  const redacted = redactSecrets(quote.text);
  // A placeholder the cut lands in is kept whole. MEASURED 2026-11-30 on main 87cc2849a: a preview ended `pwd = [RED…`
  // with no note, and with every literal of a quote hidden (GitLab #2430) most previews end in one.
  const last = redacted.lastIndexOf(REDACTED, previewLength - 1);
  const cut = last >= 0 && last + REDACTED.length > previewLength ? last + REDACTED.length : previewLength;
  const preview = (redacted.length > cut ? `${redacted.slice(0, cut)}…` : redacted).replace(/\n/g, " / ");
  const shown = (at: number): boolean => at >= 0 && at < previewLength && preview.includes(REDACTED);
  const named = shown(quote.named), headless = shown(quote.headless), partial = shown(quote.partial ?? -1), path = shown(quote.path ?? -1);
  const unpaired = shown(quote.unpaired ?? -1), parted = shown(quote.parted ?? -1);
  const unpairedShared = shown(quote.unpairedShared ?? -1), partedShared = shown(quote.partedShared ?? -1), leftOut = shown(quote.leftOut ?? -1);
  const leftOutShared = shown(quote.leftOutShared ?? -1);
  return named || headless || partial || path || unpaired || parted || unpairedShared || partedShared || leftOut || leftOutShared
    ? `${preview} ${hiddenNote(named, headless, partial, quote.inFiles === true, path, quote.pathShared === true, quote.pathFile ?? false, unpaired, parted, quote.partedCause, unpairedShared, partedShared, leftOut, leftOutShared)}`
    : preview;
}

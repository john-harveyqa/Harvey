// Delimiter scanning for languages Harvey has no in-process parser for (Go, Rust). Strings, comments
// and character literals are masked first so a brace inside `"}"` or `// {` neither opens nor closes
// anything. GitLab #1621 / #1633: fix-verify reads detector silence as "fixed", so a file whose braces
// no longer balance must be recognised as unparseable rather than clean.

type BraceLanguage = "go" | "rust";

function skipQuoted(text: string, from: number, quote: string): number {
  let j = from;
  while (j < text.length) {
    if (text[j] === "\\") j += 2;
    else if (text[j] === quote) return j + 1;
    else j += 1;
  }
  return text.length;
}

/** Replace every comment, string and character literal with spaces, keeping newlines and offsets. */
export function maskLiterals(text: string, language: BraceLanguage): string {
  const out = text.split("");
  const blank = (from: number, to: number): void => {
    for (let i = from; i < to && i < out.length; i += 1) if (out[i] !== "\n") out[i] = " ";
  };
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    const next = text[i + 1];
    const stringPrefix = language === "rust" && (c === "r" || c === "b" || c === "c") && !/\w/.test(text[i - 1] ?? "")
      ? /^(?:br|cr|b|c|r)(#*)"/.exec(text.slice(i, i + 40))
      : null;
    if (c === "/" && next === "/") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? text.length : end;
      blank(i, stop);
      i = stop;
    } else if (c === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < text.length && depth > 0) {
        if (text[j] === "/" && text[j + 1] === "*" && language === "rust") { depth += 1; j += 2; }
        else if (text[j] === "*" && text[j + 1] === "/") { depth -= 1; j += 2; }
        else j += 1;
      }
      blank(i, j);
      i = j;
    } else if (stringPrefix) {
      const bodyStart = i + stringPrefix[0].length;
      let j: number;
      if (stringPrefix[0].includes("r")) {
        const closer = `"${stringPrefix[1]}`;
        const end = text.indexOf(closer, bodyStart);
        j = end === -1 ? text.length : end + closer.length;
      } else {
        j = skipQuoted(text, bodyStart, '"');
      }
      blank(i, j);
      i = j;
    } else if (c === '"') {
      const j = skipQuoted(text, i + 1, '"');
      blank(i, j);
      i = j;
    } else if (language === "go" && c === "`") {
      const end = text.indexOf("`", i + 1);
      const j = end === -1 ? text.length : end + 1;
      blank(i, j);
      i = j;
    } else if (c === "'") {
      // A Go rune or Rust char literal. A Rust lifetime (`'a`) has no closing quote, so it matches nothing.
      const m = /^'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\'\n])'/u.exec(text.slice(i, i + 14));
      if (m) {
        blank(i, i + m[0].length);
        i += m[0].length;
      } else i += 1;
    } else i += 1;
  }
  return out.join("");
}

const OPENER_OF: Record<string, string> = { ")": "(", "]": "[", "}": "{" };

/** The first unbalanced delimiter in masked code, as "line N: ...", or undefined when every pair closes. */
export function delimiterProblem(masked: string): string | undefined {
  const stack: Array<{ char: string; line: number }> = [];
  let line = 1;
  for (const char of masked) {
    if (char === "\n") line += 1;
    else if (char === "(" || char === "[" || char === "{") stack.push({ char, line });
    else if (char in OPENER_OF) {
      const open = stack.pop();
      if (open === undefined) return `line ${line}: unmatched \`${char}\``;
      if (open.char !== OPENER_OF[char]) return `line ${line}: \`${char}\` closes \`${open.char}\` opened at line ${open.line}`;
    }
  }
  const open = stack.pop();
  return open === undefined ? undefined : `line ${open.line}: \`${open.char}\` is never closed`;
}

/** Offset of the `}` closing the block whose `{` is at `open`, or -1 when it never closes (masked code). */
export function matchingBrace(masked: string, open: number): number {
  let depth = 0;
  for (let i = open; i < masked.length; i += 1) {
    if (masked[i] === "{") depth += 1;
    else if (masked[i] === "}" && (depth -= 1) === 0) return i;
  }
  return -1;
}

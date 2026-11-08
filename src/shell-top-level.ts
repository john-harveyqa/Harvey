// GitLab #1569: the commands a shell script runs at its top level, read from the script's
// structure rather than from the words on each line.
//
// The scored-gate cadence check (src/scored-gates.ts) counts a gate as running only when a command
// that runs it sits at the top level of a CI job or helper script, where no compound can skip it.
// The line reader this replaces counted compound keywords at ANY word position, so `echo done`
// inside an `if` block closed the block and the gate under it read as top-level: a false green in
// the gate that exists to catch gates that stopped running. Bash recognises a reserved word only
// where a command can start, and so does this reader.
//
// Fail-closed by construction. A script whose structure this reader does not follow to the end (an
// unterminated quote, substitution, heredoc or compound, an empty command list, or a reserved word
// where Bash reports a syntax error) yields `undefined`, which the caller reads as "runs nothing".
// A command reads as top-level only when every compound before it was opened and closed by words
// Bash itself treats as reserved.

/** A word or operator of the script, with where it sits in the source. */
interface Lexeme {
  readonly kind: "word" | "op";
  /** For an operator, the operator; for a word, its source text with quotes left in. */
  readonly text: string;
  /** No quote or escape in the word, so Bash may read it as a reserved word. */
  readonly plain: boolean;
  readonly start: number;
  readonly end: number;
}

interface Lexed {
  readonly lexemes: readonly Lexeme[];
  /** Offset of the backslash of every backslash-newline Bash removes before it reads words. */
  readonly continuations: ReadonlySet<number>;
}

// Longest first, so `;;&` is not read as `;;` then `&`.
const OPERATORS = [";;&", ";;", ";&", "&&", "&>>", "&>", "||", "|&", "<<<", "<<-", "<<", "<>", "<&", ">>", ">&", ">|", ";", "&", "|", "(", ")", "<", ">"];
// Bash's blanks are space and tab only: a carriage return, form feed or no-break space is part of a word.
const METACHAR = /[ \t\n;&|()<>]/;

/**
 * Split a script into words and operators the way Bash's reader does for the subset that decides
 * structure: quotes, escapes, comments, backslash-newline continuations, `$(…)`, `$((…))`,
 * `` `…` ``, `${…}`, `<(…)`, and heredoc bodies (skipped). Undefined when something opened is
 * never closed.
 */
function lex(script: string): Lexed | undefined {
  const lexemes: Lexeme[] = [];
  const continuations = new Set<number>();
  const heredocs: { delimiter: string; stripTabs: boolean; quoted: boolean }[] = [];
  let pendingHeredoc: boolean | undefined;
  let i = 0;

  // Each scanner starts just past its opening delimiter and returns the index just past its close.
  const scanTo = (from: number, close: string, escapes: boolean): number | undefined => {
    for (let j = from; j < script.length; j += 1) {
      if (escapes && script[j] === "\\") j += 1;
      else if (script[j] === close) return j + 1;
    }
    return undefined;
  };
  // A heredoc inside a substitution is refused: its body may hold the substitution's own `)` or
  // backtick, and Bash versions disagree on how to read that (3.2 and 5.3 differ, #1569 fix round 1).
  // A here-string (`<<<`) has no body, so it is read through.
  const backtick = (from: number): number | undefined => {
    for (let j = from; j < script.length; j += 1) {
      if (script[j] === "\\") j += 1;
      else if (script[j] === "<" && script[j + 1] === "<") {
        if (script[j + 2] !== "<") return undefined;
        j += 2;
      } else if (script[j] === "`") return j + 1;
    }
    return undefined;
  };
  const escape = (j: number): number => {
    if (script[j + 1] === "\n") continuations.add(j);
    return j + 2;
  };
  const double = (from: number): number | undefined => {
    for (let j = from; j < script.length;) {
      const c = script[j];
      if (c === '"') return j + 1;
      let end: number | undefined = j + 1;
      if (c === "\\") end = escape(j);
      else if (c === "`") end = backtick(j + 1);
      else if (c === "$" && (script[j + 1] === "(" || script[j + 1] === "{")) end = nested(j + 2, script[j + 1] as "(" | "{");
      if (end === undefined) return undefined;
      j = end;
    }
    return undefined;
  };
  // A balanced `(…)` or `{…}` body. A `)` Bash would read as a case pattern's end closes it early;
  // the text after it is then read at the outer level, where its stray `esac` is a syntax error.
  const nested = (from: number, open: "(" | "{"): number | undefined => {
    const close = open === "(" ? ")" : "}";
    let depth = 1;
    for (let j = from; j < script.length;) {
      const c = script[j];
      let end: number | undefined = j + 1;
      if (c === "\\") end = escape(j);
      else if (c === "'") end = scanTo(j + 1, "'", false);
      else if (c === '"') end = double(j + 1);
      else if (c === "`") end = backtick(j + 1);
      else if (c === "<" && script[j + 1] === "<") {
        if (script[j + 2] !== "<") return undefined;
        end = j + 3;
      } else if (c === open) depth += 1;
      else if (c === close && (depth -= 1) === 0) return j + 1;
      if (end === undefined) return undefined;
      j = end;
    }
    return undefined;
  };
  const readHeredocBodies = (): boolean => {
    for (const { delimiter, stripTabs, quoted } of heredocs.splice(0)) {
      for (;;) {
        if (i >= script.length) return false;
        // With an unquoted delimiter Bash removes backslash-newline in the body before it looks for
        // the delimiter line, so a line ending `\` followed by `EOF` is one line, not the end.
        let line = "";
        for (let continued = true; continued;) {
          const eol = script.indexOf("\n", i);
          const part = script.slice(i, eol < 0 ? script.length : eol);
          i = eol < 0 ? script.length : eol + 1;
          continued = !quoted && eol >= 0 && /(?:^|[^\\])(?:\\\\)*\\$/.test(part);
          line += continued ? part.slice(0, -1) : part;
        }
        if ((stripTabs ? line.replace(/^\t+/, "") : line) === delimiter) break;
      }
    }
    return true;
  };

  while (i < script.length) {
    const c = script[i]!;
    if (c === "\\" && script[i + 1] === "\n") {
      continuations.add(i);
      i += 2;
      continue;
    }
    if (c === "\n") {
      lexemes.push({ kind: "op", text: "\n", plain: true, start: i, end: i + 1 });
      i += 1;
      if (!readHeredocBodies()) return undefined;
      continue;
    }
    if (c === " " || c === "\t") {
      i += 1;
      continue;
    }
    if (c === "#") {
      while (i < script.length && script[i] !== "\n") i += 1;
      continue;
    }
    const op = (c === "<" || c === ">") && script[i + 1] === "(" ? undefined : OPERATORS.find((candidate) => script.startsWith(candidate, i));
    if (op) {
      lexemes.push({ kind: "op", text: op, plain: true, start: i, end: i + op.length });
      i += op.length;
      if (op === "<<" || op === "<<-") pendingHeredoc = op === "<<-";
      continue;
    }
    const start = i;
    let plain = true;
    for (let first = true; i < script.length && (first || !METACHAR.test(script[i]!)); first = false) {
      const ch = script[i]!;
      const next = script[i + 1];
      let end: number | undefined = i + 1;
      if (ch === "\\") {
        if (next !== "\n") plain = false;
        end = escape(i);
      } else if (ch === "'" || ch === '"' || ch === "`" || ((ch === "$" || ch === "<" || ch === ">") && (next === "(" || next === "{" || next === "'"))) {
        plain = false;
        if (ch === "'") end = scanTo(i + 1, "'", false);
        else if (ch === '"') end = double(i + 1);
        else if (ch === "`") end = backtick(i + 1);
        else if (next === "'") end = ch === "$" ? scanTo(i + 2, "'", true) : i + 1;
        else if (next === "(" || ch === "$") end = nested(i + 2, next as "(" | "{");
      }
      if (end === undefined) return undefined;
      i = Math.min(end, script.length);
    }
    const text = script.slice(start, i);
    lexemes.push({ kind: "word", text, plain, start, end: i });
    if (pendingHeredoc !== undefined) {
      const delimiter = text.replace(/\\\n/g, "");
      heredocs.push({ delimiter: delimiter.replace(/['"\\]/g, ""), stripTabs: pendingHeredoc, quoted: /['"\\]/.test(delimiter) });
      pendingHeredoc = undefined;
    }
  }
  if (pendingHeredoc !== undefined || heredocs.length > 0) return undefined;
  return { lexemes, continuations };
}

/** A compound command the reader is inside, and where in its grammar it is. */
interface Frame {
  readonly kind: "if" | "loop" | "for" | "case" | "brace" | "paren";
  state: "condition" | "body" | "else" | "header" | "subject" | "in" | "pattern-start" | "pattern";
  /** The command list now being read in this compound has at least one command. */
  listed: boolean;
  /** A `(` that follows a function's name: its `()` is empty, and its body comes next. */
  readonly functionHeader?: boolean;
  /** A `for`/`select` header: words since the keyword, and whether a separator came last. */
  headerWords?: number;
  afterSeparator?: boolean;
}

const TERMINATORS = new Set([";", "&", "\n"]);
const CONNECTORS = new Set(["&&", "||", "|", "|&"]);
const CASE_ITEM_ENDS = new Set([";;", ";&", ";;&"]);
const RESERVED = new Set(["if", "then", "elif", "else", "fi", "while", "until", "for", "select", "do", "done", "case", "esac", "{", "}", "!", "function", "coproc"]);

/**
 * The top-level commands of `script`, one per list element: split at `;`, `&` and newlines, never
 * at `&&`, `||` or `|`, so a conditional chain stays one element for the caller to judge. Each is
 * written as Bash reads it, backslash-newlines removed (Bash joins the two lines with nothing, and
 * so does this) and comments and heredoc bodies dropped. An element that starts with a reserved
 * word, or opens, sits inside or closes a compound command or a function body, is excluded.
 *
 * Undefined when the reader does not follow the structure to the end: every stray, unclosed or empty-bodied
 * reserved word Bash reports as a syntax error, and the shapes outside this reader, of which the
 * one a CI script is likely to meet is a `(` after a command's second word (`[[ ( … ) ]]`).
 */
export function topLevelCommands(script: string): string[] | undefined {
  const lexed = lex(script);
  if (!lexed) return undefined;
  const { lexemes, continuations } = lexed;
  const out: string[] = [];
  const stack: Frame[] = [];
  let commandPosition = true;
  // A command has started since the last list boundary, so a `;`, `&` or connector may follow.
  let segment = false;
  // After a connector or `!`, the command it needs has not arrived yet.
  let awaitingCommand = false;
  // After `function`/`coproc`, the name has not been read yet.
  let functionName = false;
  // Plain words of the simple command being read, so `name ()` is told from `cmd arg (`.
  let commandWords = 0;
  let lastWasFunctionName = false;
  let redirectTarget = false;
  let element: { start: number; end: number; eligible: boolean } | undefined;

  const bashText = (start: number, end: number): string => {
    let text = "";
    for (let j = start; j < end; j += 1) {
      if (continuations.has(j)) j += 1;
      else text += script[j];
    }
    return text;
  };
  const closeElement = (): void => {
    if (element?.eligible) out.push(bashText(element.start, element.end));
    element = undefined;
  };
  const touch = (lexeme: Lexeme): void => {
    if (stack.length > 0 && !element) return;
    element ??= { start: lexeme.start, end: lexeme.end, eligible: true };
    element.end = lexeme.end;
    if (stack.length > 0) element.eligible = false;
  };
  // A command (simple or compound) starts in the list being read.
  const startsCommand = (): void => {
    segment = true;
    awaitingCommand = false;
    const frame = stack.at(-1);
    if (frame) frame.listed = true;
  };
  const open = (lexeme: Lexeme, frame: Omit<Frame, "listed">): void => {
    touch(lexeme);
    startsCommand();
    if (element) element.eligible = false;
    stack.push({ ...frame, listed: false });
    segment = false;
  };
  // A continuation word (`then`, `do`, …) ends the list before it, which must not be empty.
  const continues = (frame: Frame, state: Frame["state"]): boolean => {
    if (!frame.listed || awaitingCommand) return false;
    frame.state = state;
    frame.listed = false;
    segment = false;
    commandPosition = true;
    return true;
  };
  const closes = (lexeme: Lexeme, frame: Frame): boolean => {
    if ((!frame.listed && !frame.functionHeader && frame.kind !== "case") || awaitingCommand) return false;
    stack.pop();
    touch(lexeme);
    segment = true;
    commandPosition = frame.functionHeader === true;
    return true;
  };

  for (let index = 0; index < lexemes.length; index += 1) {
    const lexeme = lexemes[index]!;
    const frame = stack.at(-1);
    const afterFunctionName = lastWasFunctionName;
    lastWasFunctionName = false;

    // Inside a `for`/`select` header nothing is a command until `do`.
    if (frame?.state === "header") {
      if (lexeme.kind === "word" && lexeme.plain && lexeme.text === "do" && (frame.afterSeparator || frame.headerWords === 1)) {
        frame.state = "body";
        commandPosition = true;
      } else if (lexeme.text === ";" || lexeme.text === "\n") frame.afterSeparator = true;
      else if (lexeme.kind === "word") {
        frame.headerWords = (frame.headerWords ?? 0) + 1;
        frame.afterSeparator = false;
      }
      continue;
    }
    // A case statement's subject, its `in` and its patterns are not commands either.
    if (frame?.kind === "case" && frame.state !== "body") {
      if (lexeme.text === "\n") continue;
      const word = lexeme.kind === "word";
      if (frame.state === "subject" && word) frame.state = "in";
      else if (frame.state === "in" && word && lexeme.plain && lexeme.text === "in") frame.state = "pattern-start";
      else if (frame.state === "pattern-start" && word && lexeme.plain && lexeme.text === "esac") {
        stack.pop();
        touch(lexeme);
        segment = true;
        commandPosition = false;
      } else if (frame.state === "pattern-start" && lexeme.text === "(") frame.state = "pattern";
      else if (frame.state === "pattern" && lexeme.text === ")") {
        frame.state = "body";
        frame.listed = false;
        segment = false;
        commandPosition = true;
      } else if ((frame.state === "pattern-start" || frame.state === "pattern") && (word || (frame.state === "pattern" && lexeme.text === "|"))) {
        frame.state = "pattern";
      } else return undefined;
      continue;
    }

    if (lexeme.kind === "op") {
      const op = lexeme.text;
      if (redirectTarget || functionName) return undefined;
      if (TERMINATORS.has(op)) {
        if (awaitingCommand) {
          // A newline after `&&`, `||` or `|` continues the list; any other terminator there, or a
          // newline straight after `!`, is a syntax error.
          const previous = lexemes[index - 1];
          if (op !== "\n" || (previous?.kind === "word" && previous.text === "!")) return undefined;
          continue;
        }
        if (op !== "\n" && !segment) return undefined;
        if (stack.length === 0) closeElement();
        segment = false;
        commandWords = 0;
        commandPosition = true;
        continue;
      }
      if (CASE_ITEM_ENDS.has(op)) {
        if (frame?.kind !== "case" || awaitingCommand) return undefined;
        frame.state = "pattern-start";
        segment = false;
        commandWords = 0;
        continue;
      }
      if (CONNECTORS.has(op)) {
        if (!segment || awaitingCommand) return undefined;
        touch(lexeme);
        segment = false;
        commandWords = 0;
        awaitingCommand = true;
        commandPosition = true;
        continue;
      }
      if (op === "(") {
        // `name ()` or `function name ()`: a function definition header. Its `()` is empty, and the
        // body that follows is a compound command, which the frames below then exclude.
        const header = lexemes[index + 1]?.text === ")" && lexemes[index - 1]?.kind === "word"
          && (afterFunctionName || (commandWords === 1 && !commandPosition));
        if (header) {
          touch(lexeme);
          if (element) element.eligible = false;
          stack.push({ kind: "paren", state: "body", listed: false, functionHeader: true });
          continue;
        }
        if (commandPosition) {
          open(lexeme, { kind: "paren", state: "body" });
          commandWords = 0;
          commandPosition = true;
          continue;
        }
        return undefined;
      }
      if (op === ")") {
        if (frame?.kind !== "paren" || !closes(lexeme, frame)) return undefined;
        continue;
      }
      // Every other operator is a redirection, and its target is the next word.
      touch(lexeme);
      if (commandPosition) startsCommand();
      redirectTarget = true;
      continue;
    }

    // A word.
    if (redirectTarget) {
      touch(lexeme);
      redirectTarget = false;
      commandPosition = false;
      continue;
    }
    if (functionName) {
      touch(lexeme);
      functionName = false;
      lastWasFunctionName = true;
      commandPosition = true;
      continue;
    }
    const reserved = commandPosition && lexeme.plain && RESERVED.has(lexeme.text) ? lexeme.text : undefined;
    if (reserved === undefined) {
      touch(lexeme);
      if (commandPosition) startsCommand();
      commandWords += 1;
      commandPosition = false;
      continue;
    }
    commandWords = 0;
    let ok = true;
    switch (reserved) {
      case "if": open(lexeme, { kind: "if", state: "condition" }); commandPosition = true; break;
      case "while": case "until": open(lexeme, { kind: "loop", state: "condition" }); commandPosition = true; break;
      case "for": case "select": open(lexeme, { kind: "for", state: "header", headerWords: 0 }); break;
      case "case": open(lexeme, { kind: "case", state: "subject" }); break;
      case "{": open(lexeme, { kind: "brace", state: "body" }); commandPosition = true; break;
      case "then": ok = frame?.kind === "if" && frame.state === "condition" && continues(frame, "body"); break;
      case "elif": ok = frame?.kind === "if" && frame.state === "body" && continues(frame, "condition"); break;
      case "else": ok = frame?.kind === "if" && frame.state === "body" && continues(frame, "else"); break;
      case "do": ok = frame?.kind === "loop" && frame.state === "condition" && continues(frame, "body"); break;
      case "fi": ok = frame?.kind === "if" && frame.state !== "condition" && closes(lexeme, frame); break;
      case "done": ok = (frame?.kind === "loop" || frame?.kind === "for") && frame.state === "body" && closes(lexeme, frame); break;
      case "esac": ok = frame?.kind === "case" && closes(lexeme, frame); break;
      case "}": ok = frame?.kind === "brace" && closes(lexeme, frame); break;
      case "!":
        touch(lexeme);
        if (element) element.eligible = false;
        awaitingCommand = true;
        break;
      default:
        // `function NAME` and `coproc NAME`: neither runs a body where it is written.
        touch(lexeme);
        startsCommand();
        if (element) element.eligible = false;
        functionName = true;
        commandPosition = false;
    }
    if (!ok) return undefined;
  }
  if (stack.length > 0 || awaitingCommand || functionName || redirectTarget) return undefined;
  closeElement();
  return out;
}

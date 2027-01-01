// GitLab #3500: a reader for the `run:` script of a GitHub Actions step, for two questions. Which statements does it
// hold, and does the shell reach each one whatever the run finds? And is a statement one that is known to run files of
// the working tree? Both answers default to no: a statement under a condition, or a command this file does not name,
// leaves the chain open instead of making it firm. It is one pass over the script.

/** One statement, with the words that only introduce it (`then`, `sudo`, `X=y`) left off. */
interface ShellStatement {
  text: string;
  /** Lines from the start of the script. */
  line: number;
  /**
   * The shell does not reach it in every run: it sits in an `if`, `case`, loop, function or heredoc, follows `||`, a
   * `&&` after something that may fail, or a command that may end the script, or runs outside the checkout.
   */
  conditional: boolean;
  /** It can end the step on purpose: a non-zero `exit`, a bare test, or `false`. */
  stops: boolean;
}

const MAX_SUBSTITUTION_DEPTH = 8;
const MAX_RECURSION = 3;
// Enough for the words ahead of an `if` on one line.
const HEADER_LENGTH = 200;

interface Frame {
  text: string;
  /** The first characters of `text`, kept apart: reading them off the growing string copies it whole each time. */
  head: string;
  cuts: number[];
  line: number;
  connector: string;
  quoted: boolean;
  parens: number;
  /** The character that ends a substitution, and where its opening was. */
  close?: ")" | "`";
  start: number;
  conditional: boolean;
}

const WRAPPERS = new Set(["then", "do", "else", "!", "sudo", "env", "time", "nohup", "nice", "exec", "command", "xvfb-run"]);
const ASSIGNMENT = /^[A-Za-z_]\w*(?:\[[^\]]{0,100}\])?\+?=/;
const CONDITION_HEADER = /^[\s({!]*(?:(?:then|do|else)\s+)*(?:if|elif|while|until|case|for)\b/;
const HEREDOC = /<<-?[ \t]*\\?(['"]?)([A-Za-z_]\w*)\1/y;
const unquoted = (word: string): string => word.replace(/["']/g, "");

/** `${{ … }}` from `at`, which a script substitutes before the shell reads it; its end, or `at` when it has none. */
function expressionEnd(script: string, at: number): number {
  // It does not nest, so the search for its end stops at the next one and no stretch is read twice.
  const end = /'[^'\n]*'|\}\}|\n|\$\{\{/g;
  end.lastIndex = at + 3;
  for (let found = end.exec(script); found && found[0] !== "\n" && found[0] !== "${{"; found = end.exec(script)) if (found[0] === "}}") return found.index + 2;
  return at;
}

export function shellStatements(script: string): ShellStatement[] {
  const out: ShellStatement[] = [];
  const heredocs: string[] = [];
  let heredoc = 0;
  const braces: boolean[] = [];
  let functions = 0;
  let depth = 0;
  let ended = false;
  let outside = false;
  let functionNext = false;
  let previousSucceeds = false;
  let previousConditional = false;
  let line = 0;
  const frame = (more: Partial<Frame>): Frame => ({ text: "", head: "", cuts: [], line, connector: "", quoted: false, parens: 0, start: 0, conditional: false, ...more });
  const stack: Frame[] = [frame({})];

  const open = (isFunction: boolean): void => {
    braces.push(isFunction);
    if (isFunction) functions += 1;
  };
  const close = (): void => {
    if (braces.pop()) functions -= 1;
  };

  function statement(current: Frame, separator: string): void {
    const words: string[] = [];
    let from = 0;
    for (const cut of [...current.cuts, current.text.length]) {
      if (cut > from) words.push(current.text.slice(from, cut).trim());
      from = cut;
    }
    const connector = current.connector;
    const at = current.line;
    current.text = "";
    current.head = "";
    current.cuts = [];
    let index = 0;
    let header = false;
    let head = "";
    while (index < words.length && words[index] === "") index += 1;
    // An empty line after `&&` or `|` leaves the connector for the statement on the next one.
    if (index >= words.length) {
      if (separator !== "\n") current.connector = separator;
      return;
    }
    current.connector = separator === "\n" ? "" : separator;
    for (; index < words.length; index += 1) {
      let word = words[index]!;
      if (word === "" ) continue;
      if (word === "{") { open(functionNext); functionNext = false; continue; }
      if (word === "}") { close(); continue; }
      if (WRAPPERS.has(word) || (index > 0 && word.startsWith("-") && WRAPPERS.has(words[index - 1]!))) continue;
      if (word === "timeout") { while (words[index + 1]?.startsWith("-")) index += 1; index += 1; continue; }
      if (word === "if" || word === "while" || word === "until") { depth += 1; header = true; continue; }
      if (word === "elif") { header = true; continue; }
      if (word === "fi" || word === "done" || word === "esac") { depth = Math.max(0, depth - 1); continue; }
      if (word === "for" || word === "select") { depth += 1; index = words.length; break; }
      if (word === "case") {
        depth += 1;
        const opens = words.indexOf("in", index + 1);
        index = opens < 0 ? words.length : opens;
        continue;
      }
      // A case pattern, such as `*)`.
      if (depth > 0 && word.endsWith(")") && !word.includes("(")) continue;
      if (word === "function") { functionNext = true; index += 1; continue; }
      const defines = /^[\w:.-]+\(\)(\{?)$/.exec(word) ?? (words[index + 1]?.startsWith("()") ? ["", ""] : null);
      if (defines) {
        if (words[index + 1]?.startsWith("()")) index += 1;
        if (defines[1] === "{" || words[index] === "(){") open(true);
        else functionNext = true;
        continue;
      }
      word = word.replace(/^[({!]+/, "");
      if (word === "") continue;
      if (ASSIGNMENT.test(word)) continue;
      head = word;
      break;
    }
    let command = [head, ...words.slice(index + 1)].filter((word) => word !== "" && word !== "}" && word !== ")");
    const last = command.at(-1);
    if (last && last.endsWith(")") && !last.includes("(")) {
      let end = last.length;
      while (last[end - 1] === ")") end -= 1;
      command = [...command.slice(0, -1), last.slice(0, end)];
    }
    const conditional: boolean = current.conditional || depth > 0 || functions > 0 || ended || outside || connector === "||"
      || (connector === "&&" && !previousSucceeds) || (connector === "|" && previousConditional);
    const name = unquoted(command[0] ?? "");
    let stops = false;
    if (gates(command) && !header && separator !== "&&" && separator !== "||") stops = true;
    else if (name === "false" && separator !== "||" && separator !== "&&") stops = true;
    else if ((name === "exit" || name === "return") && !(connector === "||" && previousSucceeds) && functions === 0) {
      stops = command[1] !== "0";
      ended = true;
    }
    if (stops) ended = true;
    const target = unquoted(command[1] ?? "");
    if ((name === "cd" || name === "pushd") && leavesCheckout(target)) outside = true;
    if (command.length > 0) out.push({ text: command.join(" "), line: at, conditional, stops });
    previousConditional = conditional;
    previousSucceeds = !conditional && (command.length === 0 ? !words.some((word) => word.includes("$(") || word.includes("`")) : succeeds(command));
  }

  const append = (current: Frame, text: string): void => {
    if (current.text === "" && text.trim() === "") return;
    if (current.text === "") current.line = line;
    current.text += text;
    if (current.head.length < HEADER_LENGTH) current.head = (current.head + text.slice(0, HEADER_LENGTH)).slice(0, HEADER_LENGTH);
  };

  let index = 0;
  for (; index < script.length; index += 1) {
    const current = stack.at(-1)!;
    const char = script[index]!;
    const next = script[index + 1];
    if (char === "\\") {
      if (next === "\n") { line += 1; if (!current.quoted) current.cuts.push(current.text.length); }
      else append(current, char + (next ?? ""));
      index += 1;
      continue;
    }
    if (char === "$" && next === "{" && script[index + 2] === "{") {
      const end = expressionEnd(script, index);
      if (end > index) { append(current, script.slice(index, end)); index = end - 1; continue; }
    }
    if ((char === "$" && next === "(") || (char === "`" && current.close !== "`")) {
      if (stack.length <= MAX_SUBSTITUTION_DEPTH) {
        stack.push(frame({ close: char === "`" ? "`" : ")", start: index, connector: current.connector, conditional: current.conditional || CONDITION_HEADER.test(current.head) }));
        if (char === "$") index += 1;
        continue;
      }
    }
    if (current.close !== undefined && char === current.close && !current.quoted && current.parens === 0) {
      statement(current, ";");
      stack.pop();
      append(stack.at(-1)!, script.slice(current.start, index + 1));
      continue;
    }
    if (current.quoted) {
      if (char === '"') current.quoted = false;
      if (char === "\n") line += 1;
      append(current, char);
      continue;
    }
    if (char === '"') { current.quoted = true; append(current, char); continue; }
    if (char === "'") {
      const end = script.indexOf("'", index + 1);
      if (end < 0) break;
      const literal = script.slice(index, end + 1);
      append(current, literal);
      line += literal.split("\n").length - 1;
      index = end;
      continue;
    }
    if (char === "#" && (index === 0 || /[\s;&|(]/.test(script[index - 1]!))) {
      const end = script.indexOf("\n", index);
      index = (end < 0 ? script.length : end) - 1;
      continue;
    }
    if (char === "<" && next === "<" && script[index + 2] !== "<" && script[index - 1] !== "<") {
      HEREDOC.lastIndex = index;
      const opened = HEREDOC.exec(script);
      if (opened) heredocs.push(opened[2]!);
    }
    if (char === "\n") {
      statement(current, "\n");
      line += 1;
      // The lines of a heredoc are data to the command that takes them, so each is read and none is reached for sure.
      while (heredoc < heredocs.length && index + 1 < script.length) {
        const end = script.indexOf("\n", index + 1);
        const body = script.slice(index + 1, end < 0 ? script.length : end).trim();
        index = end < 0 ? script.length - 1 : end;
        if (body === heredocs[heredoc]) heredoc += 1;
        else if (body !== "" && !body.startsWith("#")) out.push({ text: body, line, conditional: true, stops: false });
        line += 1;
      }
      continue;
    }
    if (char === " " || char === "\t" || char === "\r") {
      if (current.text !== "") { current.cuts.push(current.text.length); append(current, " "); }
      continue;
    }
    if (char === "(") current.parens += 1;
    if (char === ")" && current.parens > 0) current.parens -= 1;
    if (char === ";") { statement(current, ";"); continue; }
    if (char === "|") {
      statement(current, next === "|" ? "||" : "|");
      if (next === "|") index += 1;
      continue;
    }
    if (char === "&" && next !== ">" && script[index - 1] !== ">" && script[index - 1] !== "<") {
      statement(current, next === "&" ? "&&" : ";");
      if (next === "&") index += 1;
      continue;
    }
    append(current, char);
  }
  // A quote or substitution left open: the script is not one this reads (another shell's), so no statement of it is sure.
  if (index < script.length || stack.length > 1 || stack[0]!.quoted) {
    return script.split("\n").flatMap((text, at) => (text.trim() === "" || text.trim().startsWith("#") ? [] : [{ text: text.trim(), line: at, conditional: true, stops: false }]));
  }
  statement(stack[0]!, "\n");
  return out;
}

/** A directory that is not under the checked-out tree, as far as its spelling says. */
export function leavesCheckout(path: string): boolean {
  const inside = path.replace(/^(?:\$GITHUB_WORKSPACE|\$\{GITHUB_WORKSPACE\}|\$\{\{\s*github\.workspace\s*\}\})(?=\/|$)/, ".");
  return /^[/~$]/.test(inside) || inside.split("/").includes("..");
}

/** A command whose whole answer is its exit status, so a script that runs it bare stops when the answer is no. */
function gates(words: readonly string[]): boolean {
  const [name = "", first = ""] = words.map(unquoted);
  if (name === "[" || name === "[[" || name === "test") return true;
  // One pattern with the `q` inside it would retry from every `q` of a long word that ends in something else.
  if (name === "grep") return words.some((word) => word === "--quiet" || (/^-[a-zA-Z]+$/.test(word) && word.includes("q")));
  return name === "git" && first === "diff" && words.some((word) => word === "--quiet" || word === "--exit-code");
}

const ALWAYS_SUCCEEDS = /^(cd|pushd|echo|printf|export|set|mkdir|true|corepack)$/;
const GIT_MOVES = /^(fetch|pull|checkout|switch|merge|reset|clone|remote|config|add|commit|submodule|rebase|restore|worktree|cherry-pick)$/;

/** Whether a `&&` after this command is reached in an ordinary run: `grep -q`, `git diff --quiet` and a test are not. */
function succeeds(words: readonly string[]): boolean {
  const [name = "", first = "", second = ""] = words.map(unquoted);
  return ALWAYS_SUCCEEDS.test(name) || (name === "git" && GIT_MOVES.test(first)) || (name === "gh" && first === "pr" && second === "checkout") || runsTreeFiles(words);
}

/** Whether `path` names a file of the checkout, by its spelling. */
const treeFile = (path: string): boolean => path !== "" && !/^[-<>|&]/.test(path) && !/^[a-z][\w+.-]*:\/\//i.test(path) && !/^\d+$/.test(path) && !leavesCheckout(path);

const TOOLS_THAT_ALWAYS_RUN = /^(make|gmake|just|rake|ninja|ant|sbt|tox|nox|pytest|jest|vitest|mocha|rspec|phpunit|cmake|msbuild|xcodebuild|mvn|mvnw|gradle|gradlew)$/;
const SCRIPT_VERBS = /^(ci|install|i|it|cit|install-test|install-ci-test|test|t|tst|run|run-script|start|stop|restart|build|rebuild|publish|pack)$/;
const SHORTHAND_SCRIPTS = /^(build|test|lint|typecheck|type-check|check|dev|e2e|compile|prepare|package|bundle|dist|verify)$/;
const VERBS: Record<string, RegExp> = {
  pipenv: /^(install|run|sync)$/,
  poetry: /^(install|run|build|sync)$/,
  pdm: /^(install|run|build|sync)$/,
  hatch: /^(build|run|test)$/,
  cargo: /^(build|b|test|t|run|r|bench|check|c|clippy|doc|publish|package|nextest)$/,
  go: /^(run|test|generate)$/,
  dotnet: /^(build|test|run|publish|restore|pack|msbuild)$/,
  composer: /^(install|update|run|run-script|test|dump-autoload|build)$/,
  mix: /^(deps\.get|deps\.compile|test|compile|run)$/,
  swift: /^(build|test|run)$/,
  gem: /^build$/,
};
const INTERPRETERS = /^(bash|sh|zsh|dash|ksh|node|nodejs|python|python3|ruby|perl|php|pwsh|powershell|ts-node|tsx|source|\.)$/;
/** The options of an interpreter that take the code on the command line or only check a file: `bash -e` is neither. */
function inline(name: string): RegExp {
  if (/^(node|nodejs|tsx|ts-node)$/.test(name)) return /^(-e|-p|-c|--eval|--print|--check)$/;
  if (/^(ruby|perl)$/.test(name)) return /^(-e|-E|-c)$/;
  if (name === "php") return /^(-r|-l)$/;
  if (/^(pwsh|powershell)$/.test(name)) return /^(-c|-Command|-EncodedCommand)$/i;
  return /^python/.test(name) ? /^-c$/ : /^(-[a-z]*c|-n)$/;
}

const TAKES_A_VALUE = /^(--prefix|--cwd|--dir|--filter|--workspace|-C|-w|-f|--file|--project-directory|--manifest-path|--directory)$/;

/** The first word that is not an option, and where it is. */
function verbOf(args: readonly string[]): [string, number] {
  for (let index = 0; index < args.length; index += 1) {
    if (TAKES_A_VALUE.test(args[index]!)) index += 1;
    else if (!args[index]!.startsWith("-") && !args[index]!.startsWith("+")) return [args[index]!, index];
  }
  return ["", args.length];
}

const localArgument = (arg: string): boolean => /^(-e|--editable|-r|--requirement)/.test(arg) || /^\.(\[|\/|$)/.test(arg) || (arg.includes("/") && treeFile(arg) && !arg.startsWith("git+"));

/** Whether the command is one that is known to run files of the working tree. Anything not named here is not. */
export function runsTreeFiles(words: readonly string[], depth = 0): boolean {
  if (depth > MAX_RECURSION || words.length === 0) return false;
  const spelled = unquoted(words[0]!).replace(/^(?:\$GITHUB_WORKSPACE|\$\{GITHUB_WORKSPACE\}|\$\{\{\s*github\.workspace\s*\}\})\//, "./");
  const args = words.slice(1).map(unquoted).filter((arg) => !/^\d*[<>]/.test(arg));
  // `--if-present` runs a script only where the checkout declares one.
  if (args.some((arg) => arg === "--version" || arg === "--help" || arg === "--dry-run" || arg === "--if-present") || (args.length === 1 && /^-[vVh]$/.test(args[0]!))) return false;
  // A path such as `./x` or `scripts/build` is a file of the tree.
  if (spelled.includes("/")) return treeFile(spelled);
  const [verb, at] = verbOf(args);
  const rest = args.slice(at + 1);
  const again = (from: readonly string[]): boolean => runsTreeFiles(from, depth + 1);
  if (TOOLS_THAT_ALWAYS_RUN.test(spelled)) return !((spelled === "make" || spelled === "gmake") && args.some((arg) => /^(-n|-q|-p|--just-print|--question)$/.test(arg)));
  if (spelled === "npx" || spelled === "bunx") return again(args.slice(at));
  if (spelled === "npm" || spelled === "pnpm" || spelled === "yarn" || spelled === "bun") {
    if (args.some((arg) => arg === "-g" || arg === "--global") || verb === "global") return false;
    if (verb === "exec" || verb === "x") return again(rest.filter((arg) => arg !== "--"));
    if (verb === "workspace") return again([spelled, ...rest.slice(1)]);
    // Installing with scripts off runs nothing, and installing a named registry package is not known to run the
    // checkout's own scripts.
    if (/^(ci|install|i|)$/.test(verb) && args.some((arg) => /^(--ignore-scripts(=true)?|--mode=skip-build)$/.test(arg))) return false;
    if (verb === "") return spelled === "yarn";
    if (/^(install|i)$/.test(verb)) return rest.every((arg) => arg.startsWith("-") || /^(\.|file:)/.test(arg));
    if (SCRIPT_VERBS.test(verb) || (spelled !== "npm" && SHORTHAND_SCRIPTS.test(verb))) return true;
    return spelled === "bun" && /\.[cm]?[jt]sx?$/.test(verb) && treeFile(verb);
  }
  if (spelled === "pip" || spelled === "pip3") return (verb === "install" || verb === "wheel") && rest.some(localArgument);
  if (spelled === "uv") return verb === "pip" ? again(["pip", ...rest]) : /^(sync|run|build)$/.test(verb);
  if (spelled === "bundle") return verb === "" ? args.length === 0 : /^(install|exec|update)$/.test(verb);
  if (spelled === "cargo" && verb === "install") return rest.includes("--path");
  if (Object.hasOwn(VERBS, spelled)) return VERBS[spelled]!.test(verb);
  if (spelled === "deno") return /^(run|test|task)$/.test(verb);
  if (spelled === "docker" || spelled === "docker-compose") {
    if (spelled === "docker-compose") return /^(build|up|run)$/.test(verb);
    if (verb === "compose") return again(["docker-compose", ...rest]);
    if (verb === "buildx") return /^(build|bake)$/.test(verbOf(rest)[0]);
    return verb === "build";
  }
  if (INTERPRETERS.test(spelled)) {
    for (let index = 0; index < args.length; index += 1) {
      const arg = args[index]!;
      // Text given on the command line, or a file that is only checked, runs no file of the tree.
      if (inline(spelled).test(arg)) return false;
      if (arg === "-m" && /^python/.test(spelled)) return /^(pytest|unittest|tox|nox|build)$/.test(args[index + 1] ?? "") || again(args.slice(index + 1));
      if (!arg.startsWith("-")) return treeFile(arg);
    }
  }
  return false;
}

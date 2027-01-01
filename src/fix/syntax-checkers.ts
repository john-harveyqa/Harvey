// GitLab #1621: the Python, Go and Rust producers are regexes, so "the detector went quiet" proves
// nothing about a file that no longer compiles. These run the language's own syntax checker on the
// replayed file. A missing checker is a disclosed unverifiable row, never a clean one.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runIsolatedPython } from "../python-child.js";

type CompilerCheck =
  | { status: "ok" }
  | { status: "invalid"; detail: string }
  | { status: "unavailable"; detail: string };

interface Checker {
  language: string;
  tool: string;
  argv: (absFile: string, edition?: string) => string[];
  /** Feed the file on stdin instead of naming it (rustfmt: see RUSTFMT_PINNED_CONFIG). */
  stdin?: boolean;
  /** Started through src/python-child.ts (GitLab #2321), which adds `-I` and builds the environment; `tool` is then its display name. */
  python?: true;
}

// Parse only, nothing written: Python `compile()` rather than `py_compile` (which writes __pycache__
// into the client's tree); `gofmt -e -l` lists nothing and reports every syntax error; `rustfmt
// --emit stdout` parses and prints to stdout instead of rewriting the file.
const PYTHON_UNCONFIRMED_EXIT = 3;
const PYTHON_SOURCE = [
  "import sys",
  "try:",
  "    compile(open(sys.argv[-1], 'rb').read(), 'target', 'exec')",
  "except (SyntaxError, ValueError) as error:",
  "    print('line %s: %s' % (getattr(error, 'lineno', None) or '?', getattr(error, 'msg', None) or error), file=sys.stderr)",
  "    sys.exit(1)",
  // Deeply nested but valid source overflows the compiler's stack or memory; that says nothing about
  // whether the file compiles, so it exits with the code compilerCheck maps to unavailable.
  "except (RecursionError, MemoryError) as error:",
  `    print(type(error).__name__, file=sys.stderr)`,
  `    sys.exit(${PYTHON_UNCONFIRMED_EXIT})`,
].join("\n");

// rustfmt reads the nearest rustfmt.toml / .rustfmt.toml above the file or the working directory, i.e.
// the client's, and a client config can make it a no-op that exits 0 (`disable_all_formatting = true`,
// or on nightly `ignore = [...]`, which `--config` does not override). So the Rust file goes in on stdin
// (an ignore list matches paths, and stdin has none), the child runs in an empty Harvey-owned
// directory so no client config is found from the working directory, and `--config` outranks any file
// that is found. `--config-path <empty dir>` does not isolate: rustfmt errors (measured, 1.10.0).
const RUSTFMT_PINNED_CONFIG = "disable_all_formatting=false";

const CHECKERS: Record<string, Checker> = {
  py: { language: "Python", tool: "python3", argv: (file) => ["-B", "-c", PYTHON_SOURCE, "--", file], python: true },
  go: { language: "Go", tool: "gofmt", argv: (file) => ["-e", "-l", "--", file] },
  rs: { language: "Rust", tool: "rustfmt", argv: (_file, edition = "2021") => ["--edition", edition, "--emit", "stdout", "--config", RUSTFMT_PINNED_CONFIG], stdin: true },
};

// Valid Rust differs by edition (let chains need 2024, `async` is an identifier in 2015), and rustfmt
// parses under the edition it is told. The edition is the crate's: the nearest Cargo.toml above the file,
// following `edition.workspace = true` to the workspace root. Measured on rustfmt 1.10.0 stable and
// 1.12.0 nightly: it accepts exactly these four values.
const EDITIONS = ["2024", "2021", "2018", "2015"];

/** `line` without a trailing `# comment`; a `#` inside a quoted string is not a comment. */
function stripComment(line: string): string {
  let quote: string | undefined;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (quote !== undefined) {
      if (c === quote) quote = undefined;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "#") return line.slice(0, i);
  }
  return line;
}

const EDITION_KEY = String.raw`(?:edition|"edition"|'edition')`;

function tableEdition(manifest: string, table: string): { value: string } | { workspace: true } | undefined {
  let current = "";
  for (const raw of manifest.split(/\r?\n/)) {
    const line = stripComment(raw).trim();
    // The name is trimmed in code (GitLab #4264): whitespace quantifiers around a lazy name backtracked without
    // bound on a long run inside the brackets, which lone-CR blank lines make.
    const header = /^(\[\[?)([^\]]+)\]\]?$/.exec(line);
    if (header !== null) {
      // An array-of-tables entry ([[bin]]) is not the table of the same name: its keys are its own.
      const name = (header[2] ?? "").trim();
      current = header[1] === "[[" ? `[[${name}]]` : name;
      continue;
    }
    if (current !== table) continue;
    const literal = new RegExp(String.raw`^${EDITION_KEY}\s*=\s*["']([^"']+)["']$`).exec(line);
    if (literal?.[1] !== undefined) return { value: literal[1] };
    if (new RegExp(String.raw`^${EDITION_KEY}\.workspace\s*=\s*true$`).test(line) || new RegExp(String.raw`^${EDITION_KEY}\s*=\s*\{\s*workspace\s*=\s*true\s*\}$`).test(line)) return { workspace: true };
  }
  return undefined;
}

function manifestAbove(start: string): { dir: string; text: string } | undefined {
  for (let dir = start, depth = 0; depth < 40; dir = dirname(dir), depth += 1) {
    try {
      return { dir, text: readFileSync(join(dir, "Cargo.toml"), "utf8") };
    } catch {
      if (dirname(dir) === dir) return undefined;
    }
  }
  return undefined;
}

/** The edition Cargo would build `absFile` under, or undefined when no manifest names one. */
function declaredEdition(absFile: string): string | undefined {
  const crate = manifestAbove(dirname(absFile));
  // Only the header's own line may precede it (GitLab #4264): `^\s*` rescanned a run of blank lines from every line.
  if (crate === undefined || !/^[^\S\n\r\u2028\u2029]*\[\s*package\s*\]/m.test(crate.text)) return undefined;
  let edition = tableEdition(crate.text, "package");
  if (edition !== undefined && "workspace" in edition) {
    const root = manifestAbove(dirname(crate.dir));
    edition = root === undefined ? undefined : tableEdition(root.text, "workspace.package");
    if (edition === undefined || "workspace" in edition) return undefined;
  }
  const value = edition === undefined ? "2015" : edition.value; // Cargo's default when the key is absent
  return EDITIONS.includes(value) ? value : undefined;
}

// rustfmt prints "Warning:" lines about the client's config before the real error.
const firstLine = (text: string): string => {
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line !== "");
  return (lines.find((line) => /^error\b/i.test(line)) ?? lines[0] ?? "").slice(0, 200);
};

/** Run the checker for `file`'s language on `absFile`; undefined when Harvey has no checker for the extension. */
export function compilerCheck(file: string, absFile: string): CompilerCheck | undefined {
  const checker = CHECKERS[/\.([a-z]+)$/i.exec(file)?.[1]?.toLowerCase() ?? ""];
  if (checker === undefined) return undefined;
  let input: Buffer | undefined;
  if (checker.stdin === true) {
    try {
      input = readFileSync(absFile);
    } catch (error) {
      return { status: "unavailable", detail: `${checker.language} source could not be read for the ${checker.tool} check (${(error as NodeJS.ErrnoException).code ?? "read error"}); a file that compiles cannot be confirmed` };
    }
  }
  let cwd: string;
  try {
    // Never the client's tree: a config file found from the working directory is client input too.
    cwd = mkdtempSync(join(tmpdir(), "harvey-syntax-"));
  } catch (error) {
    return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) has no scratch directory to run in (${(error as NodeJS.ErrnoException).code ?? "mkdtemp failed"}); a file that compiles cannot be confirmed` };
  }
  try {
    if (checker.stdin !== true) return runChecker(checker, file, absFile, undefined, cwd, undefined);
    // The crate's own edition is tried first. Whatever the manifest reader gets wrong, a file the
    // declared edition rejects is also tried under the other three: if one accepts it the edition is
    // unconfirmed, never "broken"; the file is invalid only when all four reject it.
    const declared = declaredEdition(absFile);
    const first = declared ?? "2021";
    const order = declared === undefined ? EDITIONS : [declared, ...EDITIONS.filter((e) => e !== declared)];
    let named: CompilerCheck | undefined;
    for (const edition of order) {
      const result = runChecker(checker, file, absFile, input, cwd, edition);
      if (result.status === "unavailable") return result;
      if (result.status === "ok") {
        if (edition === order[0]) return result;
        if (declared === undefined) return result;
        return { status: "unavailable", detail: `rustfmt rejects the file under Cargo.toml's edition ${declared} but accepts it under ${edition}; edition could not be confirmed` };
      }
      if (edition === first) named = result;
    }
    return named ?? { status: "ok" };
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

function runChecker(checker: Checker, file: string, absFile: string, input: Buffer | undefined, cwd: string, edition: string | undefined): CompilerCheck {
  try {
    // argv is the tool's flags and at most the one file path, never file contents (those go on stdin); the child gets PATH
    // only, and the Python child the isolated launcher's minimal environment.
    if (checker.python === true) runIsolatedPython(checker.argv(absFile, edition), { timeout: 30_000, maxBuffer: 64 * 1024 * 1024 });
    else execFileSync(checker.tool, checker.argv(absFile, edition), { cwd, input, env: { PATH: process.env.PATH ?? "" }, timeout: 30_000, stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024 });
    return { status: "ok" };
  } catch (error) {
    const failure = error as NodeJS.ErrnoException & { status?: number | null; stderr?: Buffer; stdout?: Buffer };
    if (failure.code === "ENOENT") {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) not installed on the audit host; a file that compiles cannot be confirmed` };
    }
    // The checker exited 0 before Node finished writing the source to its stdin (EPIPE, status 0): it
    // did not reject the file, but it did not read all of it either, so nothing was verified. That is
    // unconfirmed, not "invalid" (which the edition loop would retry and detector-rerun would report as
    // an unparseable file) and not "ok" (which would call an unread file clean). GitLab #1863.
    if (failure.code === "EPIPE" && failure.status === 0) {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) exited before reading the whole source; a file that compiles cannot be confirmed` };
    }
    if (typeof failure.status !== "number") {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) did not complete (${failure.code ?? "killed by a signal or timeout"}); a file that compiles cannot be confirmed` };
    }
    const stderr = failure.stderr?.toString("utf8") ?? "";
    // A rustup shim with no default toolchain (or no HOME, which the PATH-only child lacks) is an
    // absent compiler, not a verdict on the file.
    if (/^error: rustup /m.test(stderr) || (checker.python === true && failure.status === PYTHON_UNCONFIRMED_EXIT)) {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) could not run a check (${firstLine(stderr)}); a file that compiles cannot be confirmed` };
    }
    const output = `${stderr}\n${failure.stdout?.toString("utf8") ?? ""}`.split(absFile).join(file).split("<stdin>").join(file);
    return { status: "invalid", detail: `${checker.tool}: ${firstLine(output) || `exited with code ${failure.status}`}` };
  }
}

// GitLab #1621: the Python, Go and Rust producers are regexes, so "the detector went quiet" proves
// nothing about a file that no longer compiles. These run the language's own syntax checker on the
// replayed file. A missing checker is a disclosed unverifiable row, never a clean one.
import { execFileSync } from "node:child_process";

type CompilerCheck =
  | { status: "ok" }
  | { status: "invalid"; detail: string }
  | { status: "unavailable"; detail: string };

interface Checker {
  language: string;
  tool: string;
  argv: (absFile: string) => string[];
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

// rustfmt reads the nearest rustfmt.toml / .rustfmt.toml above the file, i.e. the client's. With
// `disable_all_formatting = true` it exits 0 without parsing, so an unparsable file would read as
// compiling. --config outranks the file; --config-path at an empty directory does not isolate (rustfmt
// then errors, measured on rustfmt 1.10.0).
const RUSTFMT_PINNED_CONFIG = "disable_all_formatting=false";

const CHECKERS: Record<string, Checker> = {
  py: { language: "Python", tool: "python3", argv: (file) => ["-I", "-B", "-c", PYTHON_SOURCE, "--", file] },
  go: { language: "Go", tool: "gofmt", argv: (file) => ["-e", "-l", "--", file] },
  rs: { language: "Rust", tool: "rustfmt", argv: (file) => ["--edition", "2021", "--emit", "stdout", "--config", RUSTFMT_PINNED_CONFIG, "--", file] },
};

// rustfmt prints "Warning:" lines about the client's config before the real error.
const firstLine = (text: string): string => {
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line !== "");
  return (lines.find((line) => /^error\b/i.test(line)) ?? lines[0] ?? "").slice(0, 200);
};

/** Run the checker for `file`'s language on `absFile`; undefined when Harvey has no checker for the extension. */
export function compilerCheck(file: string, absFile: string): CompilerCheck | undefined {
  const checker = CHECKERS[/\.([a-z]+)$/i.exec(file)?.[1]?.toLowerCase() ?? ""];
  if (checker === undefined) return undefined;
  try {
    // argv is the tool's flags and the one file path, never file contents; the child gets PATH only.
    execFileSync(checker.tool, checker.argv(absFile), { env: { PATH: process.env.PATH ?? "" }, timeout: 30_000, stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024 });
    return { status: "ok" };
  } catch (error) {
    const failure = error as NodeJS.ErrnoException & { status?: number | null; stderr?: Buffer; stdout?: Buffer };
    if (failure.code === "ENOENT") {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) not installed on the audit host; a file that compiles cannot be confirmed` };
    }
    if (typeof failure.status !== "number") {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) did not complete (${failure.code ?? "killed by a signal or timeout"}); a file that compiles cannot be confirmed` };
    }
    const stderr = failure.stderr?.toString("utf8") ?? "";
    // A rustup shim with no default toolchain (or no HOME, which the PATH-only child lacks) is an
    // absent compiler, not a verdict on the file.
    if (/^error: rustup /m.test(stderr) || (checker.tool === "python3" && failure.status === PYTHON_UNCONFIRMED_EXIT)) {
      return { status: "unavailable", detail: `${checker.language} checker (${checker.tool}) could not run a check (${firstLine(stderr)}); a file that compiles cannot be confirmed` };
    }
    const output = `${failure.stderr?.toString("utf8") ?? ""}\n${failure.stdout?.toString("utf8") ?? ""}`.split(absFile).join(file);
    return { status: "invalid", detail: `${checker.tool}: ${firstLine(output) || `exited with code ${failure.status}`}` };
  }
}

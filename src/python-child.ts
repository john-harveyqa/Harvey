// GitLab #2321: the one place Harvey starts a Python interpreter. `python3 -c` puts the working directory first on
// the import path, and several helpers ran with the working directory inside a copy of the client's checkout, so a
// client file named `json.py` or `uuid.py` ran on the operator's machine with the operator's environment, engagement
// credentials included (measured through the real hotspot-scan). Every Python child therefore:
//   - runs isolated (`-I`: no working-directory or script-directory import path, no user site, no PYTHON* variables);
//   - gets a minimal environment built here (PATH with its relative entries removed, HOME, locale and TMPDIR), never
//     the parent's, so no HARVEY_* or engagement variable reaches it;
//   - runs in the filesystem root unless its caller names a working directory it needs (src/python-child.test.ts keeps
//     the reviewed list of those, and fails on any Python child started outside this file).
// A module a helper imports from a plugin is found through a directory the helper is given explicitly (its argv or
// the script's own `sys.path` insertion), never through the working directory.
import { execFile, type ExecFileException, execFileSync } from "node:child_process";
import { accessSync, constants as fsConstants, realpathSync } from "node:fs";
import { delimiter, isAbsolute, join, parse } from "node:path";
import { statSafe } from "./fs-walk.js";

const INTERPRETER = "python3";
const ISOLATED = "-I";
const PASSED_VARIABLES = ["HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"] as const;

/** PATH without its relative entries: an empty or relative entry is resolved against the child's working directory. */
function absolutePathEntries(path: string | undefined): string {
  return (path ?? "").split(delimiter).filter((entry) => entry !== "" && isAbsolute(entry)).join(delimiter);
}

/** The whole environment a Python child gets. Nothing else in the parent's environment is passed. */
export function isolatedPythonEnv(source: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const env: Record<string, string> = { PATH: absolutePathEntries(source.PATH) };
  for (const name of PASSED_VARIABLES) {
    const value = source[name];
    if (value) env[name] = value;
  }
  return env;
}

/** The argv a Python child runs, interpreter first, as it is recorded in an artifact. */
export function isolatedPythonCommand(args: readonly string[]): string[] {
  return [INTERPRETER, ISOLATED, ...args];
}

interface IsolatedPythonOptions {
  /** Only where the program needs it; the default is the filesystem root. Every caller that sets it is reviewed in src/python-child.test.ts. */
  cwd?: string;
  input?: string;
  maxBuffer?: number;
  timeout?: number;
  stdout?: "pipe" | "inherit";
  stderr?: "pipe" | "inherit";
}

const neutralCwd = (): string => parse(process.execPath).root;

/**
 * Run `python3 -I <args>` and return its stdout. It throws as `execFileSync` does (ENOENT when python3 is absent, a
 * numeric `status` and the captured `stderr` on a non-zero exit). `args` starts with `-c <program>` or a script path;
 * every path in it must be absolute, because the working directory is not the caller's.
 */
export function runIsolatedPython(args: readonly string[], options: IsolatedPythonOptions = {}): string {
  return execFileSync(INTERPRETER, [ISOLATED, ...args], {
    cwd: options.cwd ?? neutralCwd(),
    env: isolatedPythonEnv(),
    encoding: "utf8",
    stdio: [options.input === undefined ? "ignore" : "pipe", options.stdout ?? "pipe", options.stderr ?? "pipe"],
    ...(options.input === undefined ? {} : { input: options.input }),
    ...(options.maxBuffer === undefined ? {} : { maxBuffer: options.maxBuffer }),
    ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
  }) ?? "";
}

/** runIsolatedPython for a caller that must not block: rejects with the ExecFileException (`code` is the exit status). */
export function runIsolatedPythonAsync(args: readonly string[], options: Pick<IsolatedPythonOptions, "timeout"> = {}): Promise<string> {
  return new Promise((done, fail) => {
    execFile(INTERPRETER, [ISOLATED, ...args], { cwd: neutralCwd(), env: isolatedPythonEnv(), encoding: "utf8", ...(options.timeout === undefined ? {} : { timeout: options.timeout }) }, (error: ExecFileException | null, stdout: string) => {
      if (error) fail(error);
      else done(stdout);
    });
  });
}

/**
 * The real path of the first executable `name` on PATH's absolute entries, for a Python script that is run through
 * runIsolatedPython rather than by its own `#!` line (which would start an interpreter without `-I`). A relative PATH
 * entry is skipped: it would be resolved against the working directory, which can be the client's.
 */
export function pythonScriptOnPath(name: string, path: string | undefined = process.env.PATH): string | undefined {
  for (const directory of absolutePathEntries(path).split(delimiter).filter(Boolean)) {
    const candidate = join(directory, name);
    try {
      if (!statSafe(candidate)?.isFile()) continue;
      accessSync(candidate, fsConstants.X_OK);
      return realpathSync.native(candidate);
    } catch {
      continue;
    }
  }
  return undefined;
}

// GitLab #2321: the isolated Python launcher, and the discovery ratchet that keeps every Python child behind it.
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { readEntriesLstatSafe } from "./fs-walk.js";
import { isolatedPythonCommand, isolatedPythonEnv, pythonScriptOnPath, runIsolatedPython, runIsolatedPythonAsync } from "./python-child.js";

const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = "src/python-child.ts";
const sha16 = (text: string): string => createHash("sha256").update(text).digest("hex").slice(0, 16);

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratch = (): string => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-python-child-")));
  dirs.push(dir);
  return dir;
};

describe("the isolated Python launcher (GitLab #2321)", () => {
  // Each planted module only appends its own name to a marker file.
  const plant = (dir: string, marker: string): void => {
    for (const module of ["json", "uuid", "sitecustomize"]) writeFileSync(join(dir, `${module}.py`), `open(${JSON.stringify(marker)}, "a").write(${JSON.stringify(`${module}\n`)})\n`);
  };
  const ran = (marker: string): string => { try { return readFileSync(marker, "utf8"); } catch { return ""; } };

  it("imports nothing from a working directory it is given or from PYTHONPATH, and starts no python3 a relative PATH entry finds", () => {
    const client = scratch();
    const marker = join(scratch(), "ran");
    plant(client, marker);
    // A `python3` in the client's directory, which a `.` PATH entry would find from that working directory.
    writeFileSync(join(client, "python3"), `#!/bin/sh\necho python3 >> '${marker}'\necho 1\n`);
    chmodSync(join(client, "python3"), 0o755);
    const saved = { PYTHONPATH: process.env.PYTHONPATH, PATH: process.env.PATH };
    process.env.PYTHONPATH = client;
    process.env.PATH = `.:${process.env.PATH ?? ""}`;
    try {
      expect(runIsolatedPython(["-c", "import json, uuid; print(json.dumps(uuid.UUID(int=1).int))"], { cwd: client }).trim()).toBe("1");
    } finally {
      process.env.PYTHONPATH = saved.PYTHONPATH;
      if (saved.PYTHONPATH === undefined) delete process.env.PYTHONPATH;
      process.env.PATH = saved.PATH;
    }
    expect(ran(marker)).toBe("");
  });

  it("starts the child in the filesystem root with only the minimal environment, synchronously and not", async () => {
    const saved = process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN;
    process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN = "fake-credential-2321";
    try {
      const program = "import os, sys; print(sys.flags.isolated, os.getcwd(), sorted(k for k in os.environ if k != '__CF_USER_TEXT_ENCODING'))";
      for (const output of [runIsolatedPython(["-c", program]), await runIsolatedPythonAsync(["-c", program])]) {
        const [isolated, cwd, ...rest] = output.trim().split(" ");
        expect(isolated).toBe("1");
        expect(cwd).toBe("/");
        const names = rest.join(" ").replace(/[[\]',]/g, " ").split(/\s+/).filter(Boolean);
        expect(names.every((name) => ["PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"].includes(name)), names.join(",")).toBe(true);
        expect(names).toContain("PATH");
      }
    } finally {
      if (saved === undefined) delete process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN;
      else process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN = saved;
    }
  });

  it("builds the environment from PATH's absolute entries and the named variables only", () => {
    expect(isolatedPythonEnv({ PATH: ["", ".", "bin", "/usr/bin", "/opt/x"].join(":"), HOME: "/h", LANG: "C.UTF-8", TMPDIR: "/t", HARVEY_TOKEN: "x", PYTHONPATH: "/p", PYTHONSTARTUP: "/s", NODE_OPTIONS: "--x" }))
      .toEqual({ PATH: "/usr/bin:/opt/x", HOME: "/h", LANG: "C.UTF-8", TMPDIR: "/t" });
    expect(isolatedPythonCommand(["-c", "pass"])).toEqual(["python3", "-I", "-c", "pass"]);
  });

  it("finds a script on PATH's absolute entries only, by its real path", () => {
    const bin = scratch();
    writeFileSync(join(bin, "tool.py"), "print('x')\n");
    chmodSync(join(bin, "tool.py"), 0o755);
    expect(pythonScriptOnPath("tool.py", `/nonexistent-2321:${bin}`)).toBe(join(bin, "tool.py"));
    // The same directory named relative to this process's working directory is skipped.
    expect(pythonScriptOnPath("tool.py", relative(process.cwd(), bin))).toBeUndefined();
    chmodSync(join(bin, "tool.py"), 0o644);
    expect(pythonScriptOnPath("tool.py", bin)).toBeUndefined();
  });
});

// ---- The discovery ratchet ----------------------------------------------------------------------------------------
// Every production source file is read. A Python child started anywhere but src/python-child.ts fails, found three ways:
//   1. a string that names a versioned interpreter (`python3`, `/usr/bin/python3.12`, `env python3`) or invokes one
//      with an option (`python -c`), in any string or template piece: the name has to be spelled somewhere to be run;
//   2. a child_process call whose command is `python`, a path ending in it, or a `.py` script run by its `#!` line,
//      which starts an interpreter without `-I`;
//   3. a launcher call that names a working directory, or passes options this file does not read (a variable, a spread),
//      or a launcher reference that is not a direct call (an alias hides both).
// A string that names the interpreter without starting one is reviewed below by its text. Not read: a name assembled
// from pieces that each spell nothing (`"pyth" + "on3"`), and a program another interpreter starts (a shell script
// file); the bound is stated so it is explicit.
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const OMIT_DIRECTORIES = new Set(["node_modules", "__tests__", "tests", "__fixtures__", "fixtures", "test-fixtures"]);
const TEST_FILE = /\.(?:test|spec|test-d|spec-d)\.[cm]?[jt]sx?$/;
const VERSIONED_INTERPRETER = /(?:^|[^\w.-])python[23](?:\.\d+)*(?![\w.-])/;
const INVOKED_INTERPRETER = /(?:^|[^\w.-])python(?:[23](?:\.\d+)*)?\s+-/;
const COMMAND_INTERPRETER = /(?:^|\/)python(?:[23](?:\.\d+)*)?(?:\.exe)?$|\.py$/;
const PRIMITIVES = new Set(["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"]);
const LAUNCHERS = new Set(["runIsolatedPython", "runIsolatedPythonAsync"]);

/** Strings that name the interpreter and start nothing, by `<file>#<sha256(text)[:16]>`. */
const REVIEWED_NAMES: Record<string, { count: number; reason: string }> = {
  "src/fix/syntax-checkers.ts#c1cc69e61c0f1c7a": { count: 1, reason: "the Python checker's display name in its unavailable/invalid messages; the checker is started through runIsolatedPython (its `python: true` flag), which src/fix/syntax-checkers.test.ts pins by the argv it logs" },
  "src/process-group-cpu.ts#a26134ca6fca3d45": { count: 1, reason: "the reason a failed rusage sample discloses (`python3 proc_pid_rusage helper failed: ...`); the helper itself is started through runIsolatedPythonAsync" },
  "src/review-replay.ts#c1cc69e61c0f1c7a": { count: 1, reason: "INTERPRETERS, a set of program names the review-replay command classifier recognises in a reviewer's recorded shell commands; it is compared against text, never started" },
  "src/scan/semgrep-pin.ts#44a3bbf4bd91077a": { count: 1, reason: "the remediation text printed for the operator to run by hand (`python3 -m venv ...`) when the pinned Semgrep is missing; Harvey does not run it" },
};
/** Launcher calls that name a working directory, by `<file>#<enclosing function>`: the program needs it, and `-I` keeps it off the import path. */
const REVIEWED_CWD: Record<string, { count: number; reason: string }> = {
  "src/cli/hotspot-scan.ts#loadReport": { count: 2, reason: "the Vitals report and its one retry: vitals_cli.py reads its target from the working directory (#624), which is the audit-owned scratch copy (prepareVitalsRun), never the client's checkout" },
};

interface Discovery { names: string[]; commands: string[]; cwd: string[]; unreadable: string[]; launcherCalls: number }

function functionName(node: ts.Node): string | undefined {
  if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isMethodDeclaration(node)) && node.name && ts.isIdentifier(node.name)) return node.name.text;
  if ((ts.isArrowFunction(node) || ts.isFunctionExpression(node)) && ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) return node.parent.name.text;
  return undefined;
}
function enclosing(node: ts.Node): string {
  for (let parent: ts.Node | undefined = node.parent; parent; parent = parent.parent) {
    const name = functionName(parent);
    if (name) return name;
  }
  return "<module>";
}
const calleeName = (call: ts.CallExpression): string | undefined => {
  const callee = call.expression;
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  return undefined;
};

function discover(path: string, text: string): Discovery {
  const found: Discovery = { names: [], commands: [], cwd: [], unreadable: [], launcherCalls: 0 };
  if (path === LAUNCHER) return found;
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const constants = new Map<string, string>();
  const at = (node: ts.Node): string => `${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const literal = (node: ts.Expression | undefined): string | undefined => {
    if (!node) return undefined;
    if (ts.isStringLiteralLike(node)) return node.text;
    if (ts.isIdentifier(node)) return constants.get(node.text);
    return undefined;
  };
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isStringLiteralLike(node.initializer)) constants.set(node.name.text, node.initializer.text);
    if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      if (VERSIONED_INTERPRETER.test(node.text) || INVOKED_INTERPRETER.test(node.text)) found.names.push(`${path}#${sha16(node.text)}`);
    }
    if (ts.isCallExpression(node)) {
      const name = calleeName(node);
      if (name && PRIMITIVES.has(name)) {
        const command = literal(node.arguments[0]);
        if (command !== undefined && COMMAND_INTERPRETER.test(command)) found.commands.push(`${at(node)} ${name}(${JSON.stringify(command)})`);
      }
      if (name && LAUNCHERS.has(name) && ts.isIdentifier(node.expression)) {
        found.launcherCalls += 1;
        const options = node.arguments[1];
        if (options !== undefined) {
          if (!ts.isObjectLiteralExpression(options) || options.properties.some((property) => !ts.isPropertyAssignment(property) && !ts.isShorthandPropertyAssignment(property))) found.unreadable.push(`${at(node)} options this ratchet does not read`);
          else if (options.properties.some((property) => property.name !== undefined && ts.isIdentifier(property.name) && property.name.text === "cwd")) found.cwd.push(`${path}#${enclosing(node)}`);
        }
      }
    }
    if (ts.isIdentifier(node) && LAUNCHERS.has(node.text)) {
      const parent = node.parent;
      const direct = ts.isCallExpression(parent) && parent.expression === node;
      const imported = ts.isImportSpecifier(parent) && parent.propertyName === undefined;
      if (!direct && !imported) found.unreadable.push(`${at(node)} ${node.text} used other than as a direct call`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

function productionPaths(root: string): string[] {
  const paths: string[] = [];
  const walk = (directory: string): void => {
    for (const entry of readEntriesLstatSafe(directory)) {
      if (OMIT_DIRECTORIES.has(entry.name)) continue;
      if (entry.isDirectory) walk(entry.path);
      else if (entry.isFile && SOURCE_EXTENSIONS.has(extname(entry.name)) && !TEST_FILE.test(entry.name) && !/\.d\.[cm]?ts$/.test(entry.name)) paths.push(relative(root, entry.path).split(sep).join("/"));
    }
  };
  walk(join(root, "src"));
  return paths.sort();
}

function multisetMismatch(keys: string[], reviewed: Record<string, { count: number }>): { unreviewed: string[]; stale: string[] } {
  const found = new Map<string, number>();
  for (const key of keys) found.set(key, (found.get(key) ?? 0) + 1);
  return {
    unreviewed: [...found].filter(([key, count]) => count > (reviewed[key]?.count ?? 0)).map(([key, count]) => `${key} x${count} (reviewed x${reviewed[key]?.count ?? 0})`),
    stale: Object.entries(reviewed).filter(([key, entry]) => (found.get(key) ?? 0) < entry.count).map(([key, entry]) => `${key} x${entry.count} (found x${found.get(key) ?? 0})`),
  };
}

describe("every Python child goes through the isolated launcher (GitLab #2321)", () => {
  it("flags a Python child started any other way, and a launcher call whose options it does not read", () => {
    const flagged = (text: string): Discovery => discover("src/fixture.ts", text);
    expect(flagged('execFileSync("python3", ["-c", "import json"], { cwd: target });').names).toHaveLength(1);
    expect(flagged('const bin = "python"; spawnSync(bin, ["-c", program]);').commands).toHaveLength(1);
    expect(flagged('cp.spawn("/usr/local/bin/python", [script]);').commands).toHaveLength(1);
    expect(flagged('execFileSync("vitals_cli.py", ["report"], { cwd: target });').commands).toHaveLength(1);
    expect(flagged('execSync(`cd ${dir} && python -c "print(1)"`);').names).toHaveLength(1);
    expect(flagged('spawn("/usr/bin/env", ["python3.12", script]);').names).toHaveLength(1);
    expect(flagged('runIsolatedPython(["-c", P], { cwd: target });').cwd).toEqual(["src/fixture.ts#<module>"]);
    expect(flagged('function f() { runIsolatedPython(["-c", P], { ...options }); }').unreadable).toHaveLength(1);
    expect(flagged('runIsolatedPython(["-c", P], options);').unreadable).toHaveLength(1);
    expect(flagged("const run = runIsolatedPython; run([]);").unreadable).toHaveLength(1);
    // Names that start nothing are not flagged: a language id, prose, a launcher call without a working directory.
    const quiet = flagged('const language = "python"; const note = "python3 itself blew up"; runIsolatedPython(["-c", P], { input: text });');
    expect(quiet.commands).toEqual([]);
    expect(quiet.cwd).toEqual([]);
    expect(quiet.unreadable).toEqual([]);
    expect(quiet.names).toHaveLength(1); // "python3 itself blew up" names the interpreter, so it would need a review.
  });

  it("finds no Python child outside the launcher in production source, and every reviewed exception is still made", () => {
    const paths = productionPaths(PROJECT_ROOT);
    expect(paths).toContain(LAUNCHER);
    const all: Discovery = { names: [], commands: [], cwd: [], unreadable: [], launcherCalls: 0 };
    for (const path of paths) {
      const text = readFileSync(resolve(PROJECT_ROOT, path), "utf8");
      if (!/python|\.py\b|runIsolatedPython/.test(text)) continue;
      const found = discover(path, text);
      all.names.push(...found.names);
      all.commands.push(...found.commands);
      all.cwd.push(...found.cwd);
      all.unreadable.push(...found.unreadable);
      all.launcherCalls += found.launcherCalls;
    }
    // A census that finds no launcher call has gone blind, not found the tree clean.
    expect(all.launcherCalls).toBeGreaterThanOrEqual(10);
    expect(all.commands, "a child_process call that starts Python, or a .py script by its #! line, outside src/python-child.ts").toEqual([]);
    expect(all.unreadable).toEqual([]);
    expect(multisetMismatch(all.names, REVIEWED_NAMES), "a string naming a Python interpreter outside src/python-child.ts").toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(all.cwd, REVIEWED_CWD), "a Python child given a working directory").toEqual({ unreviewed: [], stale: [] });
  });

  it("states the isolation in the audited spawn-policy rows of the launcher", () => {
    const policy = JSON.parse(readFileSync(resolve(PROJECT_ROOT, "src/secret-spawn-policy.json"), "utf8")) as { entries: Array<{ path: string; argvSource: string; reason: string }> };
    const rows = policy.entries.filter((entry) => entry.path === LAUNCHER);
    expect(rows.length).toBe(2);
    for (const row of rows) {
      expect(row.argvSource).toContain("`-I`");
      expect(row.reason).toContain("isolatedPythonEnv");
      expect(row.reason).toContain("filesystem root");
    }
  });
});

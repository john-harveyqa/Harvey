// GitLab #2321: the isolated Python launcher, and the discovery ratchet that keeps every Python child behind it.
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { isolatedPythonCommand, isolatedPythonEnv, pythonScriptOnPath, runIsolatedPython, runIsolatedPythonAsync } from "./python-child.js";

const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = "src/python-child.ts";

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
    const saved = { token: process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN, nodeOptions: process.env.NODE_OPTIONS };
    process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN = "fake-credential-2321";
    // A parent NODE_OPTIONS does not reach the child either: the launcher builds the whole environment (368-R1-1).
    process.env.NODE_OPTIONS = `${saved.nodeOptions ?? ""} --title=harvey-2321-parent`.trim();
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
      for (const [name, value] of [["HARVEY_FAKE_ENGAGEMENT_TOKEN", saved.token], ["NODE_OPTIONS", saved.nodeOptions]] as const) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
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
// Every first-party code file is read (firstPartyFiles): TypeScript and JavaScript under every tracked root (src/,
// tools/, ci/, report-template/, site/, epic-builder-web/, the root configs), and as text, shell scripts, CI YAML,
// package.json scripts and Python files. Not read: tests and fixture folders' JS/TS (they start Python stubs on
// purpose), targets/ (client-shaped calibration code Harvey scans and never runs), docs/ (prose and evidence replays an
// operator runs by hand) and node_modules. A Python child started anywhere but src/python-child.ts fails, found so:
//   1. NAMES: any string or template piece that names an interpreter (`python`, `python3.12`, `/usr/bin/python`), a
//      Python runner (`pip`, `pytest`, `uv`, `poetry`, ...) or a `.py` script. A Python child has to spell one of them
//      somewhere, so every spelling is reviewed by file, with a count and why it starts nothing unisolated.
//   2. COMMANDS: a child_process call whose command resolves (a literal, a const, join()/resolve() ending in a literal,
//      a template's last piece, a shell line's first word) to an interpreter, a runner or a `.py` script is refused.
//      One that resolves to a known Python entry point (`semgrep`) is reviewed by file and function.
//   3. UNRESOLVED: in a file that names Python (rule 1) or imports the launcher, a child_process call whose command does
//      not resolve (a parameter, a which() result, an array element) is reviewed by file and function, so a name
//      reviewed as data does not reach a spawn in that file unseen. When that command is the function's own parameter,
//      every call of the function in the file is resolved and checked under rule 2 as well.
//   4. LAUNCHER EXPORTS: runIsolatedPython/Async only as direct calls whose options are read here, a working directory
//      only where reviewed; pythonScriptOnPath and isolatedPythonCommand only at reviewed call sites.
//   5. TEXT: in a shell script, CI YAML or package.json script, a line naming an interpreter, runner or `.py` script; in a
//      Python file, a line that starts a process (`subprocess`, `os.system`, `os.exec*`, `sys.executable`).
// Bound, stated so it is explicit: a name assembled from pieces that each spell nothing (`"pyth" + "on3"`); an executable
// with a Python `#!` line whose name is none of the above (rule 2's entry-point list names the known ones); a command
// that crosses into another file (a generic runner exported elsewhere: the name its caller spells is still reviewed
// under rule 1) or through a runner of a runner; a value an `??`/`||` default chooses (tools/report-pdf-acceptance.mjs's
// HARVEY_PDF_PYTHON, reviewed by name); and the Windows `py` launcher, which Harvey does not support.
const JS_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const FIXTURE_DIRECTORIES = new Set(["__tests__", "tests", "__fixtures__", "fixtures", "test-fixtures"]);
const EXCLUDED_ROOTS = ["targets/", "docs/", "node_modules/"];
const TEST_FILE = /\.(?:test|spec|test-d|spec-d)\.[cm]?[jt]sx?$/;
const NAME_PATTERNS = [
  /(?:^|[^\w.-])python(?:[23](?:\.\d+)*)?(?![\w.-])/,
  /(?:^|[^\w.-])(?:pip3?|pipx|pytest|uvx?|poetry|pdm|rye|conda|pyenv|virtualenv)(?![\w.-])/,
  /[\w-]\.py(?!\w)/,
];
const namesPython = (text: string): boolean => NAME_PATTERNS.some((pattern) => pattern.test(text));
const REFUSED_COMMAND = /(?:^|\/)(?:python(?:[23](?:\.\d+)*)?(?:\.exe)?|pip3?|pipx|pytest|uvx?|poetry|pdm|rye|conda)$|\.py$/;
const ENTRY_POINT_COMMAND = /(?:^|\/)(?:semgrep|pysemgrep|pip-audit|checkov|bandit|vitals_cli)$/;
const PRIMITIVES = new Set(["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"]);
const SHELL_PRIMITIVES = new Set(["exec", "execSync"]);
const LAUNCHERS = new Set(["runIsolatedPython", "runIsolatedPythonAsync"]);
const HELPERS = new Set(["pythonScriptOnPath", "isolatedPythonCommand"]);
const CHILD_PROCESS = /^(?:node:)?child_process$/;

type Review = Record<string, { count: number; reason: string }>;
/** Rule 1: files whose strings name Python, with the number of such strings. */
const DATA = "data or prose that names Python, never a command";
const REVIEWED_NAMES: Review = {
  "ci/gitlab/validate-migration.mjs": { count: 3, reason: "the PDF gate's job lines (its venv, pip install, the gate run) this validator expects .gitlab-ci.yml to carry; text it compares, never a command it runs" },
  "site/app/sample-report/sample-data.ts": { count: 3, reason: `the sample report's generated findings quote a stock Semgrep rule message about \`python setup.py install\` in a workflow file (two strings, the finding's evidence and impact), and its M3 scope notice names the vitals script \`vitals_cli.py\` whose output it caps; ${DATA}` },
  "src/cli/fixture-drift.ts": { count: 5, reason: "vitals_cli.py on PATH and in the two plugin locations, its refusal message, and the committed seed.py: each script is run only through runIsolatedPython (resolveVitals, vitalsDrift)" },
  "src/cli/hotspot-scan.ts": { count: 4, reason: "vitals_cli.py on PATH and in the two plugin locations, and the `Found vitals_cli.py at` line: each script is run only through runIsolatedPython (checkVersion, loadReport)" },
  "src/detectors/load-sources.ts": { count: 2, reason: `the language id \`python\` that labels source files; ${DATA}` },
  "src/detectors/m8-vacuous-assertion.ts": { count: 3, reason: `the language id \`python\` and the description of Python test file names; ${DATA}` },
  "src/environment-dependency-census-adapters.ts": { count: 1, reason: `the census row name \`python\` (Vitals' runtime); ${DATA}` },
  "src/fix/syntax-checkers.ts": { count: 1, reason: "the Python checker's display name in its unavailable/invalid messages; the checker is started through runIsolatedPython (its `python: true` flag), which src/fix/syntax-checkers.test.ts pins by the argv it logs" },
  "src/hotspot-scan.ts": { count: 3, reason: `M3 finding evidence citing vitals_cli.py line numbers; ${DATA}` },
  "src/process-group-cpu.ts": { count: 1, reason: "the reason a failed rusage sample discloses (`python3 proc_pid_rusage helper failed: ...`); the helper itself is started through runIsolatedPythonAsync" },
  "src/quality-scan.ts": { count: 2, reason: `jscpd ignore globs for the generated Python files protoc and grpcio-tools write (\`**/*_pb2.py\`, \`**/*_pb2_grpc.py\`, GitLab#3179); ${DATA}` },
  "src/recorded-reasons.ts": { count: 1, reason: `a pattern of version files (\`.python-version\` among them) a recorded reason may cite; ${DATA}` },
  "src/review-replay.ts": { count: 2, reason: "INTERPRETERS, program names the review-replay command classifier recognises in a reviewer's recorded shell commands; compared against text, never started" },
  "src/scan/calibration/m3.entries.ts": { count: 1, reason: `a calibration note citing vitals_cli.py; ${DATA}` },
  "src/scan/calibration/m4-m5.entries.ts": { count: 6, reason: `calibration fixture paths (invoice_totals.py, shipping_rates.py, orders_pb2.py) and the notes that describe them, read by the M4 scoring as text (GitLab#3179); ${DATA}` },
  "src/scan/calibration/m5-polyglot-quality.entries.ts": { count: 4, reason: `calibration fixture paths (python-positive.py, python-negative.py) and labels the M5 detectors read as text; ${DATA}` },
  "src/scan/calibration/m8-vacuous-polyglot.entries.ts": { count: 2, reason: `calibration fixture paths (test_vacuous.py, test_controls.py) the M8 detector reads as text; ${DATA}` },
  "src/scan/compose-config.ts": { count: 1, reason: `the official \`python\` container image name in the list of images whose build sets no USER (GitLab #3102); ${DATA}` },
  "src/scan/external-corpus.ts": { count: 1, reason: `a corpus baseline note; ${DATA}` },
  "src/scan/fixture-drift-contracts.ts": { count: 1, reason: `a drift failure hint naming seed.py; ${DATA}` },
  "src/scan/semgrep-pin.ts": { count: 2, reason: "the remediation text printed for the operator to run by hand (`python3 -m venv ...`, `.../bin/pip install semgrep==...`) when the pinned Semgrep is missing; Harvey does not run it" },
  "src/supported-stacks.ts": { count: 1, reason: `the language id \`python\` that keys the public site's Python row to src/detectors/load-sources.ts; ${DATA}` },
  "src/unstructured-claims-baseline.ts": { count: 1, reason: `a recorded claim citing vitals_cli.py; ${DATA}` },
  "tools/report-pdf-acceptance.mjs": { count: 4, reason: "the PDF acceptance gate's interpreter (`python3`, or the CI venv's HARVEY_PDF_PYTHON) and tools/report-pdf-inspect.py, run by `run` (rule 3) from Harvey's root on PDFs rendered from the committed src/__fixtures__/report-navigation.json; the program, its working directory and its import path are Harvey's, so no client file can be imported. Not moved behind the launcher: it needs the CI venv's interpreter (pypdf), which the launcher's fixed python3 is not" },
};
/** Rule 2: children whose command is a known Python entry point, by `<file>#<function>`. */
const SEMGREP = "semgrep is a Python entry point started by its own #! line (the pinned venv's python). Script mode puts its bin directory, not the working directory, first on the import path: MEASURED 2026-11-28, json.py and sitecustomize.py planted in its working directory did not run, and ran only when the operator's own environment set a relative PYTHONPATH (an operator setting, not client content)";
const REVIEWED_ENTRY_POINTS: Review = {
  "src/cli/fixture-drift.ts#semgrepDrift": { count: 1, reason: `${SEMGREP}; \`--version\` and a rerun over the committed fixture corpus` },
  "src/scan/semgrep-pin.ts#semgrepEngineMismatch": { count: 1, reason: `${SEMGREP}; \`--version\` only` },
  "src/scan/semgrep-pin.ts#venvVersion": { count: 1, reason: `${SEMGREP}; \`--version\` of a candidate venv only` },
  "src/scan/semgrep.ts#validateRegistryPackConfigs": { count: 2, reason: `${SEMGREP}; runs in a Harvey mkdtemp validation target` },
  "src/scan/semgrep.ts#execSemgrep": { count: 1, reason: `${SEMGREP}; the M1 scan of the target, which semgrep reads as data` },
  "src/scan/semgrep.ts#execSemgrepAsync": { count: 1, reason: `${SEMGREP}; the M1 scan of the target, which semgrep reads as data` },
};
/** Rule 3: in a file that names Python, children whose command does not resolve, by `<file>#<function>`. */
const REVIEWED_UNRESOLVED: Review = {
  "ci/gitlab/validate-migration.mjs#run": { count: 1, reason: "its callers pass git and ci/gitlab/run-heavy-shard.sh; no Python" },
  "src/fix/syntax-checkers.ts#runChecker": { count: 1, reason: "checker.tool is gofmt or rustfmt here: the Python checker (`python: true`) takes the runIsolatedPython branch above it" },
  "src/local-verify.ts#capture": { count: 1, reason: "its callers pass git only" },
  "src/local-verify.ts#run": { count: 1, reason: "its callers pass pnpm only; the TOML parse goes through runIsolatedPython" },
  "tools/report-pdf-acceptance.mjs#run": { count: 1, reason: "starts the PDF inspector (see its rule-1 review) and the renderer, from Harvey's root, on fixture-rendered PDFs" },
  "tools/report-pdf-acceptance.mjs#execText": { count: 1, reason: "its callers pass ps only" },
};
/** Rule 4: launcher calls that name a working directory, by `<file>#<function>`: the program needs it, and `-I` keeps it off the import path. */
const REVIEWED_CWD: Review = {
  "src/cli/hotspot-scan.ts#loadReport": { count: 2, reason: "the Vitals report and its one retry: vitals_cli.py reads its target from the working directory (#624), which is the audit-owned scratch copy (prepareVitalsRun), never the client's checkout" },
};
/** Rule 4: call sites of pythonScriptOnPath and isolatedPythonCommand, by `<helper> <file>#<function>`. */
const REVIEWED_HELPERS: Review = {
  "pythonScriptOnPath src/cli/hotspot-scan.ts#resolveVitals": { count: 1, reason: "the script found is passed to checkVersion, which runs it through runIsolatedPython, and returned as vitals.script for loadReport's runIsolatedPython" },
  "pythonScriptOnPath src/cli/fixture-drift.ts#resolveVitals": { count: 1, reason: "the script found is run through runIsolatedPython here and in vitalsDrift" },
  "isolatedPythonCommand src/cli/hotspot-scan.ts#loadReport": { count: 1, reason: "the `command` recorded in the raw Vitals population export (--raw-out); data, never spawned" },
};
/** Rule 5: shell, CI YAML, package.json and Python files, with the number of lines that name or start Python. */
const CI_ONLY = "CI runner setup with Harvey's own inputs; no client content is on its path or import path";
const REVIEWED_TEXT: Review = {
  ".github/workflows/ci.yml": { count: 3, reason: `the same three lines as .gitlab-ci.yml, in the hosted delivery job (GitLab #2721); ${CI_ONLY}` },
  ".gitlab-ci.yml": { count: 3, reason: `the PDF gate's venv, its pypdf install and the gate run; ${CI_ONLY}` },
  "ci/gitlab/bootstrap-runtime.sh": { count: 4, reason: `the runtime probe: python3 is required, opens sqlite, makes a venv and runs its pip; ${CI_ONLY}` },
  "ci/gitlab/install-mechanical-binaries.sh": { count: 2, reason: `the pinned Semgrep venv and its install; ${CI_ONLY}` },
  "ci/gitlab/install-vitals.sh": { count: 1, reason: `\`vitals_cli.py version\` right after the pinned checkout; ${CI_ONLY}` },
  "ci/gitlab/macos-arm64-preflight.sh": { count: 4, reason: `the macOS runner preflight, already \`-I -S\`; ${CI_ONLY}` },
  "src/__fixtures__/vitals-recapture/seed.py": { count: 7, reason: "the Vitals recapture seed: it runs git and Vitals (sys.executable) in the corpus repository it built itself, never client content; fixture-drift starts it through runIsolatedPython" },
};

interface Discovery { names: string[]; refused: string[]; entryPoints: string[]; unresolved: string[]; helpers: string[]; cwd: string[]; unreadable: string[]; launcherCalls: number }
const emptyDiscovery = (): Discovery => ({ names: [], refused: [], entryPoints: [], unresolved: [], helpers: [], cwd: [], unreadable: [], launcherCalls: 0 });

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
const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
};
const isChildProcessRequire = (node: ts.Expression): boolean => {
  const inner = unwrap(ts.isAwaitExpression(node) ? node.expression : node);
  if (!ts.isCallExpression(inner)) return false;
  const loader = inner.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(inner.expression) && inner.expression.text === "require");
  const name = inner.arguments[0];
  return loader && name !== undefined && ts.isStringLiteralLike(name) && CHILD_PROCESS.test(name.text);
};

/** Rules 1 to 4 over one JavaScript or TypeScript file. */
function discover(path: string, text: string): Discovery {
  const found = emptyDiscovery();
  if (path === LAUNCHER) return found;
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const at = (node: ts.Node): string => `${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const constants = new Map<string, ts.Expression>();
  const namespaces = new Set<string>();
  let importsLauncher = false;
  const candidates: string[] = [];
  const resolveCommand = (node: ts.Expression | undefined, depth = 0): string | undefined => {
    if (node === undefined || depth > 8) return undefined;
    const expression = unwrap(node);
    if (ts.isStringLiteralLike(expression)) return expression.text;
    if (ts.isTemplateExpression(expression)) return `…${expression.templateSpans[expression.templateSpans.length - 1]!.literal.text}`;
    if (ts.isIdentifier(expression)) return resolveCommand(constants.get(expression.text), depth + 1);
    if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const right = resolveCommand(expression.right, depth + 1);
      return right === undefined ? undefined : `…${right}`;
    }
    if (ts.isCallExpression(expression)) {
      const callee = expression.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if ((name === "join" || name === "resolve") && expression.arguments.length > 0) return resolveCommand(expression.arguments[expression.arguments.length - 1], depth + 1);
    }
    if (ts.isPropertyAccessExpression(expression) && expression.getText(source) === "process.execPath") return "node";
    return undefined;
  };
  // A first pass binds every const and every child_process namespace, so a use before the declaration still resolves.
  const bind = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && node.initializer && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const)) {
      if (ts.isIdentifier(node.name)) {
        constants.set(node.name.text, node.initializer);
        if (isChildProcessRequire(node.initializer)) namespaces.add(node.name.text);
      }
    }
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
      if (/(?:^|\/)python-child(?:\.[jt]s)?$/.test(node.moduleSpecifier.text)) importsLauncher = true;
      const clause = node.importClause;
      if (CHILD_PROCESS.test(node.moduleSpecifier.text) && clause) {
        if (clause.name) namespaces.add(clause.name.text);
        if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) namespaces.add(clause.namedBindings.name.text);
      }
    }
    ts.forEachChild(node, bind);
  };
  bind(source);
  const isPrimitive = (call: ts.CallExpression): string | undefined => {
    const callee = unwrap(call.expression);
    if (ts.isIdentifier(callee)) return PRIMITIVES.has(callee.text) ? callee.text : undefined;
    if (ts.isPropertyAccessExpression(callee) && PRIMITIVES.has(callee.name.text)) {
      // `.exec` is RegExp's too: it counts only on a child_process namespace. The other names are child_process's own.
      const owner = unwrap(callee.expression);
      const onModule = (ts.isIdentifier(owner) && namespaces.has(owner.text)) || isChildProcessRequire(owner);
      return callee.name.text === "exec" && !onModule ? undefined : callee.name.text;
    }
    return undefined;
  };
  const check = (command: string, node: ts.Node, label: string): void => {
    if (REFUSED_COMMAND.test(command)) found.refused.push(`${at(node)} ${label}(${JSON.stringify(command)})`);
    else if (ENTRY_POINT_COMMAND.test(command)) found.entryPoints.push(`${path}#${enclosing(node)}`);
  };
  // A function that spawns one of its own parameters is a runner (main's `checkVersion(bin)`, a `run(command, args)`):
  // each call of it in this file is checked as if it spawned the argument it passes.
  const runners = new Map<string, number>();
  const noteRunner = (call: ts.CallExpression): void => {
    const argument = call.arguments[0] === undefined ? undefined : unwrap(call.arguments[0]);
    if (argument === undefined || !ts.isIdentifier(argument)) return;
    // The parameter may belong to an outer function (a spawn inside a `new Promise` callback): the first function out
    // that declares it is the runner.
    for (let parent: ts.Node | undefined = call.parent; parent; parent = parent.parent) {
      if (!ts.isFunctionLike(parent)) continue;
      const index = parent.parameters.findIndex((parameter) => ts.isIdentifier(parameter.name) && parameter.name.text === argument.text);
      if (index < 0) continue;
      const name = functionName(parent);
      if (name) runners.set(name, index);
      return;
    }
  };
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      if (namesPython(node.text)) found.names.push(`${path}\0${node.text}`);
    }
    if (ts.isCallExpression(node)) {
      const primitive = isPrimitive(node);
      if (primitive) {
        let command = resolveCommand(node.arguments[0]);
        if (command !== undefined && SHELL_PRIMITIVES.has(primitive)) command = command.trim().split(/\s+/)[0] ?? "";
        if (command === undefined) {
          candidates.push(`${path}#${enclosing(node)}`);
          noteRunner(node);
        } else check(command, node, primitive);
      }
      const callee = node.expression;
      if (ts.isIdentifier(callee) && LAUNCHERS.has(callee.text)) {
        found.launcherCalls += 1;
        const options = node.arguments[1];
        if (options !== undefined) {
          if (!ts.isObjectLiteralExpression(options) || options.properties.some((property) => !ts.isPropertyAssignment(property) && !ts.isShorthandPropertyAssignment(property))) found.unreadable.push(`${at(node)} options this ratchet does not read`);
          else if (options.properties.some((property) => property.name !== undefined && ts.isIdentifier(property.name) && property.name.text === "cwd")) found.cwd.push(`${path}#${enclosing(node)}`);
        }
      }
      if (ts.isIdentifier(callee) && HELPERS.has(callee.text)) found.helpers.push(`${callee.text} ${path}#${enclosing(node)}`);
    }
    if (ts.isIdentifier(node) && (LAUNCHERS.has(node.text) || HELPERS.has(node.text))) {
      const parent = node.parent;
      const direct = ts.isCallExpression(parent) && parent.expression === node;
      const imported = ts.isImportSpecifier(parent) && parent.propertyName === undefined;
      if (!direct && !imported) found.unreadable.push(`${at(node)} ${node.text} used other than as a direct call`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  const viaRunners = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && runners.has(node.expression.text)) {
      const command = resolveCommand(node.arguments[runners.get(node.expression.text)!]);
      if (command !== undefined) check(command, node, node.expression.text);
    }
    ts.forEachChild(node, viaRunners);
  };
  viaRunners(source);
  if (found.names.length > 0 || importsLauncher) found.unresolved.push(...candidates);
  return found;
}

const SHELL_TEXT = /\.(?:sh|bash|ya?ml)$|^tools\/harvey-tsx$/;
const STARTS_PROCESS = /\bsubprocess\b|\bos\.(?:system|exec\w*|spawn\w*|popen)\b|\bsys\.executable\b/;
/** Rule 5 over one shell script, CI YAML file, package.json or Python file: the lines that name or start Python. */
function discoverText(path: string, text: string): string[] {
  if (path.endsWith(".py")) return text.split("\n").filter((line) => !line.trim().startsWith("#") && STARTS_PROCESS.test(line)).map((line) => `${path}\0${line.trim()}`);
  if (path.endsWith("package.json")) {
    const scripts = (JSON.parse(text) as { scripts?: Record<string, string> }).scripts ?? {};
    return Object.values(scripts).filter(namesPython).map((line) => `${path}\0${line}`);
  }
  return text.split("\n").filter((line) => !line.trim().startsWith("#") && namesPython(line)).map((line) => `${path}\0${line.trim()}`);
}

function firstPartyFiles(root: string): { code: string[]; text: string[] } {
  const listed = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);
  const code: string[] = [];
  const text: string[] = [];
  for (const path of [...new Set(listed)].sort()) {
    if (EXCLUDED_ROOTS.some((prefix) => path.startsWith(prefix)) || !existsSync(join(root, path))) continue;
    const base = path.split("/").pop()!;
    if (path.endsWith(".py") || base === "package.json" || SHELL_TEXT.test(path)) text.push(path);
    else if (JS_EXTENSIONS.has(extname(path)) && !TEST_FILE.test(base) && !/\.d\.[cm]?ts$/.test(base) && !path.split("/").some((part) => FIXTURE_DIRECTORIES.has(part))) code.push(path);
  }
  return { code, text };
}

const fileOf = (key: string): string => key.split("\0")[0]!;
function multisetMismatch(keys: string[], reviewed: Review): { unreviewed: string[]; stale: string[] } {
  const found = new Map<string, number>();
  for (const key of keys) found.set(key, (found.get(key) ?? 0) + 1);
  return {
    unreviewed: [...found].filter(([key, count]) => count > (reviewed[key]?.count ?? 0)).map(([key, count]) => `${key} x${count} (reviewed x${reviewed[key]?.count ?? 0})`),
    stale: Object.entries(reviewed).filter(([key, entry]) => (found.get(key) ?? 0) < entry.count).map(([key, entry]) => `${key} x${entry.count} (found x${found.get(key) ?? 0})`),
  };
}
/** What the production test reports for a discovery, given the reviewed exceptions: empty means it passes. */
function failures(found: Discovery, text: string[] = []): string[] {
  const unreviewed = (keys: string[], reviewed: Review) => multisetMismatch(keys, reviewed).unreviewed;
  return [
    ...found.refused,
    ...found.unreadable,
    ...unreviewed(found.names.map(fileOf), REVIEWED_NAMES),
    ...unreviewed(found.entryPoints, REVIEWED_ENTRY_POINTS),
    ...unreviewed(found.unresolved, REVIEWED_UNRESOLVED),
    ...unreviewed(found.helpers, REVIEWED_HELPERS),
    ...unreviewed(found.cwd, REVIEWED_CWD),
    ...unreviewed(text.map(fileOf), REVIEWED_TEXT),
  ];
}

describe("every Python child goes through the isolated launcher (GitLab #2321)", () => {
  // Each sample is a new file the ratchet has not reviewed. The first twelve are the round-1 reviewers' probes, verbatim
  // (368-R1-2 and 368-S1-1); the rest are further spellings of the same class.
  const IMPORTS = 'import { exec, execSync, execFile, execFileSync, spawn, spawnSync, fork } from "node:child_process";\n';
  const SAMPLES: Record<string, string> = {
    "defect: computed .py path run by #!": 'const script = join(dir, "vitals_cli.py"); execFileSync(script, ["report"], { cwd: target, env: process.env });',
    "defect: resolve() inline .py": 'execFileSync(resolve(home, ".claude/plugins/x/vitals_cli.py"), ["report"], { cwd: target });',
    "defect: parameter command (main's checkVersion shape)": 'function checkVersion(bin: string) { return execFileSync(bin, ["version"], { cwd: targetDir }); } checkVersion("vitals_cli.py");',
    "defect: pythonScriptOnPath result by #!": 'const s = pythonScriptOnPath("vitals_cli.py"); if (s) execFileSync(s, ["report"], { cwd: target });',
    "defect: isolatedPythonCommand destructured": 'const [cmd, ...rest] = isolatedPythonCommand(["-c", P]); execFileSync(cmd, rest, { cwd: target, env: process.env });',
    "security: unversioned python, shell string": "execSync(`python manage.py check`, { cwd: target });",
    "security: unversioned python, template": "execSync(`python ${script}`, { cwd: target });",
    "security: .py by computed path": 'execFileSync(resolve(pluginDir, "vitals_cli.py"), ["report"], { cwd: target, env: process.env });',
    "security: .py by join() in a variable": 'const script = join(dir, "tool.py"); spawnSync(script, [], { cwd: target });',
    "security: interpreter from which()": 'const py = which("python"); spawnSync(py, ["x.py"], { cwd: target });',
    "security: interpreter from an array": 'const cmd = ["python", "x.py"]; spawnSync(cmd[0], cmd.slice(1), { cwd: target });',
    "security: uv run": 'spawnSync("uv", ["run", "x.py"], { cwd: target });',
    "literal python3": 'execFileSync("python3", ["-c", "import json"], { cwd: target });',
    "const bare python": 'const bin = "python"; spawnSync(bin, ["-c", program]);',
    "namespace spawn of an interpreter path": 'import * as cp from "node:child_process"; cp.spawn("/usr/local/bin/python", [script]);',
    "required namespace exec of a shell line": 'const cp = require("child_process"); cp.exec("python3 -c 1", done);',
    "literal .py by #!": 'execFileSync("vitals_cli.py", ["report"], { cwd: target });',
    "python -c inside a shell line": 'execSync(`cd ${dir} && python -c "print(1)"`);',
    "env python3.12": 'spawn("/usr/bin/env", ["python3.12", script]);',
    "venv interpreter by template": "spawnSync(`${venv}/bin/python`, [script]);",
    "venv interpreter by concatenation": 'spawnSync(venv + "/bin/python3", [script]);',
    "pytest": 'spawnSync("pytest", ["-q"], { cwd: target });',
    "pip install in a shell line": 'execSync("pip install -r requirements.txt", { cwd: target });',
    "a Python entry point": 'execFileSync("semgrep", ["scan", target], { cwd: target });',
    "sh -c with a python line": 'spawnSync("sh", ["-c", "python3 x.py"]);',
    "shell: true with an interpreter line": 'spawn("python3 manage.py runserver", { shell: true, cwd: target });',
    "a helper whose command comes from a parameter": 'function run(command: string) { return spawnSync(command, []); } run(INTERPRETER);\nconst INTERPRETER = "python3";',
    "launcher with a working directory": 'runIsolatedPython(["-c", P], { cwd: target });',
    "launcher with spread options": 'function f() { runIsolatedPython(["-c", P], { ...options }); }',
    "launcher with an options variable": 'runIsolatedPython(["-c", P], options);',
    "launcher aliased": "const run = runIsolatedPython; run([]);",
    "helper passed as a value": "const find = pythonScriptOnPath; spawnSync(find(\"x.py\")!);",
  };
  it.each(Object.entries(SAMPLES))("fails on: %s", (_name, sample) => {
    expect(failures(discover("src/fixture.ts", IMPORTS + sample))).not.toEqual([]);
  });

  it("refuses outright a runner in the same file that is handed an interpreter or a .py script, however reviewed", () => {
    const refused = (sample: string) => discover("src/fixture.ts", IMPORTS + sample).refused;
    expect(refused('function checkVersion(bin: string) { return execFileSync(bin, ["version"], { cwd: targetDir }); } checkVersion("vitals_cli.py");')).toHaveLength(1);
    expect(refused('function run(command, args) { return spawn(command, args, { cwd: root }); } run(join(root, "tools/report-pdf-inspect.py"), [pdf]);')).toHaveLength(1);
    expect(refused('function run(command, args) { return new Promise((done) => { spawn(command, args).on("close", done); }); } run(join(root, "x.py"), []);')).toHaveLength(1);
    expect(refused('const run = (command: string) => spawnSync(command, []); const PY = "python3"; run(PY);')).toHaveLength(1);
    expect(refused('function run(command, args) { return spawn(command, args); } run("git", ["status"]);')).toEqual([]);
  });

  it("reads a shell script, CI YAML, package.json scripts and Python files as text", () => {
    expect(discoverText("ci/gitlab/x.sh", "#!/bin/sh\npython3 -m venv \"$dir\"\n# python3 in a comment\n")).toHaveLength(1);
    expect(discoverText(".gitlab-ci.yml", "script:\n  - python manage.py test\n")).toHaveLength(1);
    expect(discoverText("tools/x.sh", "\"$venv/bin/python\" -m pip --version\n")).toHaveLength(1);
    expect(discoverText("package.json", JSON.stringify({ scripts: { a: "pytest -q", b: "tsx x.ts" } }))).toHaveLength(1);
    expect(discoverText("tools/x.py", "import subprocess\nsubprocess.run([sys.executable, 'y.py'])\n# subprocess in a comment\n")).toHaveLength(2);
    expect(failures(emptyDiscovery(), discoverText("ci/gitlab/new.sh", "python3 x.py\n"))).not.toEqual([]);
  });

  it("passes what starts nothing: a RegExp exec, prose, a launcher call without a working directory", () => {
    const quiet = discover("src/fixture.ts", `${IMPORTS}const m = /x/.exec(text); const label = "Python"; spawnSync("git", ["status"]); runIsolatedPython(["-c", P], { input: text });`);
    expect(failures(quiet)).toEqual([]);
  });

  it("finds no Python child outside the launcher in first-party code, and every reviewed exception is still made", () => {
    const { code, text } = firstPartyFiles(PROJECT_ROOT);
    expect(code).toContain(LAUNCHER);
    expect(code).toContain("tools/report-pdf-acceptance.mjs");
    expect(text).toContain("tools/report-pdf-inspect.py");
    const all = emptyDiscovery();
    for (const path of code) {
      const found = discover(path, readFileSync(resolve(PROJECT_ROOT, path), "utf8"));
      for (const key of Object.keys(all) as (keyof Discovery)[]) {
        if (key === "launcherCalls") all.launcherCalls += found.launcherCalls;
        else all[key].push(...found[key]);
      }
    }
    const lines = text.flatMap((path) => discoverText(path, readFileSync(resolve(PROJECT_ROOT, path), "utf8")));
    // A census that finds no launcher call or no name has gone blind, not found the tree clean.
    expect(all.launcherCalls).toBeGreaterThanOrEqual(10);
    expect(all.names.length).toBeGreaterThan(0);
    expect(all.refused, "a child_process call that starts Python or a .py script outside src/python-child.ts").toEqual([]);
    expect(all.unreadable).toEqual([]);
    const show = (keys: string[]) => keys.map((key) => key.replace("\0", ": ")).join("\n");
    expect(multisetMismatch(all.names.map(fileOf), REVIEWED_NAMES), `strings naming Python outside src/python-child.ts:\n${show(all.names)}`).toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(all.entryPoints, REVIEWED_ENTRY_POINTS), "children started by a Python entry point").toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(all.unresolved, REVIEWED_UNRESOLVED), "children whose command does not resolve, in a file that names Python").toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(all.helpers, REVIEWED_HELPERS), "call sites of pythonScriptOnPath and isolatedPythonCommand").toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(all.cwd, REVIEWED_CWD), "a Python child given a working directory").toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(lines.map(fileOf), REVIEWED_TEXT), `shell, CI and Python lines that name or start Python:\n${show(lines)}`).toEqual({ unreviewed: [], stale: [] });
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

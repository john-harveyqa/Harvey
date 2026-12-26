// GitLab #2757: which lockfiles under targets/ and the test fixtures Harvey's own tooling installs from. src/review-scope.ts
// rates a change to one of those as it rates the root lockfile (securityInstalledDirectories), from a reviewed list, since
// the directory an install reads is a value the code computes. This file is that list's ratchet: it counts every package
// install call in the tracked tree, file by file, and each count must match a reviewed row that names the directory the
// calls read, or says why they read no tracked lockfile. A new install call, in a new file or beside an old one, fails
// here until its row says what it installs; a row whose calls are gone fails too, and so does an installed directory no
// row names or no tracked lockfile is in.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, posix, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { securityInstalledDirectories } from "./review-scope.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// What counts as an install call (44-R1-1, fail closed): any call or command that starts a package manager, unless what it
// is told to do is written out in full and names no install verb. So a call to npm, pnpm, yarn, bun or corepack counts when
// its argument list holds an install verb ANYWHERE (`["--prefix", dir, "ci"]`), when the list is not a literal list of
// strings (a variable, a spread, a computed element), when it is bare yarn (yarn with no verb installs), and when it has
// no list at all in a child-process call. A package runner (npx, pnpx, bunx, `pnpm dlx`) counts always: it fetches what
// it runs. An argument array whose first element is an install verb counts too, wherever it is built, since the call
// that receives it may name its program by a variable.
// Known limits, each a way an install could go uncounted (44-S1-2, GitLab #2805): a call whose program is itself a
// variable is counted only through an install-verb-first array; a wrapper called with a manager and no argument list
// outside the child-process functions (`run("yarn")`) is not counted; files with no extension are read only when their
// first line is a shell shebang, and `.py`, `.toml` and JSON files other than package.json are not read; and a row holds
// a count per file, so one counted call swapped for another in the same file keeps the count.
const VERBS = ["install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "ci", "clean-install", "ic", "install-clean", "isntall-clean", "it", "install-test", "cit", "clean-install-test", "sit", "install-ci-test", "dlx", "prepare", "up"];
const INSTALL_VERBS = new Set(VERBS);
// In an array built away from its call, `it`, `in`, `prepare` and `up` name a test function, an SQL keyword, a lifecycle
// step and a migration far more often than an install, so there they are left to the forms above.
const ARRAY_VERBS = new Set(VERBS.filter((verb) => !["it", "in", "prepare", "up"].includes(verb)));
const MANAGERS = new Set(["npm", "pnpm", "yarn", "bun", "corepack"]);
const RUNNERS = new Set(["npx", "pnpx", "bunx"]);
const CHILD_CALLS = new Set(["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork", "execa", "execaSync"]);
const CODE_FILE = /\.[cm]?[jt]sx?$/;
// The files a shell runs a command line from: scripts, CI and action YAML, container and make files, and a manifest's scripts.
const COMMAND_FILE = /\.(?:sh|bash|zsh|ya?ml)$|(?:^|\/)(?:Dockerfile[^/]*|Makefile|package\.json)$/;
const SHELL_SHEBANG = /^#!.*\b(?:sh|bash|zsh|dash)\b/;

const calleeName = (expression: ts.Expression): string | undefined => (ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : undefined);

/** Whether a manager's argument list installs: not a literal list of strings, an install verb anywhere, or bare yarn. */
function listInstalls(manager: string, list: ts.Expression | undefined): boolean {
  if (RUNNERS.has(manager)) return true;
  if (list === undefined) return manager === "yarn";
  if (!ts.isArrayLiteralExpression(list) || !list.elements.every((element) => ts.isStringLiteralLike(element))) return true;
  const words = list.elements.map((element) => (element as ts.StringLiteralLike).text);
  return words.some((word) => INSTALL_VERBS.has(word) || RUNNERS.has(word)) || (manager === "yarn" && words.every((word) => word.startsWith("-")));
}

/** How many package-manager installs a shell command line runs (see the rules above). */
function shellInstalls(text: string): number {
  let count = 0;
  for (const segment of text.split(/[;&|\n()`]|\$\(/)) {
    // 44-R2-1: every quote, and a trailing comma, semicolon or parenthesis, so `"setup": "npm ci",` reads `ci`.
    const words = segment.trim().split(/\s+/).map((word) => word.replace(/["'`\\]/g, "").replace(/[,;)]+$/, ""));
    words.forEach((word, i) => {
      if (RUNNERS.has(word)) count++;
      else if (MANAGERS.has(word)) {
        const rest = words.slice(i + 1).filter((w) => w !== "");
        if (rest.some((w) => INSTALL_VERBS.has(w) || RUNNERS.has(w)) || (word === "yarn" && rest.every((w) => w.startsWith("-")))) count++;
      }
    });
  }
  return count;
}

/**
 * The lines of a code file that hold an install call: a call naming a package manager whose argument list installs, an
 * object `{ <any>: "<manager>", args }` whose args install, an argument array whose first element is an install verb
 * (unless a git call's), and a command string that runs an install, passed to a child-process call or in its argument array.
 */
function codeInstallLines(path: string, text: string): number[] {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const lines: number[] = [];
  const judged = new Set<ts.Node>();
  const lineOf = (node: ts.Node): number => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const at = node.arguments.findIndex((arg) => ts.isStringLiteralLike(arg) && (MANAGERS.has(arg.text) || RUNNERS.has(arg.text)));
      if (at >= 0) {
        const manager = (node.arguments[at] as ts.StringLiteralLike).text;
        // A string after the program name is another parameter (a version, a mode, a file name), not an argument list.
        const next = node.arguments[at + 1];
        const list = next === undefined || ts.isStringLiteralLike(next) ? undefined : next;
        if (list) judged.add(list);
        if (list === undefined ? CHILD_CALLS.has(calleeName(node.expression) ?? "") && listInstalls(manager, undefined) : listInstalls(manager, list)) lines.push(lineOf(node));
      }
    }
    if (ts.isObjectLiteralExpression(node)) {
      const values = node.properties.filter(ts.isPropertyAssignment);
      const manager = values.map((p) => p.initializer).find((value): value is ts.StringLiteralLike => ts.isStringLiteralLike(value) && (MANAGERS.has(value.text) || RUNNERS.has(value.text)));
      const args = values.find((p) => (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)) && (p.name.text === "args" || p.name.text === "argv"));
      if (manager && args) {
        judged.add(args.initializer);
        if (listInstalls(manager.text, args.initializer)) lines.push(lineOf(node));
      }
    }
    if (ts.isArrayLiteralExpression(node) && !judged.has(node) && node.elements[0] && ts.isStringLiteralLike(node.elements[0]) && ARRAY_VERBS.has(node.elements[0].text)) {
      const call = ts.isCallExpression(node.parent) ? node.parent : undefined;
      const first = call?.arguments[0];
      const git = call !== undefined && (/^git/i.test(calleeName(call.expression) ?? "") || (first !== undefined && ts.isStringLiteralLike(first) && first.text === "git"));
      if (!git) lines.push(lineOf(node));
    }
    // A program name standing alone is the call's first argument, which the call rule above reads.
    if ((ts.isStringLiteralLike(node) && !MANAGERS.has(node.text) && !RUNNERS.has(node.text)) || ts.isTemplateExpression(node)) {
      const holder = ts.isArrayLiteralExpression(node.parent) ? node.parent.parent : node.parent;
      if (ts.isCallExpression(holder) && CHILD_CALLS.has(calleeName(holder.expression) ?? "")) {
        const count = shellInstalls(ts.isTemplateExpression(node) ? node.getText(file).slice(1, -1) : node.text);
        for (let i = 0; i < count; i++) lines.push(lineOf(node));
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return lines;
}

/** The lines of a command file that run a package manager's install, comment lines left out, once per install. */
const commandInstallLines = (text: string): number[] => text.split("\n").flatMap((line, i) => (/^\s*#/.test(line) ? [] : Array<number>(shellInstalls(line)).fill(i + 1)));

/**
 * 44-R2-1: a manifest's installs are its `scripts` values, read as JSON and matched as command lines, each counted at the
 * line its name is on. A manifest that does not parse, or whose `scripts` is not one object, is read as text instead.
 */
function manifestInstallLines(text: string): number[] {
  let scripts: unknown;
  try {
    scripts = (JSON.parse(text) as { scripts?: unknown }).scripts;
  } catch {
    return commandInstallLines(text);
  }
  if (scripts === undefined) return [];
  if (scripts === null || typeof scripts !== "object" || Array.isArray(scripts)) return commandInstallLines(text);
  const lines = text.split("\n");
  return Object.entries(scripts).flatMap(([name, command]) => {
    const at = lines.findIndex((line) => line.includes(JSON.stringify(name))) + 1;
    return Array<number>(typeof command === "string" ? shellInstalls(command) : 1).fill(at);
  });
}

const trackedFiles = (): string[] => execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);

/** Each tracked first-party file that holds an install call, with how many. targets/ holds scanner inputs and docs/ prose. */
function installCalls(files: readonly string[]): Map<string, number> {
  const found = new Map<string, number>();
  for (const path of files) {
    if (path.startsWith("targets/") || path.startsWith("docs/")) continue;
    const code = CODE_FILE.test(path);
    const bare = !code && !COMMAND_FILE.test(path) && !posix.basename(path).includes(".");
    if (!code && !COMMAND_FILE.test(path) && !bare) continue;
    const text = readFileSync(join(ROOT, path), "utf8");
    if (bare && !SHELL_SHEBANG.test(text.split("\n", 1)[0]!)) continue;
    const count = (code ? codeInstallLines(path, text) : posix.basename(path) === "package.json" ? manifestInstallLines(text) : commandInstallLines(text)).length;
    if (count > 0) found.set(path, count);
  }
  return found;
}

// Why a row's calls read no tracked lockfile.
const ROOT_INSTALL = ".";
// GitLab#2876: workspace roots outside targets/ and the test fixtures, installed where they are. src/review-scope.ts
// rates their pnpm-lock.yaml and package.json by the root's rules already (namedFile matches the file name anywhere
// outside those two), so a row may read one with no INSTALLED_DIRECTORIES entry.
const OWN_WORKSPACES: ReadonlySet<string> = new Set(["epic-builder-web"]);
const RUN_TIME_TARGET = "installs or runs a checkout named at run time (a client's, a corpus target's or a benchmark's), in the client sandbox or a run copy, never a tracked directory of this repository unless an operator names one";
const TEMPORARY = "a test that installs or runs a project it writes into a temporary directory, with no tracked lockfile copied in";
const LOCKFILE_ONLY = "a test that writes a lockfile in a temporary project with `--package-lock-only` or `--lockfile-only`, which fetches and runs no package";
const EXPECTED = "an expected or recorded command, stage name or receipt in a test's assertion or table; it runs nothing";
const NOT_A_MANAGER = "not a package manager's command: a git argument list, an export name or another tool's verb";
const AS_DATA = "names a package manager as data passed to a function that runs nothing";
const HARVEY_CLI = "runs Harvey's own pnpm scripts or CLIs (`pnpm <script>`, `pnpm exec tsx ...`) at the repository root with arguments computed at run time; none is an install verb";

type Row = { calls: number } & ({ reads: string } | { none: string });

// The reviewed table. `reads` names the directory the file's installs read: `.` for the repository root, whose
// pnpm-lock.yaml the root rules rate, or an entry of securityInstalledDirectories.
const REVIEWED: Readonly<Record<string, Row>> = {
  // The CI setup: corepack prepares pnpm, `yarn --version` and `command -v yarn` check the runner's yarn, and the root install.
  ".github/actions/prepare/action.yml": { calls: 4, reads: ROOT_INSTALL },
  ".github/workflows/ci.yml": { calls: 1, none: "`pnpm exec playwright install chromium` downloads Playwright's browser, not a lockfile's packages" },
  // GitLab#2876: the frozen install of epic-builder-web, its own workspace root, in the job that builds it.
  ".github/workflows/epic-builder-web.yml": { calls: 1, reads: "epic-builder-web" },
  // As the action above, per job, and `pnpm exec playwright install chromium`.
  ".gitlab-ci.yml": { calls: 14, reads: ROOT_INSTALL },
  "ci/gitlab/empty-store-install-falsifier.sh": { calls: 1, none: "a grep of an earlier install's log for its phase line; it installs nothing" },
  "epic-builder-web/e2e/negative-controls.mjs": { calls: 1, none: "`pnpm exec vitest run <test>` with the test file in a variable; no install verb" },
  "src/audit-readiness-authority.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-clock.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-containment-flow.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-e2e.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-exec.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-receipts.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-run.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness.test.ts": { calls: 3, none: EXPECTED },
  "src/audit-readiness.ts": { calls: 2, none: `the readiness stage names, and the npm install stage's offline \`npm ci\` argv (GitLab#3155); the install stage ${RUN_TIME_TARGET}` },
  "src/audit-replay.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-runners.ts": { calls: 16, none: HARVEY_CLI },
  "src/cli/breadth-sweep.ts": { calls: 1, none: HARVEY_CLI },
  "src/cli/corpus-drift.ts": { calls: 1, none: HARVEY_CLI },
  "src/cli/corpus-m8.ts": { calls: 1, none: `\`pnpm corpus-drift --target <name> --install\`, which ${RUN_TIME_TARGET}` },
  "src/cli/discover-journeys.test.ts": { calls: 1, none: EXPECTED },
  // `npm ci` there, then `npx stryker run` of what it installed (its environment: GitLab #2803).
  "src/cli/fixture-drift.ts": { calls: 2, reads: "targets/calibration/test-quality" },
  "src/cli/lighthouse-scan.ts": { calls: 1, none: `starts a client's app with its own npm script, which ${RUN_TIME_TARGET}` },
  "src/cli/mutation-scan.test.ts": { calls: 4, none: `${LOCKFILE_ONLY}; \`npm pack\` of a temporary package; and ${NOT_A_MANAGER}` },
  "src/cli/secbench-tree.ts": { calls: 3, none: RUN_TIME_TARGET },
  "src/cli/test-deps.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "src/cli/validate-free-recall.ts": { calls: 2, none: HARVEY_CLI },
  "src/client-app-run.test.ts": { calls: 8, none: TEMPORARY },
  "src/client-install.test.ts": { calls: 8, none: `${TEMPORARY}; and ${NOT_A_MANAGER}` },
  "src/client-sandbox.test.ts": { calls: 6, none: TEMPORARY },
  "src/corpus-cache-preflight.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "src/corpus-dependency-preparation.ts": { calls: 6, none: RUN_TIME_TARGET },
  "src/corpus-drift-m8.process.test.ts": { calls: 1, none: LOCKFILE_ONLY },
  "src/corpus-package-manager.test.ts": { calls: 5, none: TEMPORARY },
  "src/corpus-scanner-cross-process.test.ts": { calls: 7, none: `${LOCKFILE_ONLY}; and \`npm pack\` of a temporary package` },
  "src/dry-run-drift.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "src/effectiveness-route-graph.test.ts": { calls: 1, none: `${TEMPORARY}: \`pnpm --silent\` with a script, \`run\` or \`exec\` its rows name` },
  "src/fix/verify-harness.test.ts": { calls: 1, none: AS_DATA },
  "src/installed-lockfiles.test.ts": { calls: 1, none: "this file's own list of install verbs" },
  "src/journey-discovery.ts": { calls: 1, none: "the package-manager verbs journey discovery skips when it reads a script; it installs nothing" },
  "src/journey-run-admission.test.ts": { calls: 1, none: EXPECTED },
  "src/journey-run-plan.test.ts": { calls: 1, none: EXPECTED },
  "src/journey-run-plan.ts": { calls: 4, none: `the invented default commands (\`npx playwright test\` and the like) a journey task reports and does not run; a run ${RUN_TIME_TARGET}` },
  "src/journey-run.e2e.test.ts": { calls: 1, none: EXPECTED },
  // `npm ci` of a fixture's copied lockfile, then `cypress install`, which fetches the Cypress binary into its cache.
  "src/journey-run.runners.test.ts": { calls: 2, reads: "src/__fixtures__/journey-run/*" },
  "src/launcher-diagnostics.test.ts": { calls: 15, none: `${TEMPORARY}; \`pnpm exec node\` at the repository root; and ${EXPECTED}` },
  "src/package-manager.test.ts": { calls: 15, none: `${EXPECTED}; and ${TEMPORARY}` },
  "src/package-manager.ts": { calls: 6, none: RUN_TIME_TARGET },
  "src/paired-audit-comparison.test.ts": { calls: 1, none: EXPECTED },
  "src/pentest/app-bind.ts": { calls: 2, none: `the start command of a client's app (\`npx next start\`, \`npm run start\`), which ${RUN_TIME_TARGET}` },
  "src/pentest/live-standup.test.ts": { calls: 2, none: EXPECTED },
  "src/pentest/live-standup.ts": { calls: 10, none: `the app's install ${RUN_TIME_TARGET}; the rest ${HARVEY_CLI}` },
  "src/pentest/prisma-standup.test.ts": { calls: 1, none: LOCKFILE_ONLY },
  "src/pentest/prisma-standup.ts": { calls: 2, none: `\`npx --yes prisma\` in a client's run copy, which ${RUN_TIME_TARGET}; and ${HARVEY_CLI}` },
  "src/pentest/prisma-v7-cli.test.ts": { calls: 4, none: TEMPORARY },
  "src/review-scope.ts": { calls: 2, none: "the verify-chain rule's records of a `pnpm <name>` call it reads in a package.json script, one where the word after pnpm is an option and one where it names no script (GitLab #2819); they run and install nothing" },
  "src/sbom.ts": { calls: 1, none: AS_DATA },
  "src/scan/rules/semgrep/headers.yml": { calls: 5, none: "Semgrep rule text that matches package-manager commands in a client's files; nothing runs it" },
  "src/stub-check.test.ts": { calls: 4, none: NOT_A_MANAGER },
  "src/symlinked-modules-guard.test.ts": { calls: 3, none: TEMPORARY },
  "tools/funes-memory.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "tools/sample-app-history.mjs": { calls: 1, none: NOT_A_MANAGER },
  // GitLab #2986: `npm ci --ignore-scripts` of a temporary copy of the sample app, then its build and tests.
  "tools/sample-app-proof.mjs": { calls: 1, reads: "targets/sample-app" },
  "tools/sample-app-proof.test.ts": { calls: 1, none: "the argument list a fake npm is expected to record, in a test that runs the proof against a fixture repository with no real npm and no network" },
  // GitLab #1902: the frozen install of a revision's deploy upload, which holds the root pnpm-lock.yaml.
  "tools/vercel-install-falsifier.sh": { calls: 1, reads: ROOT_INSTALL },
};

/** Every way the tree's install calls and the installed directories differ from the reviewed table. */
function tableProblems(found: ReadonlyMap<string, number>, reviewed: Readonly<Record<string, Row>>, installed: ReadonlyMap<string, string>, lockfileDirs: readonly string[]): string[] {
  const problems: string[] = [];
  for (const [path, calls] of found) {
    const row = reviewed[path];
    if (row === undefined) problems.push(`${path} holds ${calls} install call(s) and no reviewed row: say which directory they install from (src/review-scope.ts INSTALLED_DIRECTORIES when it is under targets/ or a test fixture), or why they install no tracked lockfile`);
    else if (row.calls !== calls) problems.push(`${path} holds ${calls} install call(s) where its reviewed row counts ${row.calls}: review the call that came or went and say what it installs`);
  }
  for (const path of Object.keys(reviewed)) if (!found.has(path)) problems.push(`${path} has a reviewed row and no install call: remove the row`);
  const named = new Set(Object.values(reviewed).flatMap((row) => ("reads" in row ? [row.reads] : [])));
  for (const dir of named) {
    if (OWN_WORKSPACES.has(dir)) {
      if (!lockfileDirs.includes(dir)) problems.push(`a row reads the workspace ${dir}, and the tree holds no lockfile there`);
    } else if (dir !== ROOT_INSTALL && !installed.has(dir)) problems.push(`a row reads ${dir}, which src/review-scope.ts does not list as installed, so a change to its lockfile is rated as a fixture's`);
  }
  for (const dir of installed.keys()) {
    if (!named.has(dir)) problems.push(`src/review-scope.ts lists ${dir} as installed, and no row's install reads it`);
    const pattern = new RegExp(`^${dir.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+")}$`);
    if (!lockfileDirs.some((held) => pattern.test(held))) problems.push(`src/review-scope.ts lists ${dir} as installed, and the tree holds no lockfile there`);
  }
  return problems;
}

// GitLab #2805: an install from a tracked lockfile under targets/ or the test fixtures (a row whose `reads` is an entry of
// securityInstalledDirectories) runs with scripts off and a throwaway HOME. Shown per call, from the source:
//   - the call is handed `<name>.env`, where `<name>` is a constant made by throwawayInstallHome (src/own-install.ts),
//     whose environment turns scripts off and holds a HOME it made; or
//   - the call's argument list holds `--ignore-scripts` as written and the file has a row in HOME_ELSEWHERE, whose marker
//     is the line that gives the call a HOME the file made itself.
// Anything else is a problem: an argument list that is not written out, a command string, an install line in a command
// file. A package runner (`npx`) is not an install from the lockfile and is left to its own row.
const HOME_ELSEWHERE: Readonly<Record<string, { marker: RegExp; why: string }>> = {
  "tools/sample-app-proof.mjs": { marker: /^ {2}const env = proofEnvironment\(work\);$/m, why: "a tool run by plain node, which builds the whole environment of its steps itself: HOME, TMPDIR and npm's cache are the temporary work folder it removes at the end (GitLab #2986)" },
};

/** Each install call of a file that reads a tracked lockfile and is not shown to run with scripts off and a throwaway HOME. */
function unprotectedInstalls(path: string, text: string, elsewhere: Readonly<Record<string, { marker: RegExp; why: string }>> = HOME_ELSEWHERE): string[] {
  const problem = (line: number, what: string): string => `${path}:${line}: ${what}; an install from a tracked lockfile takes its environment from throwawayInstallHome (src/own-install.ts), which turns scripts off and makes a HOME of its own (GitLab #2805)`;
  if (!CODE_FILE.test(path)) return (posix.basename(path) === "package.json" ? manifestInstallLines(text) : commandInstallLines(text)).map((line) => problem(line, "an install in a command file"));
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const lineOf = (node: ts.Node): number => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
  const homes = new Set<string>();
  const problems: string[] = [];
  const collect = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const) !== 0 && node.initializer && ts.isCallExpression(node.initializer) && calleeName(node.initializer.expression) === "throwawayInstallHome") homes.add(node.name.text);
    ts.forEachChild(node, collect);
  };
  collect(file);
  const handsHome = (node: ts.Node): boolean => (ts.isPropertyAccessExpression(node) && node.name.text === "env" && ts.isIdentifier(node.expression) && homes.has(node.expression.text)) || ts.forEachChild(node, handsHome) === true;
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const at = node.arguments.findIndex((arg) => ts.isStringLiteralLike(arg) && MANAGERS.has(arg.text));
      if (at >= 0) {
        const manager = (node.arguments[at] as ts.StringLiteralLike).text;
        const next = node.arguments[at + 1];
        const list = next === undefined || ts.isStringLiteralLike(next) ? undefined : next;
        const installs = list === undefined ? CHILD_CALLS.has(calleeName(node.expression) ?? "") && listInstalls(manager, undefined) : listInstalls(manager, list);
        const flagged = list !== undefined && ts.isArrayLiteralExpression(list) && list.elements.some((element) => ts.isStringLiteralLike(element) && element.text === "--ignore-scripts");
        if (installs && !node.arguments.some(handsHome) && !(flagged && elsewhere[path]?.marker.test(text))) problems.push(problem(lineOf(node), `a ${manager} install whose environment is not a throwawayInstallHome constant's \`.env\``));
      }
    }
    if ((ts.isStringLiteralLike(node) && !MANAGERS.has(node.text) && !RUNNERS.has(node.text)) || ts.isTemplateExpression(node)) {
      const holder = ts.isArrayLiteralExpression(node.parent) ? node.parent.parent : node.parent;
      if (ts.isCallExpression(holder) && CHILD_CALLS.has(calleeName(holder.expression) ?? "") && shellInstalls(ts.isTemplateExpression(node) ? node.getText(file).slice(1, -1) : node.text) > 0) problems.push(problem(lineOf(node), "an install written as a command string"));
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return problems;
}

describe("the lockfiles Harvey's own tooling installs from (GitLab #2757)", () => {
  // 44-R1-1: every form the first review found uncounted is here, so the matcher itself has a failing direction.
  it.each([
    ['execFileSync("npm", ["ci"], { cwd: dir });', 1],
    ['run("npm", ["ci", "--no-audit"], dir);\nconst args = ["install", "--frozen-lockfile"];\nreturn { bin: "yarn", args: ["add", "-D", x] };', 3],
    ['execFileSync("npm", ["--prefix", "src/__fixtures__/zz", "ci"]);', 1],
    ['spawnSync("pnpm", ["--dir", dir, "install"]);', 1],
    ['const args = ["--no-audit", "ci"]; spawnSync("npm", args);', 1],
    ['const verb = "ci"; spawnSync("npm", [verb]);', 1],
    ['ctx.exec("pnpm", argv); run("npm", npmArgs, dir);', 2],
    ['spawnSync("yarn"); spawnSync("yarn", ["--frozen-lockfile"]);', 2],
    ['execFileSync("npx", ["stryker", "run"]); spawnSync("pnpm", ["dlx", "zz"]);', 2],
    ['execSync("cd targets/zz && npm ci");\nspawnSync("sh", ["-c", `pnpm --dir ${dir} install`]);\nexecSync("cd fixtures/zz && yarn");', 3],
    ['spawnSync("pnpm", ["exec", "vitest", "run"]); spawnSync("npm", ["run", "build"]); spawnSync("yarn", ["test"]);', 0],
    ['git(dir, ["add", "-A"]);\nexecFileSync("git", ["add", "."]);\nconst message = "run pnpm install first";\nconst heads = ["it", "test"];', 0],
    ['expect(x).toBe("npm"); inspect(dir, "pnpm", "11.1.3"); which("yarn");', 0],
  ] as const)("counts %s as %i install call(s)", (code, calls) => {
    expect(codeInstallLines("a.ts", code)).toHaveLength(calls);
  });

  it("counts an install in a command file however it is written, and leaves out comments and other commands", () => {
    expect(commandInstallLines("  - pnpm install --frozen-lockfile\n  # pnpm install is the setup step\n  - cd targets/zz && npm ci\n  - echo npm\n  - pnpm verify\n")).toEqual([1, 3]);
    expect(commandInstallLines("npm --prefix dir ci\ncd fixtures/zz && yarn\nnpx zz\ncorepack prepare pnpm@11.1.3 --activate\nyarn test\n")).toEqual([1, 2, 3, 4]);
    // 44-R2-1: a manifest script line whose install verb is the last word, before the closing quote and comma.
    expect(commandInstallLines('    "setup": "npm ci",\n    "prep": "cd x && npm install",\n    "mid": "npm ci --no-audit",\n    "build": "npm run build",\n')).toEqual([1, 2, 3]);
  });

  it("counts a manifest's scripts read as JSON, the install verb in the middle or at the end, and reads one that does not parse as text", () => {
    const manifest = JSON.stringify({ name: "zz", scripts: { setup: "npm ci", prep: "cd x && npm install", mid: "npm ci --no-audit", build: "npm run build", lone: "yarn" } }, null, 2);
    expect(manifestInstallLines(manifest)).toEqual([4, 5, 6, 8]);
    expect(manifestInstallLines(JSON.stringify({ name: "zz", scripts: { build: "tsc" } }))).toEqual([]);
    expect(manifestInstallLines('{ "scripts": { "setup": "npm ci", }\n')).toEqual([1]);
  });

  it("reports a new install call, a changed count, a stale row and an installed directory no row or lockfile backs", () => {
    const installed = new Map([["targets/zz", "x"], ["src/__fixtures__/zz/*", "y"]]);
    const reviewed: Record<string, Row> = { "src/a.ts": { calls: 1, reads: "targets/zz" }, "src/b.ts": { calls: 2, none: TEMPORARY }, "src/gone.ts": { calls: 1, reads: "src/__fixtures__/zz/*" } };
    expect(tableProblems(new Map([["src/a.ts", 1], ["src/b.ts", 2]]), reviewed, installed, ["targets/zz", "src/__fixtures__/zz/one"])).toEqual([
      "src/gone.ts has a reviewed row and no install call: remove the row",
    ]);
    const problems = tableProblems(new Map([["src/a.ts", 1], ["src/b.ts", 3], ["src/new.ts", 1]]), { ...reviewed, "src/c.ts": { calls: 1, reads: "targets/other" } }, installed, ["targets/zz"]);
    expect(problems).toEqual(expect.arrayContaining([
      expect.stringMatching(/^src\/new\.ts holds 1 install call\(s\) and no reviewed row/),
      expect.stringMatching(/^src\/b\.ts holds 3 install call\(s\) where its reviewed row counts 2/),
      expect.stringMatching(/^src\/c\.ts has a reviewed row and no install call/),
      expect.stringMatching(/^a row reads targets\/other, which src\/review-scope\.ts does not list as installed/),
      "src/review-scope.ts lists src/__fixtures__/zz/* as installed, and the tree holds no lockfile there",
    ]));
  });

  it("lets a row read epic-builder-web, a workspace the root rules rate, only while its lockfile is there, and no other unlisted directory (GitLab#2876)", () => {
    const own: Record<string, Row> = { "ci.yml": { calls: 1, reads: "epic-builder-web" } };
    expect(tableProblems(new Map([["ci.yml", 1]]), own, new Map(), ["epic-builder-web"])).toEqual([]);
    expect(tableProblems(new Map([["ci.yml", 1]]), own, new Map(), [])).toEqual(["a row reads the workspace epic-builder-web, and the tree holds no lockfile there"]);
    expect(tableProblems(new Map([["ci.yml", 1]]), { "ci.yml": { calls: 1, reads: "site" } }, new Map(), ["site"])).toEqual([expect.stringMatching(/^a row reads site, which src\/review-scope\.ts does not list as installed/)]);
  });

  // GitLab #2805, criterion 3: each shape that leaves a protection out fails, and each protected shape passes.
  it.each([
    ['const install = throwawayInstallHome();\ntry { execFileSync("npm", ["ci"], { cwd: dir, env: install.env }); } finally { install.remove(); }', 0],
    ['const home = throwawayInstallHome({ cache });\nrun("npm", ["ci", "--ignore-scripts"], dir, home.env);', 0],
    ['spawnSync("npm", ["run", "build"], { cwd: dir }); execFileSync("npx", ["stryker", "run"], { cwd: dir });', 0],
    ['execFileSync("npm", ["ci"], { cwd: dir, env: { PATH: process.env.PATH, HOME: process.env.HOME } });', 1],
    ['execFileSync("npm", ["ci", "--ignore-scripts"], { cwd: dir, env: { PATH: process.env.PATH, HOME: process.env.HOME } });', 1],
    ['run("npm", ["ci", "--no-audit", "--no-fund"], dir);', 1],
    ['const install = throwawayInstallHome();\nexecFileSync("npm", ["ci"], { cwd: dir, env: process.env });', 1],
    ['let install = other();\nexecFileSync("npm", ["ci"], { cwd: dir, env: install.env });', 1],
    ['const install = { env: process.env };\nexecFileSync("npm", ["ci"], { cwd: dir, env: install.env });', 1],
    ['const install = throwawayInstallHome();\nexecFileSync("pnpm", args, { env: install.env }); spawnSync("yarn"); execSync("cd fixtures/zz && npm ci");', 2],
  ] as const)("finds in %s %i install(s) without scripts off and a throwaway HOME (GitLab #2805)", (code, count) => {
    expect(unprotectedInstalls("src/a.ts", code)).toHaveLength(count);
  });

  it("takes a written-out --ignore-scripts only with a reviewed row whose marker is in the file, and no install line of a command file (GitLab #2805)", () => {
    const proof = '  const env = proofEnvironment(work);\nstep("install", "npm", ["ci", "--ignore-scripts"]);';
    const row = { "tools/zz.mjs": { marker: /^ {2}const env = proofEnvironment\(work\);$/m, why: "x" } };
    expect(unprotectedInstalls("tools/zz.mjs", proof, row)).toEqual([]);
    expect(unprotectedInstalls("tools/zz.mjs", proof, {})).toHaveLength(1);
    expect(unprotectedInstalls("tools/zz.mjs", proof.replace("proofEnvironment(work)", "process.env"), row)).toHaveLength(1);
    expect(unprotectedInstalls("tools/zz.mjs", proof.replace(', "--ignore-scripts"', ""), row)).toHaveLength(1);
    expect(unprotectedInstalls("ci/zz.sh", "cd src/__fixtures__/zz && npm ci --ignore-scripts\n")).toEqual([expect.stringMatching(/^ci\/zz\.sh:1: an install in a command file/)]);
  });

  it("runs every install from a tracked lockfile under targets/ or the fixtures with scripts off and a throwaway HOME (GitLab #2805)", () => {
    const installed = securityInstalledDirectories();
    const readers = Object.entries(REVIEWED).filter(([, row]) => "reads" in row && installed.has(row.reads)).map(([path]) => path);
    expect(readers.sort()).toEqual(["src/cli/fixture-drift.ts", "src/journey-run.runners.test.ts", "tools/sample-app-proof.mjs"]);
    expect(readers.flatMap((path) => unprotectedInstalls(path, readFileSync(join(ROOT, path), "utf8")))).toEqual([]);
    for (const path of Object.keys(HOME_ELSEWHERE)) expect(readers, `${path} has a HOME_ELSEWHERE row and reads no installed directory`).toContain(path);
  });

  it("accounts for every install call in the tree, and every installed directory src/review-scope.ts lists", () => {
    const files = trackedFiles();
    const lockfileDirs = files.filter((path) => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/.test(path)).map((path) => posix.dirname(path));
    expect(tableProblems(installCalls(files), REVIEWED, securityInstalledDirectories(), lockfileDirs)).toEqual([]);
  });
});

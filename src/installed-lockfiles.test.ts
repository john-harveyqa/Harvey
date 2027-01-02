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
const VERBS = ["install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "ci", "clean-install", "ic", "install-clean", "isntall-clean", "it", "install-test", "cit", "clean-install-test", "sit", "install-ci-test", "dlx", "prepare", "up", "rebuild", "rb"];
// `rebuild` and `rb` (395-S2-4): they run the install scripts of every installed package.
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
  // GitLab#3814: the manager name handed to describePreparationStages, which only formats a stage for a row's text.
  "src/cli/corpus-m8.test.ts": { calls: 1, none: AS_DATA },
  "src/cli/corpus-m8.ts": { calls: 1, none: `\`pnpm corpus-drift --target <name> --install\`, which ${RUN_TIME_TARGET}` },
  "src/cli/discover-journeys.test.ts": { calls: 1, none: EXPECTED },
  // `npm ci` there, then `npx stryker run` of what it installed (its environment: GitLab #2803).
  "src/cli/fixture-drift.ts": { calls: 2, reads: "targets/calibration/test-quality" },
  "src/cli/lighthouse-scan.ts": { calls: 1, none: `starts a client's app with its own npm script, which ${RUN_TIME_TARGET}` },
  "src/cli/mutation-scan.test.ts": { calls: 4, none: `${LOCKFILE_ONLY}; \`npm pack\` of a temporary package; and ${NOT_A_MANAGER}` },
  "src/cli/secbench-tree.ts": { calls: 3, none: RUN_TIME_TARGET },
  "src/cli/test-deps.test.ts": { calls: 2, none: NOT_A_MANAGER },
  "src/cli/validate-free-recall.ts": { calls: 2, none: HARVEY_CLI },
  "src/client-app-run.test.ts": { calls: 8, none: TEMPORARY },
  "src/child-deadline.test.ts": { calls: 1, none: AS_DATA },
  "src/client-install.test.ts": { calls: 8, none: `${TEMPORARY}; and ${NOT_A_MANAGER}` },
  "src/client-run-sync.test.ts": { calls: 1, none: TEMPORARY },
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
  // GitLab #3500: the workflows the outsider-chain check is tested on, one `npm ci` each.
  ...Object.fromEntries([
    "comment-positive", "comment-twin-members-only", "job-narrows-token", "job-widens-token", "no-permissions-block", "target-git-fetch",
    "target-positive", "target-secrets-read-only", "target-twin-no-head-checkout", "target-twin-no-opt-in", "target-twin-pull-request", "target-twin-read-only-token",
  ].map((name) => [`src/scan/__fixtures__/gha-outsider-chain/${name}.yml`, { calls: 1, none: "workflow text the check reads as data; GitHub runs no workflow from this folder" }])),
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
// securityInstalledDirectories) runs with scripts off and a throwaway HOME. Shown per call, from the source. Each rule
// names what is taken and reports everything else (395-S1-1, and 395-R2-1, 395-S2-2, 395-S2-3: a list of refused
// spellings is always one spelling short):
//   - the program is `npm` and its argument list is written out string by string: `ci`, then only words of
//     INSTALL_WORDS. Any other word is reported, so a value after a flag, a shortened flag, a settings file, a prefix
//     and a package or folder to install are all reported without being named here.
//   - the environment: the call's one options object holds `env: <name>.env` and otherwise only named or shorthand
//     properties, or the call is the file's reviewed wrapper (ENV_LAST_WRAPPERS) and `<name>.env` is its last
//     argument; `<name>` is a constant made by throwawayInstallHome, imported from src/own-install.ts, in a block
//     around the call. Or the argument list holds `--ignore-scripts` and the file has a row in HOME_ELSEWHERE, whose
//     marker is the line that gives the call a HOME the file made itself.
//   - the constant: every use of its name in the file is its declaration, `<name>.env` in the place above of an
//     install that is taken, or `<name>.remove()`. Any other use is reported: a cast, an alias, a change to the
//     environment by any means, a second binding of the name (a parameter, an inner constant, a destructuring).
//   - every install the count above takes in the file (codeInstallLines) is judged, and one that no rule here reads is
//     reported (395-R1-1): an object that names a manager with its arguments, an argument list that starts with an
//     install verb for a program not read here unless NAMED_STEPS holds the call, a command string.
//   - a package runner (`npx`) whose words are written out and name no package manager is not an install from the
//     lockfile and is left to its own row; `npx npm ci` and `npx npm@10 ci` are reported.
// An install line in a command file is reported. Not read (GitLab #3770): what a wrapper does with the environment
// it is handed.
type ElsewhereRows = Readonly<Record<string, { marker: RegExp; why: string }>>;
const HOME_ELSEWHERE: ElsewhereRows = {
  "tools/sample-app-proof.mjs": { marker: /^ {2}const env = proofEnvironment\(work\);$/m, why: "a tool run by plain node, which builds the whole environment of its steps itself: HOME, TMPDIR and npm's cache are the temporary work folder it removes at the end (GitLab #2986)" },
};
// A wrapper that hands its last argument to the child as its whole environment, by file.
const ENV_LAST_WRAPPERS: Readonly<Record<string, string>> = { "src/journey-run.runners.test.ts": "run" };
// A call that is no install from the lockfile and whose argument list starts with an install verb, by its text.
const NAMED_STEPS: Readonly<Record<string, readonly string[]>> = {
  // Cypress's own CLI fetching the Cypress binary; the reason it keeps the real HOME is at the call.
  "src/journey-run.runners.test.ts": ['run(join(target, "node_modules", ".bin", "cypress"), ["install"], target)'],
};
// The words an install from a tracked lockfile may hold after `ci`: what the three installs use.
const INSTALL_WORDS = new Set(["--ignore-scripts", "--no-audit", "--no-fund"]);
// A package manager or runner named anywhere in a word: alone, with a version (`npm@10`), as an option's value
// (`--package=npm`) or inside a command (`npm ci`).
const MANAGER_WORD = new RegExp(`(?:^|[^A-Za-z0-9-])(?:${[...MANAGERS, ...RUNNERS].join("|")})(?:$|[^A-Za-z0-9-])`);

interface ProtectionTables { elsewhere?: ElsewhereRows; wrappers?: Readonly<Record<string, string>>; steps?: Readonly<Record<string, readonly string[]>> }

/** Each install call of a file that reads a tracked lockfile and is not shown to run with scripts off and a throwaway HOME. */
function unprotectedInstalls(path: string, text: string, tables: ProtectionTables = {}): string[] {
  const { elsewhere = HOME_ELSEWHERE, wrappers = ENV_LAST_WRAPPERS, steps = NAMED_STEPS } = tables;
  const problem = (line: number, what: string): string => `${path}:${line}: ${what}; an install from a tracked lockfile takes its whole environment from throwawayInstallHome (src/own-install.ts), which turns scripts off and makes a HOME of its own (GitLab #2805)`;
  if (!CODE_FILE.test(path)) return (posix.basename(path) === "package.json" ? manifestInstallLines(text) : commandInstallLines(text)).map((line) => problem(line, "an install in a command file"));
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const lineOf = (node: ts.Node): number => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
  // The helper is the imported one: a module that declares the name itself is not read as using it.
  let imported = false;
  let declared = false;
  // Each helper constant: its name, the identifier that declares it and the block it is declared in.
  const homes: { name: string; declaration: ts.Identifier; block: ts.Node }[] = [];
  const collect = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier) && /(?:^|\/)own-install\.js$/.test(node.moduleSpecifier.text) && node.importClause?.namedBindings && ts.isNamedImports(node.importClause.namedBindings)) imported ||= node.importClause.namedBindings.elements.some((element) => element.name.text === "throwawayInstallHome" && element.propertyName === undefined);
    if ((ts.isFunctionDeclaration(node) || ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === "throwawayInstallHome") declared = true;
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.type === undefined && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const) !== 0 && ts.isVariableStatement(node.parent.parent) && node.initializer && ts.isCallExpression(node.initializer) && ts.isIdentifier(node.initializer.expression) && node.initializer.expression.text === "throwawayInstallHome") homes.push({ name: node.name.text, declaration: node.name, block: node.parent.parent.parent });
    ts.forEachChild(node, collect);
  };
  collect(file);
  const helper = imported && !declared;
  // `<name>.env` and nothing else, `<name>` one of the constants above declared in a block around `from`.
  const isHomeEnv = (node: ts.Node, from: ts.Node): node is ts.PropertyAccessExpression & { expression: ts.Identifier } =>
    helper && ts.isPropertyAccessExpression(node) && node.questionDotToken === undefined && node.name.text === "env" && ts.isIdentifier(node.expression) && homes.some((home) => home.name === (node.expression as ts.Identifier).text && ts.findAncestor(from, (a) => a === home.block) !== undefined);
  // The identifier of the protected environment a call is handed in the one place taken, or undefined.
  const handed = (call: ts.CallExpression): ts.Identifier | undefined => {
    const options = call.arguments.filter((arg) => ts.isObjectLiteralExpression(arg));
    const last = call.arguments[call.arguments.length - 1];
    if (options.length === 0) return last !== undefined && ts.isIdentifier(call.expression) && wrappers[path] === call.expression.text && isHomeEnv(last, call) ? last.expression : undefined;
    const object = options[0] as ts.ObjectLiteralExpression;
    if (options.length !== 1 || object !== last) return undefined;
    const named = (p: ts.ObjectLiteralElementLike): string | undefined => ((ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)) ? p.name.text : undefined);
    if (object.properties.some((p) => named(p) === undefined)) return undefined;
    const envs = object.properties.filter((p) => named(p) === "env");
    const env = envs[0];
    return envs.length === 1 && env !== undefined && ts.isPropertyAssignment(env) && isHomeEnv(env.initializer, call) ? env.initializer.expression : undefined;
  };
  const problems: string[] = [];
  // 395-R1-1: the line of every install judged here, shown protected, exempt by a rule above or reported.
  const judged: number[] = [];
  const report = (node: ts.Node, what: string): void => {
    judged.push(lineOf(node));
    problems.push(problem(lineOf(node), what));
  };
  // The uses of a helper constant's name that are taken: its declarations, and the environment of a taken install.
  const taken = new Set<ts.Node>(homes.map((home) => home.declaration));
  const words = (list: ts.Expression | undefined): string[] | undefined => (list !== undefined && ts.isArrayLiteralExpression(list) && list.elements.every((element) => ts.isStringLiteralLike(element)) ? list.elements.map((element) => (element as ts.StringLiteralLike).text) : undefined);
  // A runner is exempt only with its words written out and no package manager among them.
  const runnerExempt = (list: ts.Expression | undefined): boolean => words(list)?.every((word) => !MANAGER_WORD.test(word)) ?? false;
  const read = new Set<ts.Node>();
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const at = node.arguments.findIndex((arg) => ts.isStringLiteralLike(arg) && (MANAGERS.has(arg.text) || RUNNERS.has(arg.text)));
      if (at >= 0) {
        const manager = (node.arguments[at] as ts.StringLiteralLike).text;
        const next = node.arguments[at + 1];
        const list = next === undefined || ts.isStringLiteralLike(next) ? undefined : next;
        if (list) read.add(list);
        const installs = list === undefined ? CHILD_CALLS.has(calleeName(node.expression) ?? "") && listInstalls(manager, undefined) : listInstalls(manager, list);
        if (installs && RUNNERS.has(manager)) {
          if (runnerExempt(list)) judged.push(lineOf(node));
          else report(node, `a ${manager} call that names a package manager, or whose words are not written out`);
        } else if (installs) {
          const args = words(list);
          const other = args?.find((word, i) => (i === 0 ? word !== "ci" : !INSTALL_WORDS.has(word)));
          const env = handed(node);
          if (manager !== "npm") report(node, `a ${manager} install: only \`npm\` is taken`);
          else if (args === undefined || args.length === 0) report(node, "an npm install whose argument list is not written out string by string");
          else if (other !== undefined) report(node, `an npm install whose argument list holds \`${other}\`: only \`ci\` and then ${[...INSTALL_WORDS].join(", ")} are taken`);
          else if (env !== undefined && at === 0) {
            taken.add(env);
            judged.push(lineOf(node));
          } else if (args.includes("--ignore-scripts") && elsewhere[path]?.marker.test(text)) judged.push(lineOf(node));
          else report(node, "an npm install whose environment is not exactly a throwawayInstallHome constant's `.env`");
        }
      }
    }
    if (ts.isObjectLiteralExpression(node)) {
      const values = node.properties.filter(ts.isPropertyAssignment);
      const manager = values.map((p) => p.initializer).find((value): value is ts.StringLiteralLike => ts.isStringLiteralLike(value) && (MANAGERS.has(value.text) || RUNNERS.has(value.text)));
      const args = values.find((p) => (ts.isIdentifier(p.name) || ts.isStringLiteralLike(p.name)) && (p.name.text === "args" || p.name.text === "argv"));
      if (manager && args) {
        read.add(args.initializer);
        if (RUNNERS.has(manager.text) && runnerExempt(args.initializer)) judged.push(lineOf(node));
        else if (listInstalls(manager.text, args.initializer)) report(node, `a ${manager.text} install written as an object, whose environment is not read here`);
      }
    }
    if (ts.isArrayLiteralExpression(node) && !read.has(node) && node.elements[0] && ts.isStringLiteralLike(node.elements[0]) && ARRAY_VERBS.has(node.elements[0].text)) {
      const call = ts.isCallExpression(node.parent) ? node.parent : undefined;
      const first = call?.arguments[0];
      const git = call !== undefined && (/^git/i.test(calleeName(call.expression) ?? "") || (first !== undefined && ts.isStringLiteralLike(first) && first.text === "git"));
      if (!git && call !== undefined && (steps[path] ?? []).includes(call.getText(file))) judged.push(lineOf(node));
      else if (!git) report(node, "an argument list that starts with an install verb, for a program this check does not read");
    }
    if ((ts.isStringLiteralLike(node) && !MANAGERS.has(node.text) && !RUNNERS.has(node.text)) || ts.isTemplateExpression(node)) {
      const holder = ts.isArrayLiteralExpression(node.parent) ? node.parent.parent : node.parent;
      const count = ts.isCallExpression(holder) && CHILD_CALLS.has(calleeName(holder.expression) ?? "") ? shellInstalls(ts.isTemplateExpression(node) ? node.getText(file).slice(1, -1) : node.text) : 0;
      if (count > 0) problems.push(problem(lineOf(node), "an install written as a command string"));
      for (let i = 0; i < count; i++) judged.push(lineOf(node));
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  // 395-S2-3: every other use of a helper constant's name, as a value or as a second binding.
  const names = new Set(homes.map((home) => home.name));
  const uses = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && names.has(node.text) && !taken.has(node)) {
      const parent = node.parent;
      // A property read off something else (`x.install`) and a key (`{ install: 1 }`, a type's member) are no use of the constant.
      const key = ((ts.isPropertyAccessExpression(parent) || ts.isQualifiedName(parent)) && (ts.isPropertyAccessExpression(parent) ? parent.name : parent.right) === node) || ((ts.isPropertyAssignment(parent) || ts.isPropertySignature(parent) || ts.isMethodDeclaration(parent) || ts.isMethodSignature(parent) || ts.isPropertyDeclaration(parent)) && parent.name === node);
      const removal = ts.isPropertyAccessExpression(parent) && parent.expression === node && parent.questionDotToken === undefined && parent.name.text === "remove" && ts.isCallExpression(parent.parent) && parent.parent.expression === parent && parent.parent.arguments.length === 0;
      if (!key && !removal) problems.push(problem(lineOf(node), `a use of \`${node.text}\`, the name of a throwawayInstallHome constant, that is not its declaration, its \`.env\` handed to an install or its \`.remove()\``));
    }
    ts.forEachChild(node, uses);
  };
  if (names.size > 0) uses(file);
  // Fail closed: an install the count above takes (codeInstallLines) and no rule here judged is a problem by itself.
  const left = [...judged];
  for (const line of codeInstallLines(path, text)) {
    const at = left.indexOf(line);
    if (at >= 0) left.splice(at, 1);
    else problems.push(problem(line, "an install the count takes and this check does not read"));
  }
  return problems;
}

// 395-S1-2: with scripts off npm still runs `prepare` for a git, linked-folder or workspace package, and reads a git
// dependency's own settings file. So every package a lockfile of an installed directory resolves is a registry tarball
// fetched over https and pinned by an integrity value, under node_modules. A workspace member is locked as a link and as
// an entry outside node_modules, and both are refused. A root may declare workspaces and lock no member (two journey
// fixtures do): `npm ci` 10.9.9 then installs none, and stops before any script where a member folder is present
// (measured with a made-up member whose `prepare` writes a file: exit non-zero, no file).
// 395-S2-1: an entry with `hasShrinkwrap`, whatever its value, is refused: for such a package npm installs what the
// shrinkwrap file inside its tarball names, from any source, and the lockfile does not list those packages.
function lockfileSourceProblems(path: string, text: string): string[] {
  let lock: { packages?: Record<string, { resolved?: unknown; integrity?: unknown; link?: unknown }> };
  try {
    lock = JSON.parse(text) as typeof lock;
  } catch {
    return [`${path}: does not parse`];
  }
  if (lock.packages === undefined || lock.packages === null || typeof lock.packages !== "object") return [`${path}: holds no \`packages\` (a lockfile of version 2 or 3 is expected)`];
  const problems: string[] = [];
  for (const [key, entry] of Object.entries(lock.packages)) {
    const at = `${path}: packages[${JSON.stringify(key)}]`;
    if (key === "") continue;
    if (!/^node_modules\/(?:.*\/node_modules\/)?(?:@[^/]+\/)?[^/@][^/]*$/.test(key)) problems.push(`${at} is not under node_modules: a workspace or folder package`);
    if (entry.link !== undefined) problems.push(`${at} is a link`);
    if ("hasShrinkwrap" in entry) problems.push(`${at} has hasShrinkwrap: npm installs what the shrinkwrap inside the tarball names, from any source`);
    if (typeof entry.resolved !== "string" || !/^https:\/\/registry\.npmjs\.org\/[^?#]+\.tgz$/.test(entry.resolved)) problems.push(`${at} does not resolve to a registry tarball over https`);
    if (typeof entry.integrity !== "string" || !/^sha512-[A-Za-z0-9+/]{86}==$/.test(entry.integrity)) problems.push(`${at} has no sha512 integrity value`);
  }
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
  const IMPORT = 'import { throwawayInstallHome } from "./own-install.js";\n';
  const HOME = `${IMPORT}function go(dir: string) {\n  const install = throwawayInstallHome();\n`;
  const CALL = '  execFileSync("npm", ["ci"], { cwd: dir, env: install.env });\n}';
  it.each([
    [`${HOME}  try { execFileSync("npm", ["ci"], { cwd: dir, env: install.env }); } finally { install.remove(); }\n}`, 0],
    [`${HOME}  run("npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], dir, install.env);\n}`, 0],
    [`${HOME}  const cwd = dir;\n  execFileSync("npm", ["ci"], { cwd, "stdio": "inherit", env: install.env });\n}`, 0],
    [`${HOME}  spawnSync("npm", ["run", "build"], { cwd: dir }); execFileSync("npx", ["stryker", "run"], { cwd: dir });\n}`, 0],
    [`${HOME}  git(dir, ["add", "-A"]); run(join(target, "node_modules", ".bin", "cypress"), ["install"], target);\n}`, 0],
    [`${HOME}  const other = { install: 1 }; other.install; x.install.env;\n${CALL}`, 0],
    ['execFileSync("npm", ["ci"], { cwd: dir, env: { PATH: process.env.PATH, HOME: process.env.HOME } });', 1],
    ['execFileSync("npm", ["ci", "--ignore-scripts"], { cwd: dir, env: { PATH: process.env.PATH, HOME: process.env.HOME } });', 1],
    ['run("npm", ["ci", "--no-audit", "--no-fund"], dir);', 1],
    // 395-S1-1: the protected environment named, and then widened, replaced or chosen. The second problem of a
    // row is the use of the constant outside the one place it is taken.
    [`${HOME}  execFileSync("npm", ["ci"], { cwd: dir, env: process.env });\n}`, 1],
    [`${HOME}  execFileSync("npm", ["ci"], { cwd: dir, env: { ...install.env, ...process.env } });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { cwd: dir, env: { ...install.env, HOME: process.env.HOME } });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { cwd: dir, env: { ...install.env, npm_config_ignore_scripts: "false" } });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { cwd: dir, env: real ? process.env : install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install.env, ...options });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install.env }, { env: process.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install.env, ["env"]: process.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install.env, env: process.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install.env as NodeJS.ProcessEnv });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install?.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci"], { env: install.env }, callback);\n}`, 2],
    [`${HOME}  run("npm", ["ci"], dir, { ...install.env });\n}`, 2],
    [`${HOME}  run("npm", ["ci"], install.env, dir);\n}`, 2],
    [`${HOME}  other("npm", ["ci"], dir, install.env);\n}`, 2],
    [`${HOME}  run("npx", ["stryker", "run"], dir, install.env);\n}`, 1],
    // 395-S2-2: the argument list is `ci` and then only the three words; any other word is one problem, and the
    // constant's use in a call that is not taken is the second.
    [`${HOME}  execFileSync("npm", ["ci", "--ignore-scripts", "false"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--ignore-scripts", "--ignore-scripts", "false"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--ignore-scripts=false"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--ignore-s=false"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--no-ignore-scripts"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--no-ignore-s"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--userconfig", rc], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--userconfig=/x/.npmrc"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "--userc=/x/.npmrc"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["--prefix", "targets/zz", "ci"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["install", "../folder"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["install"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", "left-pad"], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", ["ci", ...extra], { cwd: dir, env: install.env });\n}`, 2],
    [`${HOME}  execFileSync("npm", [], { cwd: dir, env: install.env }); execFileSync("npm", args, { env: install.env });\n}`, 3],
    [`${HOME}  execFileSync("pnpm", ["install"], { env: install.env }); spawnSync("yarn"); execSync("cd fixtures/zz && npm ci");\n}`, 4],
    [`${HOME}  execFileSync("env", "npm", ["ci"], { env: install.env });\n}`, 2],
    // 395-S2-3: every use of the constant's name that is not its declaration, its environment in a taken install
    // or its removal is one problem, beside a taken install.
    [`${HOME}  install.env.HOME = process.env.HOME!;\n${CALL}`, 1],
    [`${HOME}  install.env["npm_config_ignore_scripts"] = "false" as never;\n${CALL}`, 1],
    [`${HOME}  (install.env as NodeJS.ProcessEnv).npm_config_ignore_scripts = "false";\n${CALL}`, 1],
    [`${HOME}  (install.env as { HOME: string }).HOME = home;\n${CALL}`, 1],
    [`${HOME}  install!.env.HOME = home;\n${CALL}`, 1],
    [`${HOME}  install["env"].HOME = home;\n${CALL}`, 1],
    [`${HOME}  Object.assign(install.env, process.env);\n${CALL}`, 1],
    [`${HOME}  Object.assign(install, { env: process.env });\n${CALL}`, 1],
    [`${HOME}  Object.assign(install.env as object, process.env);\n${CALL}`, 1],
    [`${HOME}  Object.defineProperty(install.env, "HOME", { value: home });\n${CALL}`, 1],
    [`${HOME}  Reflect.set(install.env, "HOME", home);\n${CALL}`, 1],
    [`${HOME}  delete (install.env as { HOME?: string }).HOME;\n${CALL}`, 1],
    [`${HOME}  delete install.env.HOME;\n${CALL}`, 1],
    [`${HOME}  const env = install.env;\n  env.HOME = home;\n${CALL}`, 1],
    [`${HOME}  const alias = install;\n${CALL}`, 1],
    [`${HOME}  widen(install.env);\n${CALL}`, 1],
    [`${HOME}  widen(install);\n${CALL}`, 1],
    [`${HOME}  ({ env: install.env.HOME } = process.env as never);\n${CALL}`, 1],
    [`${HOME}  const { env } = install;\n${CALL}`, 1],
    [`${HOME}  install.remove(true); install?.remove(); install.remove;\n${CALL}`, 3],
    // A second binding of the name: the inner one is reported, and so is each use that is not in a taken place.
    [`${HOME}  {\n    const install = { env: process.env };\n    execFileSync("npm", ["ci"], { cwd: dir, env: install.env });\n  }\n}`, 1],
    [`${HOME}  items.forEach((install) => {\n    execFileSync("npm", ["ci"], { cwd: dir, env: install.env });\n  });\n}`, 1],
    [`${HOME}  for (const { install } of list) execFileSync("npm", ["ci"], { cwd: dir, env: install.env });\n}`, 1],
    [`${HOME}  function inner(install: { env: NodeJS.ProcessEnv }) {\n    execFileSync("npm", ["ci"], { env: install.env });\n  }\n}`, 1],
    [`${IMPORT}function go(dir: string) {\n  const install: { env: NodeJS.ProcessEnv } = throwawayInstallHome();\n${CALL}`, 1],
    // The constant is not the helper's, or not in reach of the call.
    ['let install = other();\nexecFileSync("npm", ["ci"], { cwd: dir, env: install.env });', 1],
    ['const install = { env: process.env };\nexecFileSync("npm", ["ci"], { cwd: dir, env: install.env });', 1],
    ['const install = throwawayInstallHome();\nexecFileSync("npm", ["ci"], { cwd: dir, env: install.env });', 2],
    ['const throwawayInstallHome = () => ({ env: process.env });\nconst install = throwawayInstallHome();\nexecFileSync("npm", ["ci"], { env: install.env });', 2],
    [`${IMPORT}function throwawayInstallHome() { return { env: process.env }; }\nconst install = throwawayInstallHome();\nexecFileSync("npm", ["ci"], { env: install.env });`, 2],
    [`${IMPORT}function a() { const install = throwawayInstallHome(); return install; }\nfunction b(install: { env: NodeJS.ProcessEnv }) { execFileSync("npm", ["ci"], { env: install.env }); }`, 4],
    // 395-S2-4: `npm rebuild` runs the install scripts of what is installed, so it counts as an install.
    [`${HOME}  try { execFileSync("npm", ["ci"], { cwd: dir, env: install.env }); } finally { install.remove(); }\n  execFileSync("npm", ["rebuild"], { cwd: dir });\n}`, 1],
    ['spawnSync("npm", ["rb", "esbuild"]); spawnSync(program, ["rebuild"]);', 2],
    // 395-R2-1: a runner is exempt only with its words written out and no package manager among them.
    ['execFileSync("npx", ["npm", "ci"], { cwd: dir });', 1],
    ['execFileSync("npx", ["npm@10", "ci"], { cwd: dir });', 1],
    ['execFileSync("npx", ["--yes", "pnpm@9.1.0", "install"], { cwd: dir });', 1],
    ['execFileSync("npx", ["npx", "npm", "ci"]); execFileSync("npx", args);', 2],
    ['const step = { command: "npx", args: ["npm", "ci"] };', 1],
    ['execFileSync("npx", ["--package=npm@10", "-c", "npm ci"]);', 2],
    ['execFileSync("npx", ["-p", "pnpm", "-c", "install-it"]); execFileSync("npx", ["-c", "yarn install"]);', 3],
    ['execFileSync("npx", ["npm-run-all", "build"]); execFileSync("npx", ["@stryker-mutator/core", "run"]);', 0],
    // Forms the count takes and that name no manager call: an object, a program in a variable, a program by its path.
    ['const step = { command: "npm", args: ["ci"], env: process.env };', 1],
    ['const args = ["ci", "--no-audit"]; spawnSync(program, args, { env: process.env });', 1],
    ['execFileSync("/usr/local/bin/npm", ["ci"], { cwd: dir });', 1],
    [`${HOME}  run(join(target, "node_modules", ".bin", "cypress"), ["install", "--force"], target);\n}`, 1],
    ['const step = { program: "pnpm", argv: ["install", "--frozen-lockfile"] };', 1],
    ['const steps = [{ command: "npm", args: ["ci"] }, { command: "npm", args: list }];', 2],
    ['const step = { command: "npx", args: ["stryker", "run"] }; execFileSync("npx", ["cypress", "install"]);', 0],
  ] as const)("finds in %s %i problem(s): an install without scripts off and a throwaway HOME, or a use of the constant outside its place (GitLab #2805)", (code, count) => {
    expect(unprotectedInstalls("src/a.ts", code, { wrappers: { "src/a.ts": "run" }, steps: { "src/a.ts": ['run(join(target, "node_modules", ".bin", "cypress"), ["install"], target)'] } })).toHaveLength(count);
  });

  it("judges every install the count takes: the lines codeInstallLines gives are each passed, exempt or reported (395-R1-1)", () => {
    const tables = { wrappers: { "src/a.ts": "run" }, steps: {} };
    const protectedCall = `${HOME}  try { execFileSync("npm", ["ci"], { cwd: dir, env: install.env }); } finally { install.remove(); }\n}`;
    const forms = ['const step = { command: "npm", args: ["ci"], env: process.env };', 'const args = ["ci"]; spawnSync(program, args);', 'execFileSync("/usr/bin/npm", ["ci"]);', 'spawn(tool, ["install"]);', 'execSync("npm ci && npm ci");', 'execFileSync("npm", ["ci"], { env: process.env });', 'x = { bin: "yarn", args: [] };', 'run("corepack", ["pnpm", "install"]);', 'execa("bun", ["add", name], { env });'];
    for (const form of forms) {
      const code = `${protectedCall}\n${form}`;
      const counted = codeInstallLines("src/a.ts", code).length - 1;
      expect(counted, form).toBeGreaterThanOrEqual(1);
      expect(unprotectedInstalls("src/a.ts", code, tables).length, form).toBeGreaterThanOrEqual(1);
      expect(unprotectedInstalls("src/a.ts", code, tables).every((line) => line.startsWith("src/a.ts:6: ")), form).toBe(true);
    }
    expect(unprotectedInstalls("src/a.ts", protectedCall, tables)).toEqual([]);
  });

  it("takes the environment as a wrapper's last argument only from the file's reviewed wrapper (GitLab #2805)", () => {
    const code = `${HOME}  run("npm", ["ci"], dir, install.env);\n}`;
    expect(unprotectedInstalls("src/a.ts", code, { wrappers: { "src/a.ts": "run" } })).toEqual([]);
    // Not taken: the install, and the use of the constant in it.
    expect(unprotectedInstalls("src/a.ts", code, { wrappers: {} })).toHaveLength(2);
    expect(unprotectedInstalls("src/b.ts", code, { wrappers: { "src/a.ts": "run" } })).toHaveLength(2);
  });

  it("takes a written-out --ignore-scripts only with a reviewed row whose marker is in the file, and no install line of a command file (GitLab #2805)", () => {
    const proof = '  const env = proofEnvironment(work);\nstep("install", "npm", ["ci", "--ignore-scripts"]);';
    const elsewhere = { "tools/zz.mjs": { marker: /^ {2}const env = proofEnvironment\(work\);$/m, why: "x" } };
    expect(unprotectedInstalls("tools/zz.mjs", proof, { elsewhere })).toEqual([]);
    expect(unprotectedInstalls("tools/zz.mjs", proof, { elsewhere: {} })).toHaveLength(1);
    expect(unprotectedInstalls("tools/zz.mjs", proof.replace("proofEnvironment(work)", "process.env"), { elsewhere })).toHaveLength(1);
    expect(unprotectedInstalls("tools/zz.mjs", proof.replace(', "--ignore-scripts"', ""), { elsewhere })).toHaveLength(1);
    expect(unprotectedInstalls("tools/zz.mjs", proof.replace('"--ignore-scripts"', '"--ignore-scripts", "--no-ignore-scripts"'), { elsewhere })).toHaveLength(1);
    expect(unprotectedInstalls("tools/zz.mjs", proof.replace('"--ignore-scripts"', '"--ignore-scripts", "false"'), { elsewhere })).toHaveLength(1);
    expect(unprotectedInstalls("ci/zz.sh", "cd src/__fixtures__/zz && npm ci --ignore-scripts\n")).toEqual([expect.stringMatching(/^ci\/zz\.sh:1: an install in a command file/)]);
  });

  it("runs every install from a tracked lockfile under targets/ or the fixtures with scripts off and a throwaway HOME (GitLab #2805)", () => {
    const installed = securityInstalledDirectories();
    const readers = Object.entries(REVIEWED).filter(([, row]) => "reads" in row && installed.has(row.reads)).map(([path]) => path);
    expect(readers.sort()).toEqual(["src/cli/fixture-drift.ts", "src/journey-run.runners.test.ts", "tools/sample-app-proof.mjs"]);
    expect(readers.flatMap((path) => unprotectedInstalls(path, readFileSync(join(ROOT, path), "utf8")))).toEqual([]);
    for (const table of [HOME_ELSEWHERE, ENV_LAST_WRAPPERS, NAMED_STEPS]) for (const path of Object.keys(table)) expect(readers, `${path} has a protection row and reads no installed directory`).toContain(path);
    // A named step's row is the text of a call that is there.
    for (const [path, calls] of Object.entries(NAMED_STEPS)) for (const call of calls) expect(readFileSync(join(ROOT, path), "utf8")).toContain(call);
  });

  // 395-S1-2: scripts off does not stop `prepare` of a git, linked-folder or workspace package.
  const ENTRY = { version: "1.0.0", resolved: "https://registry.npmjs.org/zz/-/zz-1.0.0.tgz", integrity: `sha512-${"A".repeat(86)}==` };
  const lockOf = (packages: Record<string, unknown>): string => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "root" }, ...packages } });
  it.each([
    ["a registry package, plain, scoped and nested", { "node_modules/zz": ENTRY, "node_modules/@s/zz": { ...ENTRY, resolved: "https://registry.npmjs.org/@s/zz/-/zz-1.0.0.tgz" }, "node_modules/a/node_modules/zz": ENTRY }, 0],
    ["a git source", { "node_modules/zz": { ...ENTRY, resolved: "git+ssh://git@github.com/zz/zz.git#0123456789abcdef0123456789abcdef01234567" } }, 1],
    ["a git source with no integrity", { "node_modules/zz": { version: "1.0.0", resolved: "git+https://github.com/zz/zz.git#0123456" } }, 2],
    ["a link to a folder", { "node_modules/zz": { resolved: "../zz", link: true } }, 3],
    ["a workspace member", { "packages/zz": { name: "zz", version: "1.0.0" } }, 3],
    ["a folder package under node_modules", { "node_modules/zz": { version: "1.0.0", resolved: "file:../zz" } }, 2],
    ["a tarball from another host", { "node_modules/zz": { ...ENTRY, resolved: "https://example.invalid/zz-1.0.0.tgz" } }, 1],
    ["the registry over http", { "node_modules/zz": { ...ENTRY, resolved: "http://registry.npmjs.org/zz/-/zz-1.0.0.tgz" } }, 1],
    ["no integrity value", { "node_modules/zz": { version: "1.0.0", resolved: ENTRY.resolved } }, 1],
    ["a package that carries its own shrinkwrap", { "node_modules/zz": { ...ENTRY, hasShrinkwrap: true } }, 1],
    ["the shrinkwrap flag set false", { "node_modules/zz": { ...ENTRY, hasShrinkwrap: false } }, 1],
    ["a sha1 integrity value", { "node_modules/zz": { ...ENTRY, integrity: "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=" } }, 1],
  ] as const)("reads %s in an installed lockfile (395-S1-2)", (_name, packages, count) => {
    expect(lockfileSourceProblems("zz/package-lock.json", lockOf(packages))).toHaveLength(count);
  });

  it("refuses a lockfile with no package table and one that does not parse, and takes a root that locks no workspace member (395-S1-2)", () => {
    expect(lockfileSourceProblems("zz/package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "root", workspaces: ["packages/*"] } } }))).toEqual([]);
    expect(lockfileSourceProblems("zz/package-lock.json", lockOf({ "packages/zz": { name: "zz", version: "1.0.0" }, "node_modules/zz": { resolved: "packages/zz", link: true } }))).toHaveLength(6);
    expect(lockfileSourceProblems("zz/package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: {} }))).toHaveLength(1);
    expect(lockfileSourceProblems("zz/package-lock.json", "{")).toHaveLength(1);
  });

  it("resolves every package of every lockfile in an installed directory from the registry, with an integrity value (395-S1-2)", () => {
    const patterns = [...securityInstalledDirectories().keys()].map((dir) => new RegExp(`^${dir.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+")}/[^/]+$`));
    const lockfiles = trackedFiles().filter((path) => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/.test(path) && patterns.some((pattern) => pattern.test(path)));
    // npm lockfiles only: another manager's lockfile in an installed directory is not read here, so it fails.
    expect(lockfiles.filter((path) => posix.basename(path) !== "package-lock.json")).toEqual([]);
    expect(lockfiles.length).toBeGreaterThanOrEqual(19);
    const texts = lockfiles.map((path) => [path, readFileSync(join(ROOT, path), "utf8")] as const);
    expect(texts.flatMap(([path, text]) => lockfileSourceProblems(path, text))).toEqual([]);
    // The population, so an emptied lockfile does not pass by holding nothing.
    expect(texts.reduce((sum, [, text]) => sum + Object.keys((JSON.parse(text) as { packages: object }).packages).length - 1, 0)).toBeGreaterThanOrEqual(1000);
  });

  it("accounts for every install call in the tree, and every installed directory src/review-scope.ts lists", () => {
    const files = trackedFiles();
    const lockfileDirs = files.filter((path) => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/.test(path)).map((path) => posix.dirname(path));
    expect(tableProblems(installCalls(files), REVIEWED, securityInstalledDirectories(), lockfileDirs)).toEqual([]);
  });
});

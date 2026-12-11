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

// npm's, pnpm's, yarn's and bun's verbs that install a project's dependencies, with npm's aliases. In an argument array
// `it` and `in` are left to the text form (`npm it`), because there they name Vitest's test function and an SQL keyword
// far more often than npm's install-test.
const VERBS = ["install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "ci", "clean-install", "ic", "install-clean", "isntall-clean", "it", "install-test", "cit", "clean-install-test", "sit", "install-ci-test"];
const ARRAY_VERBS = new Set(VERBS.filter((verb) => verb !== "it" && verb !== "in"));
// A package manager, any options, then a verb: `npm ci`, `pnpm --dir x install`, `yarn add`.
const SHELL_INSTALL = new RegExp(`(?:^|[^\\w.-])(?:npm|pnpm|yarn|bun)(?:\\s+-{1,2}[\\w-]+(?:[= ][^\\s;&|]+)?)*\\s+(?:${VERBS.map((verb) => verb.replace(/-/g, "\\-")).join("|")})(?![\\w-])`);
const CHILD_CALLS = new Set(["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork", "execa", "execaSync"]);
const CODE_FILE = /\.[cm]?[jt]sx?$/;
// The files a shell runs a command line from: scripts, CI and action YAML, container and make files, and a manifest's scripts.
const COMMAND_FILE = /\.(?:sh|bash|ya?ml)$|(?:^|\/)(?:Dockerfile[^/]*|Makefile|package\.json)$/;

const calleeName = (expression: ts.Expression): string | undefined => (ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : undefined);

/**
 * The lines of a code file that hold an install call: an argument array whose first element is an install verb (unless
 * it is an argument of a call to git), and a command string holding a package manager's install, passed to a
 * child-process call directly or in its argument array.
 */
function codeInstallLines(path: string, text: string): number[] {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const lines: number[] = [];
  const lineOf = (node: ts.Node): number => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
  const visit = (node: ts.Node): void => {
    if (ts.isArrayLiteralExpression(node) && node.elements[0] && ts.isStringLiteralLike(node.elements[0]) && ARRAY_VERBS.has(node.elements[0].text)) {
      const call = ts.isCallExpression(node.parent) ? node.parent : undefined;
      const first = call?.arguments[0];
      const git = call !== undefined && (/^git/i.test(calleeName(call.expression) ?? "") || (first !== undefined && ts.isStringLiteralLike(first) && first.text === "git"));
      if (!git) lines.push(lineOf(node));
    }
    if ((ts.isStringLiteralLike(node) || ts.isTemplateExpression(node)) && SHELL_INSTALL.test(node.getText(file))) {
      const holder = ts.isArrayLiteralExpression(node.parent) ? node.parent.parent : node.parent;
      if (ts.isCallExpression(holder) && CHILD_CALLS.has(calleeName(holder.expression) ?? "")) lines.push(lineOf(node));
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return lines;
}

/** The lines of a command file that run a package manager's install, comment lines left out. */
const commandInstallLines = (text: string): number[] => text.split("\n").flatMap((line, i) => (!/^\s*#/.test(line) && SHELL_INSTALL.test(line) ? [i + 1] : []));

const trackedFiles = (): string[] => execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);

/** Each tracked first-party file that holds an install call, with how many. targets/ holds scanner inputs and docs/ prose. */
function installCalls(files: readonly string[]): Map<string, number> {
  const found = new Map<string, number>();
  for (const path of files) {
    if (path.startsWith("targets/") || path.startsWith("docs/")) continue;
    const code = CODE_FILE.test(path);
    if (!code && !COMMAND_FILE.test(path)) continue;
    const text = readFileSync(join(ROOT, path), "utf8");
    const count = (code ? codeInstallLines(path, text) : commandInstallLines(text)).length;
    if (count > 0) found.set(path, count);
  }
  return found;
}

// Why a row's calls read no tracked lockfile.
const ROOT_INSTALL = ".";
const RUN_TIME_TARGET = "installs a checkout named at run time (a client's, a corpus target's or a benchmark's), in the client sandbox or a run copy, never a tracked directory of this repository unless an operator names one";
const TEMPORARY = "a test that installs a project it writes into a temporary directory, with no tracked lockfile copied in";
const LOCKFILE_ONLY = "a test that writes a lockfile in a temporary project with `--package-lock-only` or `--lockfile-only`, which fetches and runs no package";
const EXPECTED = "an expected command or stage name in a test's assertion or table; it runs nothing";
const NOT_A_MANAGER = "not a package manager's command: a git argument list, an export name or another tool's verb";

type Row = { calls: number } & ({ reads: string } | { none: string });

// The reviewed table. `reads` names the directory the file's installs read: `.` for the repository root, whose
// pnpm-lock.yaml the root rules rate, or an entry of securityInstalledDirectories.
const REVIEWED: Readonly<Record<string, Row>> = {
  ".github/actions/prepare/action.yml": { calls: 1, reads: ROOT_INSTALL },
  ".gitlab-ci.yml": { calls: 4, reads: ROOT_INSTALL },
  "ci/gitlab/empty-store-install-falsifier.sh": { calls: 1, none: "a grep of an earlier install's log for its phase line; it installs nothing" },
  "src/audit-readiness-authority.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-containment-flow.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-e2e.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-exec.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-receipts.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness-run.test.ts": { calls: 1, none: EXPECTED },
  "src/audit-readiness.test.ts": { calls: 3, none: EXPECTED },
  "src/audit-readiness.ts": { calls: 1, none: `the readiness stage names; the install stage ${RUN_TIME_TARGET}` },
  "src/cli/fixture-drift.ts": { calls: 1, reads: "targets/calibration/test-quality" },
  "src/cli/mutation-scan.test.ts": { calls: 2, none: `${LOCKFILE_ONLY}; and ${NOT_A_MANAGER}` },
  "src/cli/secbench-tree.ts": { calls: 2, none: RUN_TIME_TARGET },
  "src/cli/test-deps.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "src/client-app-run.test.ts": { calls: 4, none: TEMPORARY },
  "src/client-install.test.ts": { calls: 6, none: `${TEMPORARY}; and ${NOT_A_MANAGER}` },
  "src/client-sandbox.test.ts": { calls: 6, none: TEMPORARY },
  "src/corpus-cache-preflight.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "src/corpus-dependency-preparation.ts": { calls: 6, none: RUN_TIME_TARGET },
  "src/corpus-drift-m8.process.test.ts": { calls: 1, none: LOCKFILE_ONLY },
  "src/corpus-package-manager.test.ts": { calls: 5, none: TEMPORARY },
  "src/corpus-scanner-cross-process.test.ts": { calls: 6, none: LOCKFILE_ONLY },
  "src/dry-run-drift.test.ts": { calls: 1, none: NOT_A_MANAGER },
  "src/installed-lockfiles.test.ts": { calls: 1, none: "this file's own list of install verbs" },
  "src/journey-discovery.ts": { calls: 1, none: "the package-manager verbs journey discovery skips when it reads a script; it installs nothing" },
  "src/journey-run.runners.test.ts": { calls: 2, reads: "src/__fixtures__/journey-run/*" },
  "src/launcher-diagnostics.test.ts": { calls: 2, none: `${TEMPORARY}; and ${EXPECTED}` },
  "src/package-manager.test.ts": { calls: 7, none: EXPECTED },
  "src/package-manager.ts": { calls: 6, none: RUN_TIME_TARGET },
  "src/pentest/live-standup.test.ts": { calls: 2, none: EXPECTED },
  "src/pentest/live-standup.ts": { calls: 1, none: RUN_TIME_TARGET },
  "src/pentest/prisma-standup.test.ts": { calls: 1, none: LOCKFILE_ONLY },
  "src/pentest/prisma-v7-cli.test.ts": { calls: 1, none: TEMPORARY },
  "src/stub-check.test.ts": { calls: 4, none: NOT_A_MANAGER },
  "src/symlinked-modules-guard.test.ts": { calls: 2, none: TEMPORARY },
  "tools/funes-memory.test.ts": { calls: 1, none: NOT_A_MANAGER },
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
  for (const dir of named) if (dir !== ROOT_INSTALL && !installed.has(dir)) problems.push(`a row reads ${dir}, which src/review-scope.ts does not list as installed, so a change to its lockfile is rated as a fixture's`);
  for (const dir of installed.keys()) {
    if (!named.has(dir)) problems.push(`src/review-scope.ts lists ${dir} as installed, and no row's install reads it`);
    const pattern = new RegExp(`^${dir.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join("[^/]+")}$`);
    if (!lockfileDirs.some((held) => pattern.test(held))) problems.push(`src/review-scope.ts lists ${dir} as installed, and the tree holds no lockfile there`);
  }
  return problems;
}

describe("the lockfiles Harvey's own tooling installs from (GitLab #2757)", () => {
  it("finds an install call in each form it counts, and leaves out what is not one", () => {
    expect(codeInstallLines("a.ts", 'execFileSync("npm", ["ci"], { cwd: dir });')).toEqual([1]);
    expect(codeInstallLines("a.ts", 'run("npm", ["ci", "--no-audit"], dir);\nconst args = ["install", "--frozen-lockfile"];\nreturn { bin: "yarn", args: ["add", "-D", x] };')).toEqual([1, 2, 3]);
    expect(codeInstallLines("a.ts", 'execSync("cd targets/zz && npm ci");\nspawnSync("sh", ["-c", `pnpm --dir ${dir} install`]);')).toEqual([1, 2]);
    expect(codeInstallLines("a.ts", 'git(dir, ["add", "-A"]);\nexecFileSync("git", ["add", "."]);\nconst message = "run pnpm install first";\nconst heads = ["it", "test"];')).toEqual([]);
    expect(commandInstallLines("  - pnpm install --frozen-lockfile\n  # pnpm install is the setup step\n  - cd targets/zz && npm ci\n  - echo npm\n")).toEqual([1, 3]);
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

  it("accounts for every install call in the tree, and every installed directory src/review-scope.ts lists", () => {
    const files = trackedFiles();
    const lockfileDirs = files.filter((path) => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/.test(path)).map((path) => posix.dirname(path));
    expect(tableProblems(installCalls(files), REVIEWED, securityInstalledDirectories(), lockfileDirs)).toEqual([]);
  });
});

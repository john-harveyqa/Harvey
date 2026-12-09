import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { cleanCiEnv, isRunContextVariable } from "./ci-context-test-support.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SELF = "src/cli/ci-context-test-support.test.ts";

/** The CLIs whose decisions read the CI run context (GitLab #2722): a test that starts one is in scope. */
const RUN_CONTEXT_CLIS = /\b(test-deps|environment-dependency-census|reader-report|local-verify)\.ts\b/;
const SPAWNERS = new Set(["spawn", "spawnSync", "execFile", "execFileSync", "fork"]);

/**
 * Where a test file builds a child's environment from this process's own: a spread or copy of process.env,
 * `env: process.env`, or a Harvey CLI (a call that launches through tsx) started with no `env`, which inherits
 * it. A literal command (git, sh) or a plain node script is a fixture tool, not a CLI that reads the run context.
 */
function inheritedEnvironments(path: string, text: string): string[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found: string[] = [];
  const at = (node: ts.Node): string => `${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const isProcessEnv = (node: ts.Node): boolean => ts.isPropertyAccessExpression(node) && node.name.text === "env" && ts.isIdentifier(node.expression) && node.expression.text === "process";
  const visit = (node: ts.Node): void => {
    if ((ts.isSpreadAssignment(node) || ts.isSpreadElement(node)) && isProcessEnv(node.expression)) found.push(`${at(node)} spreads process.env`);
    if (ts.isPropertyAssignment(node) && node.name.getText(source) === "env" && isProcessEnv(node.initializer)) found.push(`${at(node)} passes process.env`);
    if (ts.isCallExpression(node) && node.expression.getText(source) === "Object.assign" && node.arguments.slice(1).some(isProcessEnv)) found.push(`${at(node)} copies process.env`);
    if (ts.isCallExpression(node)) {
      const callee = ts.isIdentifier(node.expression) ? node.expression.text : ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : "";
      const command = node.arguments[0];
      if (SPAWNERS.has(callee) && command && !ts.isStringLiteralLike(command) && /tsx/i.test(node.arguments.map((a) => a.getText(source)).join(" "))) {
        const options = node.arguments.slice(1).find(ts.isObjectLiteralExpression);
        const env = options?.properties.some((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText(source) === "env");
        if (!env) found.push(`${at(node)} starts ${command.getText(source)} with no env, so it inherits this process's`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

function runContextTests(): string[] {
  const listed = execFileSync("git", ["ls-files", "-z", "--", "src", "tools"], { cwd: ROOT, encoding: "utf8" }).split("\0");
  return listed.filter((path) => /\.test\.(ts|mts)$/.test(path) && path !== SELF && RUN_CONTEXT_CLIS.test(readFileSync(join(ROOT, path), "utf8"))).sort();
}

describe("cleanCiEnv (GitLab #2722, review finding 521-R1-1)", () => {
  const host = {
    PATH: "/usr/bin", HOME: "/home/node", TMPDIR: "/tmp",
    CI: "true", GITLAB_CI: "true", GITLAB_TOKEN: "glpat", CI_JOB_TOKEN: "job", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", CI_MERGE_REQUEST_DIFF_BASE_SHA: "a".repeat(40),
    GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_EVENT_PATH: "/runner/event.json", GITHUB_TOKEN: "ghs", GH_TOKEN: "gho",
    HARVEY_GITHUB_REPOSITORY: "o/r", HARVEY_GITLAB_PROJECT_ID: "1", HARVEY_TEST_SELECTION: "full", HARVEY_TEST_SELECTION_BASE: "HEAD~1",
    HARVEY_TEST_DEPS_TRACE: "1", HARVEY_TEST_DEPS_PACKAGE_VERSION: "probe", HARVEY_VERIFY_BASE: "origin/main",
  };

  it("removes both hosts' run context and credentials, keeps the rest, and applies what the test names", () => {
    expect(cleanCiEnv({}, host)).toEqual({ PATH: "/usr/bin", HOME: "/home/node", TMPDIR: "/tmp" });
    expect(cleanCiEnv({ CI: "true", GITHUB_EVENT_NAME: "pull_request", HOME: undefined }, host)).toEqual({ PATH: "/usr/bin", TMPDIR: "/tmp", CI: "true", GITHUB_EVENT_NAME: "pull_request" });
    for (const name of Object.keys(host)) expect(isRunContextVariable(name), name).toBe(!["PATH", "HOME", "TMPDIR"].includes(name));
  });

  it("finds every test that starts a run-context CLI, and none of them builds a child environment from process.env", () => {
    const files = runContextTests();
    // The discovery has to find the files it exists for, or an empty list would pass.
    expect(files).toEqual(expect.arrayContaining(["src/cli/environment-dependency-census.test.ts", "src/cli/reader-report.test.ts", "src/cli/test-deps.test.ts", "src/local-verify.test.ts"]));
    expect(files.flatMap((path) => inheritedEnvironments(path, readFileSync(join(ROOT, path), "utf8")))).toEqual([]);
  });

  it("names each way a child inherits the runner's context, and passes the helper's form", () => {
    const flagged = (body: string) => inheritedEnvironments("probe.test.ts", body).map((line) => line.replace(/^probe\.test\.ts:\d+ /, ""));
    expect(flagged('spawn(process.execPath, ["cli.ts"], { env: { ...process.env, CI: "" } });')).toEqual(["spreads process.env"]);
    expect(flagged("const env = { ...process.env }; delete env.CI_X; spawnSync(TSX, [], { env });")).toEqual(["spreads process.env"]);
    expect(flagged('spawnSync(process.execPath, ["--import", "tsx", CLI], { cwd: ROOT, encoding: "utf8" });')).toEqual(["starts process.execPath with no env, so it inherits this process's"]);
    expect(flagged("execFile(TSX, [CLI], { env: process.env }, done);")).toEqual(["passes process.env"]);
    expect(flagged('spawn(join(ROOT, "tools", "harvey-tsx"), [CLI], { cwd: ROOT });')).toEqual(['starts join(ROOT, "tools", "harvey-tsx") with no env, so it inherits this process\'s']);
    expect(flagged("const env = Object.assign({}, process.env);")).toEqual(["copies process.env"]);
    // Setting a variable on this process, and a plain node script such as a fixture server, are not a child's environment.
    expect(flagged('Object.assign(process.env, { HOME: "/x" }); spawn(process.execPath, [server, key], { stdio: "ignore" });')).toEqual([]);
    expect(flagged('spawnSync(TSX, [CLI], { env: cleanCiEnv({ CI: "true" }) }); spawnSync("git", ["status"], { cwd: ROOT }); const path = process.env.PATH;')).toEqual([]);
  });
});

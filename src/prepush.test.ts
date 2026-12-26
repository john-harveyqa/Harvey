// GitLab #3779: the local push-time checks and the hook that refuses a push when one fails. The check
// runner is a stand-in here; the install and the hook run against real scratch repositories.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { installHook, planChecks, prepush, type Run, runCommand } from "./prepush.js";

const HOOK = fileURLToPath(new URL("../tools/git-hooks/pre-push", import.meta.url));

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratch = (): string => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-prepush-")));
  dirs.push(dir);
  return dir;
};
const put = (path: string, text: string): void => {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, text);
};

/** A tree whose gate list names made-up files: only a list read from the JSON file produces these names. */
function gateTree(): string {
  const root = scratch();
  put(join(root, "ci/gitlab/push-time-gates.json"), JSON.stringify({
    purpose: "test",
    wholeTreeTestFiles: ["src/zz-heavy.test.ts", "src/zz-one.test.ts", "src/zz-two.test.ts"].map((path) => ({ path, guards: "g" })),
    optionalTestFiles: [],
    effectivenessDigest: { command: "c", pin: "p", pinField: "sha256", repin: "repin-command", skipOnlyWhenEveryChangedPathIsUnder: [], skipOnlyWhenEveryChangedPathIsFile: [] },
  }));
  for (const name of ["heavy", "one", "two"]) put(join(root, `src/zz-${name}.test.ts`), "");
  return root;
}
const HEAVY = ["src/zz-heavy.test.ts"];

function runner(failing: Record<string, string>): { run: Run; calls: { command: string; env: NodeJS.ProcessEnv }[] } {
  const calls: { command: string; env: NodeJS.ProcessEnv }[] = [];
  const run: Run = (argv, _cwd, env) => {
    const command = argv.join(" ");
    if (command.startsWith("git ")) return { status: 0, output: "abc123\n" };
    calls.push({ command, env });
    const hit = Object.keys(failing).find((part) => command.endsWith(part));
    return hit === undefined ? { status: 0, output: "" } : { status: 1, output: failing[hit]! };
  };
  return { run, calls };
}

describe("pnpm prepush", () => {
  it("runs the files ci/gitlab/push-time-gates.json lists, the heavy ones last in heavy mode, then digest, census and knip", () => {
    const { checks, problems } = planChecks(gateTree(), "abc123", HEAVY);
    expect(problems).toEqual([]);
    expect(checks.map((check) => check.name)).toEqual(["src/zz-one.test.ts", "src/zz-two.test.ts", "src/zz-heavy.test.ts", "effectiveness digest", "environment census", "knip"]);
    expect(checks.map((check) => check.env?.HARVEY_HEAVY_CLI_TESTS)).toEqual([undefined, undefined, "1", undefined, undefined, undefined]);
    expect(checks[3]!.env).toEqual({ CI_MERGE_REQUEST_DIFF_BASE_SHA: "abc123" });
  });

  it("runs every check after an early failure, exits 1 and prints the census lines to add", () => {
    const root = gateTree();
    const { run, calls } = runner({ "src/zz-one.test.ts": "AssertionError: nope\n", "validate:env-census": "gate failed:\n  Census-Ack: src/x.ts#env-read:a:B\n" });
    const lines: string[] = [];
    expect(prepush(root, {}, (line) => lines.push(line), { run, heavyRegistry: HEAVY })).toBe(1);
    expect(calls.map((call) => call.command).at(-1)).toBe("pnpm knip");
    expect(calls).toHaveLength(6);
    const text = lines.join("\n");
    expect(text).toContain("FAIL src/zz-one.test.ts");
    expect(text).toContain("fix: read the failing assertion, fix the change, then re-run: pnpm test:file src/zz-one.test.ts");
    expect(text).toContain("PASS src/zz-two.test.ts");
    expect(text).toContain("fix: Census-Ack: src/x.ts#env-read:a:B");
    expect(text).toContain("prepush: 2 failed: src/zz-one.test.ts, environment census.");
    expect(readFileSync(join(root, ".harvey-verify/prepush/src-zz-one.test.ts.log"), "utf8")).toBe("AssertionError: nope\n");
  });

  it("leaves out only the heavy file under --skip-heavy, and says so", () => {
    const { run, calls } = runner({});
    const lines: string[] = [];
    expect(prepush(gateTree(), {}, (line) => lines.push(line), { run, heavyRegistry: HEAVY, skipHeavy: true })).toBe(0);
    expect(calls).toHaveLength(5);
    expect(calls.map((call) => call.command)).not.toContain("pnpm exec vitest run src/zz-heavy.test.ts");
    expect(lines).toContain("SKIP src/zz-heavy.test.ts: --skip-heavy; the hosted push-gates job still runs it");
  });

  it("exits 0 when every check passes, and 1 when a listed file is missing", () => {
    const root = gateTree();
    expect(prepush(root, {}, () => {}, { run: runner({}).run, heavyRegistry: HEAVY })).toBe(0);
    rmSync(join(root, "src/zz-two.test.ts"));
    const lines: string[] = [];
    expect(prepush(root, {}, (line) => lines.push(line), { run: runner({}).run, heavyRegistry: HEAVY })).toBe(1);
    expect(lines.join("\n")).toContain("FAIL gate list: src/zz-two.test.ts is listed as required but does not exist");
  });
});

/** A repository with the tracked hook, a bare remote, and a `pnpm` stand-in that records each call. */
function pushable() {
  const root = scratch();
  const bin = join(root, "bin");
  const calls = join(root, "calls");
  const status = join(root, "status");
  put(join(bin, "pnpm"), `#!/bin/sh\necho "$* GIT_DIR=$GIT_DIR" >> '${calls}'\nexit "$(cat '${status}')"\n`);
  chmodSync(join(bin, "pnpm"), 0o755);
  writeFileSync(status, "0");
  const env: NodeJS.ProcessEnv = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: root, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid" };
  const repo = join(root, "repo");
  const git = (...args: string[]): string => execFileSync("git", args, { cwd: repo, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  mkdirSync(join(repo, "tools/git-hooks"), { recursive: true });
  mkdirSync(join(repo, "node_modules"));
  execFileSync("git", ["init", "-q", "--bare", join(root, "remote.git")], { env });
  git("init", "-q", "-b", "main");
  copyFileSync(HOOK, join(repo, "tools/git-hooks/pre-push"));
  chmodSync(join(repo, "tools/git-hooks/pre-push"), 0o755);
  writeFileSync(join(repo, ".gitignore"), "node_modules\n");
  git("add", ".");
  git("commit", "-qm", "c");
  git("remote", "add", "origin", join(root, "remote.git"));
  const lines: string[] = [];
  const install = (): number => installHook(repo, env, (line) => lines.push(line), runCommand);
  const push = (...args: string[]) => spawnSync("git", ["push", "-q", ...args], { cwd: repo, env, encoding: "utf8" });
  const recorded = (): string => (existsSync(calls) ? readFileSync(calls, "utf8") : "");
  return { root, repo, env, git, install, push, recorded, lines, fail: () => writeFileSync(status, "1") };
}

describe("pnpm prepush:install", () => {
  it("installs once, says so the second time, and leaves the same setting", () => {
    const { repo, git, install, lines } = pushable();
    expect(install()).toBe(0);
    const set = git("config", "--get", "core.hooksPath");
    expect(set.trim()).toBe(join(repo, ".git", "harvey-hooks"));
    expect(install()).toBe(0);
    expect(git("config", "--get-all", "core.hooksPath")).toBe(set);
    expect(lines.at(-1)).toContain("already installed");
  });

  it("refuses a different core.hooksPath and leaves it", () => {
    const { repo, git, install, lines } = pushable();
    git("config", "core.hooksPath", "my-hooks");
    expect(install()).toBe(1);
    expect(git("config", "--get", "core.hooksPath")).toBe("my-hooks\n");
    expect(existsSync(join(repo, ".git/harvey-hooks"))).toBe(false);
    expect(lines.at(-1)).toContain('refused. core.hooksPath is already "my-hooks"');
  });

  it("refuses when .git/hooks holds a hook that setting core.hooksPath would stop", () => {
    const { repo, git, install, lines } = pushable();
    put(join(repo, ".git/hooks/pre-commit"), "#!/bin/sh\n");
    expect(install()).toBe(1);
    expect(() => git("config", "--get", "core.hooksPath")).toThrow();
    expect(lines.at(-1)).toContain("holds pre-commit");
  });
});

describe("the installed pre-push hook", () => {
  // Pushed from a linked worktree: that is where git exports GIT_DIR to a hook.
  it("runs from a linked worktree, without git's repository variables, and refuses the push when the checks fail", () => {
    const { root, env, git, install, recorded, fail } = pushable();
    const other = join(root, "other");
    git("worktree", "add", "-q", other, "-b", "other");
    mkdirSync(join(other, "node_modules"));
    expect(install()).toBe(0);
    const push = () => spawnSync("git", ["push", "-q", "origin", "other"], { cwd: other, env, encoding: "utf8" });
    expect(push().status).toBe(0);
    expect(recorded()).toBe("-s prepush GIT_DIR=\n");
    fail();
    execFileSync("git", ["commit", "-qm", "d", "--allow-empty"], { cwd: other, env });
    expect(push().status).not.toBe(0);
    expect(git("ls-remote", "origin", "refs/heads/other").split("\t")[0]).not.toBe(git("rev-parse", "other").trim());
  });

  it("checks nothing for a deletion or a push to the gitlab remote", () => {
    const { root, git, install, push, recorded, fail } = pushable();
    git("push", "-q", "origin", "main:gone");
    git("remote", "add", "gitlab", join(root, "remote.git"));
    install();
    fail();
    expect(push("origin", "--delete", "gone").status).toBe(0);
    expect(push("gitlab", "main:mirror").status).toBe(0);
    expect(recorded()).toBe("");
  });
});

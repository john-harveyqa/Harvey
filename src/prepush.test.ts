// GitLab #3779: the local push-time checks and the hook that refuses a push when one fails. The check
// runner is a stand-in here; the install and the hook run against real scratch repositories.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { installHook, planChecks, prepush, type Run, runCommand } from "./prepush.js";
import { FAST_GATE_FILES, loadPushTimeGates } from "./push-time-gates.js";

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
const FULL = { full: true, heavyRegistry: HEAVY, fast: ["src/zz-one.test.ts"] };
const REPO = fileURLToPath(new URL("..", import.meta.url));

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
  it("runs the fast set by default: its six files, the census and knip, and no digest", () => {
    const { checks, problems, leftOut } = planChecks(REPO, "abc123");
    expect(problems).toEqual([]);
    expect(checks.map((check) => check.name)).toEqual(["withheld replay-case text", "src/secret-spawn-guard.test.ts", "src/recorded-reasons.test.ts", "src/vitest-timeout-budget.test.ts", "src/fs-walk.test.ts", "src/installed-lockfiles.test.ts", "src/heavy-test-plan.test.ts", "environment census", "knip"]);
    expect(leftOut.join()).toContain("the effectiveness digest");
  });

  it("runs the source-text file under --full, in heavy mode with a 60 s test budget no other file gets (GitLab #4033, #4327)", () => {
    const vitestRuns = planChecks(REPO, "abc123", { full: true }).checks.filter((check) => check.argv.includes("vitest"));
    expect(vitestRuns.filter((check) => check.argv.length > 5).map((check) => [check.argv.slice(4), check.env])).toEqual([[["src/evidence-source-text.test.ts", "--testTimeout=60000"], { HARVEY_HEAVY_CLI_TESTS: "1" }]]);
  });

  it("names only fast files that ci/gitlab/push-time-gates.json lists as required", () => {
    const listed = loadPushTimeGates(REPO).wholeTreeTestFiles.map((file) => file.path);
    expect(FAST_GATE_FILES.filter((path) => !listed.includes(path))).toEqual([]);
  });

  it("fails on a fast file the gate list does not run", () => {
    const lines: string[] = [];
    expect(prepush(gateTree(), {}, (line) => lines.push(line), { run: runner({}).run, fast: ["src/zz-gone.test.ts"] })).toBe(1);
    expect(lines.join("\n")).toContain("FAIL gate list: src/zz-gone.test.ts is in the fast set");
  });

  it("says what the fast set leaves to --full, and says nothing of it under --full", () => {
    const root = gateTree();
    const fast: string[] = [];
    expect(prepush(root, {}, (line) => fast.push(line), { run: runner({}).run, heavyRegistry: HEAVY, fast: ["src/zz-one.test.ts"] })).toBe(0);
    expect(fast[0]).toContain("Not run here: 2 other gate file(s) and the effectiveness digest");
    expect(fast.join("\n")).not.toContain("PASS src/zz-two.test.ts");
    const full: string[] = [];
    expect(prepush(root, {}, (line) => full.push(line), { run: runner({}).run, ...FULL })).toBe(0);
    expect(full.join("\n")).not.toContain("Not run here");
  });

  it("under --full runs every file ci/gitlab/push-time-gates.json lists, the heavy ones last, then digest, census and knip", () => {
    const { checks, problems } = planChecks(gateTree(), "abc123", FULL);
    expect(problems).toEqual([]);
    expect(checks.map((check) => check.name)).toEqual(["withheld replay-case text", "src/zz-one.test.ts", "src/zz-two.test.ts", "src/zz-heavy.test.ts", "effectiveness digest", "environment census", "knip"]);
    expect(checks.map((check) => check.env?.HARVEY_HEAVY_CLI_TESTS)).toEqual([undefined, undefined, undefined, "1", undefined, undefined, undefined]);
    expect(checks[4]!.env).toEqual({ CI_MERGE_REQUEST_DIFF_BASE_SHA: "abc123" });
  });

  it("runs every check after an early failure, exits 1 and prints the census lines to add", () => {
    const root = gateTree();
    const { run, calls } = runner({ "src/zz-one.test.ts": "AssertionError: nope\n", "src/zz-heavy.test.ts": "boom\n", "validate:env-census": "gate failed:\n  Census-Ack: src/x.ts#env-read:a:B\n" });
    const lines: string[] = [];
    expect(prepush(root, {}, (line) => lines.push(line), { run, ...FULL })).toBe(1);
    expect(calls.map((call) => call.command).at(-1)).toBe("pnpm knip");
    expect(calls).toHaveLength(7);
    const text = lines.join("\n");
    expect(text).toContain("FAIL src/zz-one.test.ts");
    expect(text).toContain("fix: read the failing assertion, fix the change, then re-run: pnpm test:file src/zz-one.test.ts");
    expect(text).toContain("fix: read the failing assertion, fix the change, then re-run: HARVEY_HEAVY_CLI_TESTS=1 pnpm test:file src/zz-heavy.test.ts");
    expect(text).toContain("PASS src/zz-two.test.ts");
    expect(text).toContain("fix: Census-Ack: src/x.ts#env-read:a:B");
    expect(text).toContain("prepush: 3 failed: src/zz-one.test.ts, src/zz-heavy.test.ts, environment census.");
    expect(readFileSync(join(root, ".harvey-verify/prepush/src-zz-one.test.ts.log"), "utf8")).toBe("AssertionError: nope\n");
  });

  it("exits 0 when every check passes, and 1 when a listed file is missing", () => {
    const root = gateTree();
    expect(prepush(root, {}, () => {}, { run: runner({}).run, ...FULL })).toBe(0);
    rmSync(join(root, "src/zz-two.test.ts"));
    const lines: string[] = [];
    expect(prepush(root, {}, (line) => lines.push(line), { run: runner({}).run, ...FULL })).toBe(1);
    expect(lines.join("\n")).toContain("FAIL gate list: src/zz-two.test.ts is listed as required but does not exist");
  });
});

describe("the prepush CLI", () => {
  // The flag's wiring, through the real entry point, in a scratch tree where `pnpm` only records.
  it("runs the fast files by default and every listed file under --full", () => {
    const root = scratch();
    const calls = join(root, "calls");
    put(join(root, "bin/pnpm"), `#!/bin/sh\necho "$*" >> '${calls}'\n`);
    chmodSync(join(root, "bin/pnpm"), 0o755);
    const listed = [...FAST_GATE_FILES, "src/zz-other.test.ts"];
    put(join(root, "ci/gitlab/push-time-gates.json"), JSON.stringify({ purpose: "test", wholeTreeTestFiles: listed.map((path) => ({ path, guards: "g" })), optionalTestFiles: [], effectivenessDigest: { command: "c", pin: "p", pinField: "sha256", repin: "r", skipOnlyWhenEveryChangedPathIsUnder: [], skipOnlyWhenEveryChangedPathIsFile: [] } }));
    for (const path of listed) put(join(root, path), "");
    const ran = (...flags: string[]): string[] => {
      rmSync(calls, { force: true });
      spawnSync(join(REPO, "tools/harvey-tsx"), [join(REPO, "src/cli/prepush.ts"), ...flags], { cwd: root, env: { PATH: `${join(root, "bin")}${delimiter}${process.env.PATH}`, HOME: root, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "" }, encoding: "utf8" });
      return readFileSync(calls, "utf8").split("\n").filter((line) => line.startsWith("exec vitest"));
    };
    expect(ran()).toHaveLength(FAST_GATE_FILES.length);
    expect(ran("--full")).toHaveLength(listed.length);
  });
});

describe("the census step", () => {
  // The real census over a scratch repository, started from a shell that exports CI.
  it("compares with the merge base when the shell exports CI", () => {
    const root = scratch();
    const env = cleanCiEnv({ CI: "true", HOME: root, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid" });
    const git = (...args: string[]) => execFileSync("git", args, { cwd: root, env, stdio: "ignore" });
    git("init", "-q", "-b", "work");
    put(join(root, ".gitignore"), ".harvey-verify/\n");
    git("add", ".");
    git("commit", "-qm", "base");
    git("update-ref", "refs/remotes/origin/main", "HEAD");
    git("commit", "-qm", "work", "--allow-empty");
    const step = planChecks(REPO, "unused").checks.find((check) => check.name === "environment census")!;
    const census = (extra: NodeJS.ProcessEnv) =>
      spawnSync(join(REPO, "tools/harvey-tsx"), [join(REPO, "src/cli/environment-dependency-census.ts"), "--check", "--without-population-contract", "--root", root], { cwd: REPO, env: { ...env, ...extra }, encoding: "utf8" });
    expect(census({}).stderr).toContain("no comparison base in CI");
    const ran = census(step.env ?? {});
    expect(ran.stdout).toContain("(the merge base with origin/main)");
    expect(ran.status, ran.stderr).toBe(0);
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

// GitLab#4334: the hook is per clone, and nothing ran its installer in a fresh cloud session, so pushes
// left with no local check and no message. Installing the dependencies now installs it.
describe("the prepare script", () => {
  const prepare = (JSON.parse(readFileSync(join(REPO, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts.prepare!;
  /** Runs package.json's own `prepare` line in a scratch clone, where tools/harvey-tsx starts the real CLI. */
  const prepared = () => {
    const made = pushable();
    const launcher = join(made.repo, "tools/harvey-tsx");
    put(launcher, `#!/bin/sh\ncli="$1"\nshift\nexec '${join(REPO, "tools/harvey-tsx")}' '${REPO}'"$cli" "$@"\n`);
    chmodSync(launcher, 0o755);
    put(join(made.repo, "node_modules/.bin/tsx"), "");
    mkdirSync(join(made.repo, "src"));
    copyFileSync(join(REPO, "src/prepare-hook.mjs"), join(made.repo, "src/prepare-hook.mjs"));
    const env = { ...made.env, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "" };
    const run = (extra: NodeJS.ProcessEnv = {}) => spawnSync("sh", ["-c", prepare], { cwd: made.repo, env: { ...env, ...extra }, encoding: "utf8" });
    const byHand = () => spawnSync(launcher, ["src/cli/prepush.ts", "--install"], { cwd: made.repo, env, encoding: "utf8" });
    const hooksPath = (): string => spawnSync("git", ["config", "--get", "core.hooksPath"], { cwd: made.repo, env: made.env, encoding: "utf8" }).stdout.trim();
    return { ...made, run, byHand, hooksPath };
  };

  it("installs the hook, and the next push runs the checks", () => {
    const { repo, run, hooksPath, push, recorded, fail } = prepared();
    const ran = run();
    expect(ran.status, ran.stderr).toBe(0);
    expect(hooksPath()).toBe(join(repo, ".git", "harvey-hooks"));
    fail();
    expect(push("origin", "main:feature").status).not.toBe(0);
    expect(recorded()).toContain("prepush");
  });

  it("does not fail the dependency install when the installer refuses, and `pnpm prepush:install` by hand does", () => {
    const { git, run, byHand, hooksPath } = prepared();
    git("config", "core.hooksPath", "my-hooks");
    const ran = run();
    expect(ran.status, ran.stderr).toBe(0);
    expect(ran.stdout).toContain("pre-push hook NOT installed");
    expect(byHand().status).toBe(1);
    expect(hooksPath()).toBe("my-hooks");
  });

  // A file where the hooks directory goes: unwritable for every user, root included.
  it("reports a hooks directory it cannot write as a reason, without failing the dependency install", () => {
    const { repo, run, byHand, hooksPath } = prepared();
    writeFileSync(join(repo, ".git", "harvey-hooks"), "");
    const ran = run();
    expect(ran.status, ran.stderr).toBe(0);
    expect(ran.stdout).toContain("prepush install: could not write the hook in");
    expect(ran.stdout).toContain("pre-push hook NOT installed");
    const direct = byHand();
    expect(direct.status, direct.stderr).toBe(1);
    expect(direct.stderr).toBe("");
    expect(hooksPath()).toBe("");
  });

  it.each([".git", "tools/harvey-tsx", "node_modules/.bin/tsx"])("exits 0 and names what is missing when there is no %s", (path) => {
    const { repo, run } = prepared();
    rmSync(join(repo, path), { recursive: true, force: true });
    const ran = run();
    expect(ran.status, ran.stderr).toBe(0);
    expect(ran.stdout).toContain(`NOT installed (no ${path} here)`);
    expect(existsSync(join(repo, ".git/harvey-hooks"))).toBe(false);
  });

  it.each(["GITHUB_ACTIONS", "GITLAB_CI", "CI_JOB_TOKEN"])("does nothing on a runner that sets %s", (name) => {
    const { run, hooksPath } = prepared();
    const ran = run({ [name]: "x" });
    expect(ran.status, ran.stderr).toBe(0);
    expect(ran.stdout).toBe("");
    expect(hooksPath()).toBe("");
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

  it("skips the checks, and says so, when every pushed ref is under gh-ci/", () => {
    const { install, push, recorded, fail } = pushable();
    install();
    fail();
    const proof = push("origin", "main:gh-ci/a", "main:gh-ci/b");
    expect(proof.status, proof.stderr).toBe(0);
    expect(proof.stderr).toContain("every ref pushed is under gh-ci/");
    expect(recorded()).toBe("");
  });

  it("runs the checks when a gh-ci/ ref is pushed beside any other", () => {
    const { install, push, recorded, fail } = pushable();
    install();
    fail();
    expect(push("origin", "main:gh-ci/a", "main:feature").status).not.toBe(0);
    expect(recorded()).toContain("prepush");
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

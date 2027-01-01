// GitLab#4064: replay-case text naming a withheld issue is refused before the push that would publish it. The
// shipping `--withheld-pushed` line runs over real scratch repositories with a stand-in `glab`; the hook runs with a
// stand-in launcher. Issue numbers and texts here are planted and name nothing real.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CASES = "src/review-replay-cases.json";
const WITHHELD = 990001;
const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const caseFile = (...intents: string[]): string => JSON.stringify({ about: `Rules, see GitLab #${WITHHELD}.`, notReplayable: [{ source: "s", reason: `GitLab #${WITHHELD}`, falsifier: "f" }], cases: intents.map((intent, at) => ({ id: `planted-${at}`, kind: "negative", issue: 990100 + at, intent })), escapeExclusions: [] });
const CLEAN = "Tidies a helper.";
const PLANTED = `Tidies a helper and leaves GitLab #${WITHHELD} for later.`;

function scratch() {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-withheld-push-")));
  dirs.push(root);
  const repo = join(root, "repo"), calls = join(root, "calls"), down = join(root, "down");
  const env: NodeJS.ProcessEnv = { PATH: `${join(root, "bin")}${delimiter}${process.env.PATH}`, HOME: root, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid" };
  const put = (path: string, text: string, mode?: number): void => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
    if (mode !== undefined) chmodSync(path, mode);
  };
  // One open security issue; every other number asked for is closed.
  put(join(root, "bin/glab"), `#!/usr/bin/env node
const fs = require("node:fs");
const path = process.argv.find((a) => a.startsWith("projects/"));
fs.appendFileSync(${JSON.stringify(calls)}, path + "\\n");
if (fs.existsSync(${JSON.stringify(down)})) { process.stderr.write("glab: HTTP 500\\n"); process.exit(1); }
const rows = [...path.matchAll(/iids\\[\\]=(\\d+)/g)].map((m) => ({ iid: Number(m[1]), state: Number(m[1]) === ${WITHHELD} ? "opened" : "closed", confidential: false, labels: ["security"], description: "" }));
process.stdout.write(JSON.stringify(rows));
`, 0o755);
  mkdirSync(repo, { recursive: true });
  const git = (...args: string[]): string => execFileSync("git", args, { cwd: repo, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  git("init", "-q", "-b", "main");
  const commit = (text: string, file = CASES): string => {
    put(join(repo, file), text);
    git("add", "-A");
    git("commit", "-qm", "c");
    return git("rev-parse", "HEAD").trim();
  };
  commit(caseFile(CLEAN));
  git("update-ref", "refs/remotes/origin/main", "HEAD");
  const check = (...commits: string[]) => {
    const r = spawnSync(join(REPO, "tools/harvey-tsx"), [join(REPO, "src/cli/review-replay.ts"), ...commits.flatMap((c) => ["--withheld-pushed", c])], { cwd: repo, env, encoding: "utf8" });
    return { status: r.status, err: r.stderr };
  };
  return { root, repo, env, put, git, commit, check, asked: (): string => (existsSync(calls) ? readFileSync(calls, "utf8") : ""), down: () => writeFileSync(down, "") };
}

describe("review-replay --withheld-pushed (GitLab#4064)", () => {
  it("refuses a planted reference to a withheld issue in a new case intent", () => {
    const { commit, check } = scratch();
    const run = check(commit(caseFile(CLEAN, PLANTED)));
    expect(run.status, run.err).toBe(1);
    expect(run.err).toContain(`withheld check, refused: case planted-1: its text names #${WITHHELD}, which is open and labelled security`);
  });

  it("refuses text a later commit removed, since the push still publishes it", () => {
    const { commit, check } = scratch();
    commit(caseFile(CLEAN, PLANTED));
    const run = check(commit(caseFile(CLEAN, "Tidies two helpers.")));
    expect(run.status, run.err).toBe(1);
    expect(run.err).toContain(`its text names #${WITHHELD}`);
  });

  it("refuses text that only a merge commit writes", () => {
    const { git, commit, check, put, repo } = scratch();
    git("checkout", "-q", "-b", "side");
    commit("x", "other.txt");
    git("checkout", "-q", "main");
    commit("y", "more.txt");
    git("merge", "-q", "--no-commit", "side");
    put(join(repo, CASES), caseFile(CLEAN, PLANTED));
    git("add", "-A");
    git("commit", "-qm", "m");
    const run = check(git("rev-parse", "HEAD").trim());
    expect(run.status, run.err).toBe(1);
  });

  it("reads no issue when the pushed commits leave the cases file alone, or a branch of origin holds them already", () => {
    const { git, commit, check, asked, down } = scratch();
    down();
    expect(check(commit("x", "other.txt")).status).toBe(0);
    const published = commit(caseFile(CLEAN, PLANTED));
    git("update-ref", "refs/remotes/origin/feature", published);
    expect(check(published).status).toBe(0);
    expect(asked()).toBe("");
  });

  it("refuses when GitLab cannot be read for new case text", () => {
    const { commit, check, down } = scratch();
    down();
    const run = check(commit(caseFile(CLEAN, "Closes the loop on GitLab #990002.")));
    expect(run.status, run.err).toBe(1);
    expect(run.err).toContain("could not read GitLab, so the new case text is not known to be publishable");
  });

  it("passes new text that names no withheld issue, asking GitLab once for all versions", () => {
    const { commit, check, asked } = scratch();
    commit(caseFile(CLEAN, "See GitLab #990002."));
    const run = check(commit(caseFile(CLEAN, "See GitLab #990002 and #990003.")));
    expect(run.status, run.err).toBe(0);
    expect(asked().trim().split("\n")).toHaveLength(1);
  });

  it("passes a branch that still holds an entry main has since edited, reading no issue", () => {
    const { git, commit, check, asked, down } = scratch();
    down();
    const fork = commit(caseFile(CLEAN, PLANTED));
    git("update-ref", "refs/remotes/origin/main", fork);
    git("checkout", "-q", "-b", "side");
    const added = commit(caseFile(CLEAN, PLANTED, "Renames a helper."));
    git("checkout", "-q", "main");
    git("update-ref", "refs/remotes/origin/main", commit(caseFile(CLEAN, "Tidies two helpers.")));
    const run = check(added);
    expect(run.status, run.err).toBe(0);
    // Merging main moves the branch's fork point; the earlier commit is still unpushed and still read.
    git("checkout", "-q", "side");
    git("merge", "-q", "-X", "theirs", "-m", "m", "main");
    const merged = check(git("rev-parse", "HEAD").trim());
    expect(merged.status, merged.err).toBe(0);
    expect(asked()).toBe("");
  });

  it("refuses, saying why, when git can name no fork point", () => {
    const { git, commit, check, asked } = scratch();
    git("checkout", "-q", "--orphan", "apart");
    const run = check(commit(caseFile(CLEAN, "Unrelated history.")));
    expect(run.status, run.err).toBe(1);
    expect(run.err).toContain("the fork point of the pushed commits from origin/main cannot be determined");
    expect(asked()).toBe("");
  });

  it("refuses a case whose issue is not a number, without asking GitLab anything", () => {
    const { commit, check, asked } = scratch();
    const run = check(commit(JSON.stringify({ cases: [{ id: "planted", kind: "positive", issue: "1&with_labels_details=true", intent: CLEAN }], escapeExclusions: [] })));
    expect(run.status, run.err).toBe(1);
    expect(run.err).toContain("is not a positive integer, so nothing was asked of GitLab");
    expect(asked()).toBe("");
  });

  it("refuses more versions of the cases file than it reads", () => {
    const { commit, check, asked } = scratch();
    let head = "";
    for (let n = 0; n <= 100; n++) head = commit(caseFile(CLEAN, `Version ${n}.`));
    const run = check(head);
    expect(run.status, run.err).toBe(1);
    expect(run.err).toContain("write 101 versions");
    expect(asked()).toBe("");
  });
});

describe("the pre-push hook and replay-case text (GitLab#4064)", () => {
  /** The tracked hook over a bare remote; the launcher and `pnpm` are stand-ins that record their arguments. */
  function hooked() {
    const s = scratch();
    const ran = join(s.root, "ran"), status = join(s.root, "status");
    writeFileSync(status, "0");
    for (const [path, name] of [[join(s.repo, "tools/harvey-tsx"), "harvey-tsx"], [join(s.root, "bin/pnpm"), "pnpm"]] as const) {
      s.put(path, `#!/bin/sh\necho "${name} $*" >> '${ran}'\n${name === "harvey-tsx" ? `exit "$(cat '${status}')"` : "exit 0"}\n`, 0o755);
    }
    mkdirSync(join(s.repo, "node_modules"));
    s.put(join(s.repo, ".gitignore"), "node_modules\n");
    mkdirSync(join(s.repo, "tools/git-hooks"), { recursive: true });
    copyFileSync(join(REPO, "tools/git-hooks/pre-push"), join(s.repo, "tools/git-hooks/pre-push"));
    chmodSync(join(s.repo, "tools/git-hooks/pre-push"), 0o755);
    s.git("add", "-A");
    s.git("commit", "-qm", "hook");
    execFileSync("git", ["init", "-q", "--bare", join(s.root, "remote.git")], { env: s.env });
    s.git("remote", "add", "origin", join(s.root, "remote.git"));
    s.git("push", "-q", "--no-verify", "origin", "main");
    s.git("config", "core.hooksPath", join(s.repo, "tools/git-hooks"));
    const push = (refspec: string) => spawnSync("git", ["push", "-q", "origin", refspec], { cwd: s.repo, env: s.env, encoding: "utf8" });
    return { ...s, push, ran: (): string => (existsSync(ran) ? readFileSync(ran, "utf8") : ""), refuse: () => writeFileSync(status, "1") };
  }

  it("refuses a push, to a gh-ci/ branch too, whose case text the check refuses", () => {
    const { commit, push, ran, refuse, git } = hooked();
    const head = commit(caseFile(CLEAN, PLANTED));
    refuse();
    for (const refspec of ["main:feature", "main:gh-ci/proof"]) {
      const pushed = push(refspec);
      expect(pushed.status, pushed.stderr).not.toBe(0);
      expect(pushed.stderr).toContain("pre-push: refused. The replay-case text in this push");
    }
    expect(ran()).toContain(`harvey-tsx src/cli/review-replay.ts --withheld-pushed ${head}`);
    expect(git("ls-remote", "origin", "refs/heads/feature", "refs/heads/gh-ci/proof")).toBe("");
  });

  it("does not start the check for a push that writes no case file", () => {
    const { commit, push, ran, refuse } = hooked();
    commit("x", "other.txt");
    refuse();
    const pushed = push("main:feature");
    expect(pushed.status, pushed.stderr).toBe(0);
    expect(ran()).not.toContain("harvey-tsx");
  });
});

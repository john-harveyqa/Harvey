import { execFile, execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { gitProbeRefusal } from "./git-probe.js";
import { gitRefusalSummary } from "./git-refusal.js";

// GitLab #1663: `git rev-parse` on a non-repository prints "fatal: not a git repository" to its
// stderr, which a probe that EXPECTS that answer must not forward. But git also fails for reasons
// the probe does not expect (dubious ownership, a corrupt .git); those must be surfaced, never read
// as "not a repository". The probes run in a real child because git inherits the parent's file
// descriptor 2, which an in-process spy never sees.
const TSX = join(import.meta.dirname, "../../tools/harvey-tsx");
const roots: string[] = [];
afterEach(() => { for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });

interface ProbeResult { stderr: string; stdout: string; failed: boolean }

function probe(moduleFile: string, call: string, target: (root: string) => string, env: NodeJS.ProcessEnv = {}): Promise<ProbeResult> {
  const root = mkdtempSync(join(tmpdir(), "harvey-git-probe-"));
  roots.push(root);
  const dir = target(root);
  const script = join(root, "probe.mjs");
  writeFileSync(script, `import * as m from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, moduleFile)).href)};\nprocess.stdout.write(String(${call}));\n`);
  return new Promise((resolve) => {
    execFile(TSX, [script, dir], { encoding: "utf8", env: { ...process.env, GIT_CEILING_DIRECTORIES: root, ...env } }, (error, stdout, stderr) => resolve({ stdout, stderr, failed: error !== null }));
  });
}

const nonRepo = (root: string): string => { const dir = join(root, "not-a-repo"); mkdirSync(dir); return dir; };
const repo = (root: string): string => { const dir = join(root, "repo"); mkdirSync(dir); execFileSync("git", ["init", "-q", dir]); return dir; };
// The target is reached through a symlink: git quotes the REAL path it resolved (on macOS the temp
// directory is itself `/var -> /private/var`), which is the string a naive replaceAll(dir) misses.
const linkedRepo = (root: string): string => { const dir = repo(root); const link = join(root, "link"); symlinkSync(dir, link); return link; };
// git's own test hook for the safe.directory refusal: the repository looks owned by someone else.
const DUBIOUS = { GIT_TEST_ASSUME_DIFFERENT_OWNER: "1" };

describe("git probes that expect 'not a repository' stay quiet (#1663)", () => {
  it("resolveScanScope on a non-git directory prints nothing on stderr", async () => {
    const r = await probe("scan-scope.ts", "(() => { const s = m.resolveScanScope(process.argv[2]); s.cleanup(); return 'ok'; })()", nonRepo);
    expect(r.stdout).toBe("ok");
    expect(r.stderr).not.toMatch(/fatal: not a git repository/);
  });

  it("isGitRepoRoot on a non-git directory is false and prints nothing on stderr", async () => {
    const r = await probe("secrets.ts", "m.isGitRepoRoot(process.argv[2])", nonRepo);
    expect(r.stdout).toBe("false");
    expect(r.stderr).not.toMatch(/fatal: not a git repository/);
  });
});

describe("git probes surface a git failure they did not expect (#1663)", () => {
  it("resolveScanScope still completes (exit 0) when git refuses, prints git's guidance, and carries the refusal in the scope", async () => {
    const r = await probe("scan-scope.ts", "(() => { const s = m.resolveScanScope(process.argv[2]); s.cleanup(); return JSON.stringify({ refusal: s.gitRefusal, dir: process.argv[2] }); })()", linkedRepo, DUBIOUS);
    expect(r.failed).toBe(false);
    const { refusal, dir } = JSON.parse(r.stdout) as { refusal: string; dir: string };
    expect(refusal).toBe("fatal: detected dubious ownership in repository at '(repo-wide)'");
    expect(refusal).not.toContain(dir);
    expect(refusal).not.toContain(realpathSync(dir));
    expect(r.stderr).toMatch(/dubious ownership/);
  });

  it("gitRepoRootStatus reports a refusal, not 'not a repository root', and says why on stderr", async () => {
    const r = await probe("git-probe.ts", "JSON.stringify(m.gitRepoRootStatus(process.argv[2]))", repo, DUBIOUS);
    expect(JSON.parse(r.stdout)).toMatchObject({ state: "refused", reason: expect.stringMatching(/dubious ownership/) });
    expect(r.stderr).toMatch(/dubious ownership/);
  });

  it("gitRepoRootStatus still says 'root' for a repository git reads normally", async () => {
    const r = await probe("git-probe.ts", "JSON.stringify(m.gitRepoRootStatus(process.argv[2]))", repo);
    expect(JSON.parse(r.stdout)).toEqual({ state: "root" });
  });
});

// 467-S4-1: git echoes a client's configuration value in its own error, so a credential planted in .git/config reached
// the operator log through the raw stderr write. The credential and the repository path must reach neither stderr nor
// the value the probe returns to its callers' summaries.
describe("a probe's stderr carries the redacted summary, not git's raw text (GitLab #2467)", () => {
  const CREDENTIAL = "lettersonlypassword";
  const credentialRepo = (root: string): string => {
    const dir = repo(root);
    execFileSync("git", ["config", "extensions.objectformat", `/srv/a: password: ${CREDENTIAL}`], { cwd: dir });
    return dir;
  };

  it("gitRepoRootStatus writes no part of a planted credential or the repository path to stderr", async () => {
    const r = await probe("git-probe.ts", "JSON.stringify(m.gitRepoRootStatus(process.argv[2]))", credentialRepo);
    expect(JSON.parse(r.stdout)).toMatchObject({ state: "refused" });
    expect(r.stderr.trim()).not.toBe("");
    expect(r.stderr).not.toContain(CREDENTIAL);
    expect(r.stderr).not.toContain("/srv/a");
    expect(r.stderr).toMatch(/^(?:fatal|error): /);
  });

  it("resolveScanScope writes no part of a planted credential to stderr and carries the same text in the scope", async () => {
    const r = await probe("scan-scope.ts", "(() => { const s = m.resolveScanScope(process.argv[2]); s.cleanup(); return JSON.stringify({ refusal: s.gitRefusal }); })()", credentialRepo);
    expect(r.failed).toBe(false);
    const { refusal } = JSON.parse(r.stdout) as { refusal: string };
    expect(refusal).not.toContain(CREDENTIAL);
    expect(r.stderr).not.toContain(CREDENTIAL);
    expect(r.stderr).not.toContain("/srv/a");
    expect(r.stderr.trim()).toBe(refusal);
  });
});

describe("gitProbeRefusal classifies only the expected failures as expected", () => {
  it("treats exit 128 with git's not-a-repository line, or a missing git binary, as expected", () => {
    expect(gitProbeRefusal({ status: 128, stderr: "fatal: not a git repository (or any of the parent directories): .git\n" })).toBeUndefined();
    expect(gitProbeRefusal({ code: "ENOENT" })).toBeUndefined();
  });

  it("returns git's own text for any other failure, including exit 128 for another reason", () => {
    expect(gitProbeRefusal({ status: 128, stderr: "fatal: detected dubious ownership in repository at '/x'\n" })).toMatch(/dubious ownership/);
    expect(gitProbeRefusal({ status: 1, stderr: "fatal: not a git repository\n" })).toMatch(/not a git repository/);
    expect(gitProbeRefusal({ message: "spawnSync git EPERM" })).toBe("spawnSync git EPERM");
  });
});

// GitLab #2444: git prints some paths unquoted, and a folder name can hold a space. The scrubber stopped at the first
// space and left the rest of the path ("(local path) Work/main/.git/config") in client text.
describe("gitRefusalSummary leaves no part of a local path in the text it returns", () => {
  const target = "/nonexistent-target-2444";
  it.each([
    ["at the end of the line", "fatal: bad config line 8 in file /Users/x/Client Work/main/.git/config", "fatal: bad config line 8 in file (local path)"],
    ["before git's colon and reason", "error: could not lock config file /Users/x/Client Work/.git/config: File exists", "error: could not lock config file (local path): File exists"],
    ["single-quoted", "fatal: unable to access '/Users/x/Client Work/.config/git/attributes': Permission denied", "fatal: unable to access '(repo-wide)': Permission denied"],
    ["double-quoted", "fatal: not a git repository: \"/Users/x/Client Work/.git/worktrees/w\"", "fatal: not a git repository: \"(local path)\""],
    ["as a Windows path", "fatal: bad config line 3 in file C:\\Users\\x\\Client Work\\repo\\.git\\config", "fatal: bad config line 3 in file (local path)"],
    ["with no space, as before", "fatal: bad config line 8 in file /abs/main/.git/config", "fatal: bad config line 8 in file (local path)"],
    // 413-R1-3, 413-S1-2: a quote or a colon and space inside a folder name, in each form git prints.
    ["with an apostrophe, after `in file`", "error: bad config line 3 in file /Users/x/John's Work/main/.git/config", "error: bad config line 3 in file (local path)"],
    ["with an apostrophe, single-quoted", "fatal: '/Users/x/John's Work/repo' does not appear to be a git repository", "fatal: '(repo-wide)' does not appear to be a git repository"],
    ["with double quotes, after `in file`", "fatal: bad config line 3 in file /Users/x/\"Beta\" Client/main/.git/config", "fatal: bad config line 3 in file (local path)"],
    ["with double quotes, single-quoted", "fatal: detected dubious ownership in repository at '/Users/x/\"Beta\" Client/repo'", "fatal: detected dubious ownership in repository at '(repo-wide)'"],
    ["with O'Brien, after `in file`", "fatal: bad config line 8 in file /Users/x/O'Brien Co/main/.git/config", "fatal: bad config line 8 in file (local path)"],
    ["with O'Brien, single-quoted", "fatal: detected dubious ownership in repository at '/Users/x/O'Brien Co/main'", "fatal: detected dubious ownership in repository at '(repo-wide)'"],
    ["with a colon and space, after `in file`", "fatal: bad config line 8 in file /Users/x/Client: Work/main/.git/config", "fatal: bad config line 8 in file (local path)"],
    ["with a colon and space, single-quoted", "warning: unable to access '/Users/x/Client: Work/.config/git/attributes': Permission denied", "warning: unable to access '(repo-wide)': Permission denied"],
    ["with a colon and space, before git's reason", "error: could not lock config file /Users/x/Client: Work/.git/config: File exists", "error: could not lock config file (local path): File exists"],
    // 413-S2-2: a JavaScript `.` stops at CR, U+2028 and U+2029; a folder name can hold them.
    ["with a carriage return, single-quoted", "fatal: detected dubious ownership in repository at '/Users/x/Client\rWork/main'", "fatal: detected dubious ownership in repository at '(repo-wide)'"],
    ["with U+2028, single-quoted", "warning: unable to access '/Users/x/Client Work/.config/git/attributes': Permission denied", "warning: unable to access '(repo-wide)': Permission denied"],
    ["with U+2029, single-quoted", "fatal: detected dubious ownership in repository at '/Users/x/Client Work/main'", "fatal: detected dubious ownership in repository at '(repo-wide)'"],
  ])("rewrites a path %s", (_where, refusal, summary) => {
    expect(gitRefusalSummary(refusal, target)).toBe(summary);
  });

  it("leaves /dev/null, a URL and a relative path alone", () => {
    const launcher = "client-git: this git (2.54) did not honour the configuration override channel (core.hooksPath read back as \"\", not /dev/null); Harvey runs no git command in a client checkout with it";
    expect(gitRefusalSummary(launcher, target)).toBe(launcher);
    const other = "fatal: unable to access https://example.invalid/acme/app.git/ and src/a b.ts";
    expect(gitRefusalSummary(other, target)).toBe(other);
  });

  // The scrubber only ever replaces text, and redaction still runs over what is left.
  it("still redacts a credential beside a rewritten path", () => {
    const summary = gitRefusalSummary("fatal: unable to access 'https://user:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/acme/app.git/': token for /Users/x/John's Work", target);
    expect(summary).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    expect(summary).not.toMatch(/John|Work/);
  });

  // 413-S2-1: a rewrite that runs to the last `: ` or the last matching quote can take a credential's key into the path
  // and leave its value outside. A client's own configuration value is echoed in git's first stderr line, so the text
  // after a path can be the client's. Letters-only values, which no shape rule recognises without their key.
  it.each([
    ["after git's `: `", "error: /Users/x/repo: password: lettersonlypassword", "lettersonlypassword"],
    ["after a double-quoted path", "error: invalid value for 'extensions.objectformat': '\"/srv/a\" password=\" lettersonlypassword'", "lettersonlypassword"],
    ["after a single-quoted path", "error: '/srv/a' token=' abcdefghijklmnopqrst", "abcdefghijklmnopqrst"],
    ["as an Authorization header", "error: /Users/x/repo: Authorization: Basic dXNlcjpsZXR0ZXJzb25seXBhc3N3b3Jk", "dXNlcjpsZXR0ZXJzb25seXBhc3N3b3Jk"],
  ])("redacts a credential whose key sits beside a rewritten path, %s", (_where, refusal, secret) => {
    const summary = gitRefusalSummary(refusal, target);
    expect(summary).not.toContain(secret);
    expect(summary).toContain("[REDACTED]");
    expect(summary).not.toMatch(/Users|srv/);
  });

  // 413-R3-1: redacting first can take a path's first chunk as a credential word's value, after which the rest of the
  // path is no longer seen as one. A client's configuration value, echoed by git, can put the word right before a path.
  const WORDS = ["token ", "password: ", "secret=", "Bearer "] as const;
  it.each(WORDS.flatMap((word) => [
    [`${word}before a quoted path`, `fatal: ${word}'/Users/x/Client Work/main' does not appear to be a git repository`],
    [`${word}before an unquoted path`, `error: ${word}/Users/x/Client Work/main/.git/config: Permission denied`],
  ]))("hides every part of a path that follows a credential word: %s", (_where, refusal) => {
    const summary = gitRefusalSummary(refusal, target);
    expect(summary).not.toMatch(/Users|Client|Work|main/);
    expect(summary).toMatch(/^(?:fatal|error): /);
  });

  // A quoted path holding `: ` with text right after its closing quote (a client's configuration value, echoed by git):
  // the closing quote has no delimiter after it, so the strict quoted rule finds no end (42 lines of the reviewers'
  // generated corpus leaked `Work/main` here since round 1, where main hid it).
  it("hides a quoted path that text follows with no space", () => {
    for (const refusal of ["fatal: '/Users/x/Client: Work/main'password=lettersonlypassword", "warning: unable to access '/Users/x/Client: Work/main'api_key=abcdefghijklmnopqrst"]) {
      expect(gitRefusalSummary(refusal, target)).not.toMatch(/Users|Client|Work|main|lettersonlypassword|abcdefghijklmnopqrst/);
    }
  });

  // GitLab #2461: git prints no reason after a path that ends its line ("invalid gitfile format: <path>"), so a ": " in a
  // folder name is not git's colon. The scrubber cut at the last ": " and kept the rest of the path.
  it.each([
    ["a gitfile path", "fatal: invalid gitfile format: /Users/x/Client: Work/repo/.git", "fatal: invalid gitfile format: (local path)"],
    ["a worktree gitdir", "fatal: not a git repository: /Users/x/Client: Work/main/.git/worktrees/w", "fatal: not a git repository: (local path)"],
    ["a folder name that ends the line", "fatal: invalid gitfile format: /Users/x/Client: Work", "fatal: invalid gitfile format: (local path)"],
    ["a Windows path", "fatal: not a git repository: C:\\Users\\x\\Client: Work\\repo\\.git", "fatal: not a git repository: (local path)"],
    ["several colons and spaces", "fatal: invalid gitfile format: /Users/x/A: B: C D/repo/.git", "fatal: invalid gitfile format: (local path)"],
    ["a colon and a tab", "fatal: invalid gitfile format: /Users/x/Client:\tWork/repo/.git", "fatal: invalid gitfile format: (local path)"],
  ])("removes an end-of-line path to the end, with ': ' in a folder name: %s", (_where, refusal, summary) => {
    expect(gitRefusalSummary(refusal, target)).toBe(summary);
  });

  // The other direction: a reason git prints after the path stays, whatever the folder is called.
  it.each([
    ["File exists", "error: could not lock config file /Users/x/Client: Work/.git/config: File exists", "error: could not lock config file (local path): File exists"],
    ["Permission denied", "error: cannot stat /Users/x/Client Work/main: Permission denied", "error: cannot stat (local path): Permission denied"],
    ["No such file or directory", "fatal: cannot chdir to /Users/x/Client: Work/main: No such file or directory", "fatal: cannot chdir to (local path): No such file or directory"],
    ["a reason with a full stop", "error: cannot stat /Users/x/a: Not a directory.", "error: cannot stat (local path): Not a directory."],
    // 416-R1-1: the wording of each platform's strerror table, which git prints after a failed read (`packed-refs`).
    ["macOS: Stale NFS file handle", "fatal: couldn't read /Users/x/Client: Work/.git/packed-refs: Stale NFS file handle", "fatal: couldn't read (local path): Stale NFS file handle"],
    ["macOS: Resource busy", "fatal: couldn't read /Users/x/Client Work/.git/packed-refs: Resource busy", "fatal: couldn't read (local path): Resource busy"],
    ["macOS: Disc quota exceeded", "fatal: couldn't read /Users/x/Client Work/.git/packed-refs: Disc quota exceeded", "fatal: couldn't read (local path): Disc quota exceeded"],
    ["Cannot allocate memory", "fatal: couldn't read /Users/x/Client Work/.git/packed-refs: Cannot allocate memory", "fatal: couldn't read (local path): Cannot allocate memory"],
    ["Linux: Structure needs cleaning", "fatal: couldn't read /Users/x/Client Work/.git/packed-refs: Structure needs cleaning", "fatal: couldn't read (local path): Structure needs cleaning"],
    ["Interrupted system call", "fatal: couldn't read /Users/x/Client Work/.git/packed-refs: Interrupted system call", "fatal: couldn't read (local path): Interrupted system call"],
  ])("keeps git's reason after a path: %s", (_reason, refusal, summary) => {
    expect(gitRefusalSummary(refusal, target)).toBe(summary);
  });

  // The list is exact: a folder name that only starts with, or sits inside, a reason's words is still path.
  it.each([
    "fatal: invalid gitfile format: /Users/x/Client: Work: Permission denied y",
    "fatal: invalid gitfile format: /Users/x/Client: Permission denied/repo/.git",
    "fatal: invalid gitfile format: /Users/x/Client: Permission denied Work",
    "fatal: invalid gitfile format: /Users/x/Client: Work: Permission denied/repo",
  ])("does not read a folder named like a reason as git's reason: %s", (refusal) => {
    expect(gitRefusalSummary(refusal, target)).not.toMatch(/Users|Client|Work|repo|\.git\b/);
  });

  // 416-S1-1: a folder name can hold the text "[REDACTED]", which the path rewrite must not take for a redaction it made.
  it.each([
    "fatal: not a git repository: /Users/x/Clientzq: Workzq [REDACTED]: Brienzq/.git",
    "error: /Users/x/Clientzq: Workzq [REDACTED] Brienzq: does not exist and --remove not passed",
    "fatal: not a git repository: /Users/x/Acme: Q4zq Workzq/repo/[REDACTED]: x",
  ])("hides a path whose folder name holds [REDACTED]: %s", (refusal) => {
    expect(gitRefusalSummary(refusal, target)).not.toMatch(/Users|Client|Work|Brien|Acme|Q4|repo/);
    expect(gitRefusalSummary(refusal, target)).toMatch(/^(?:fatal|error): /);
  });

  // Several paths in one line, in both orders: the cut for one must not leave another's tail.
  it.each([
    "error: could not lock config file /Users/x/Client: Work/a/.git/config: File exists, see /Users/y/Other: Dir/b/.git",
    "fatal: invalid gitfile format: /Users/x/Client: Work/a/.git and /Users/y/Other: Dir/b/.git: Permission denied",
    "fatal: invalid gitfile format: /Users/y/Other: Dir/b/.git and /Users/x/Client: Work/a/.git",
  ])("leaves no part of any of several paths on one line: %s", (refusal) => {
    expect(gitRefusalSummary(refusal, target)).not.toMatch(/Users|Client|Work|Other|Dir|\/a|\/b|\.git/);
  });

  // 413 round 3 (GitLab #2461): a quoted path whose folder name holds ": ", closed by a quote that a NEL, vertical tab or
  // form feed follows. Git prints none of them there itself: a client's configuration value echoed after the quote can.
  it.each([["NEL", "\u0085"], ["VT", "\u000b"], ["FF", "\u000c"]])("leaves no part of a quoted path with ': ' in a folder name before %s", (_name, mark) => {
    for (const after of ["", " x", "password=lettersonlypassword"]) {
      const summary = gitRefusalSummary(`fatal: detected dubious ownership in repository at '/Users/x/Client: Work/main'${mark}${after}`, target);
      expect(summary).not.toMatch(/Users|Client|Work|main|lettersonlypassword/);
      expect(summary).toMatch(/^fatal: detected dubious ownership|^fatal: \[REDACTED\]/);
    }
  });

  // When every reading agrees there is no overlap, and the ordinary rewrite stands; the withheld line is only for overlap.
  it("withholds only a line where a credential and a local path overlap", () => {
    expect(gitRefusalSummary("fatal: detected dubious ownership in repository at '/Users/x/Client Work/main'", target)).toBe("fatal: detected dubious ownership in repository at '(repo-wide)'");
    expect(gitRefusalSummary("fatal: token '/Users/x/Client Work/main' does not appear to be a git repository", target)).toBe("fatal: [REDACTED] (git's message named a local path beside a credential, so Harvey withholds it)");
  });
});

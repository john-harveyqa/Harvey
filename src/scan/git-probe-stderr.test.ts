import { execFile, execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { gitProbeRefusal } from "./git-probe.js";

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

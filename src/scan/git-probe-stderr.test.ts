import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

// GitLab #1663: `git rev-parse` on a non-repository prints "fatal: not a git repository" to its
// stderr, which a probe that EXPECTS that answer must not forward. The probes are exercised in a
// real child because git inherits the parent's file descriptor 2, which an in-process spy never sees.
const TSX = join(import.meta.dirname, "../../tools/harvey-tsx");
const roots: string[] = [];
afterEach(() => { for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true }); });

function probeStderr(moduleFile: string, call: string): Promise<{ stderr: string; stdout: string }> {
  const root = mkdtempSync(join(tmpdir(), "harvey-git-probe-"));
  roots.push(root);
  const nonRepo = join(root, "not-a-repo");
  mkdirSync(nonRepo);
  const script = join(root, "probe.mjs");
  writeFileSync(script, `import * as m from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, moduleFile)).href)};\nprocess.stdout.write(String(${call}));\n`);
  return new Promise((resolve, reject) => {
    execFile(TSX, [script, nonRepo], { encoding: "utf8", env: { ...process.env, GIT_CEILING_DIRECTORIES: root } }, (error, stdout, stderr) => (error ? reject(error) : resolve({ stdout, stderr })));
  });
}

describe("git probes that expect 'not a repository' stay quiet (#1663)", () => {
  it("resolveScanScope on a non-git directory prints nothing on stderr", async () => {
    const r = await probeStderr("scan-scope.ts", "(() => { const s = m.resolveScanScope(process.argv[2]); s.cleanup(); return 'ok'; })()");
    expect(r.stdout).toBe("ok");
    expect(r.stderr).not.toMatch(/fatal: not a git repository/);
  }, 120_000);

  it("isGitRepoRoot on a non-git directory is false and prints nothing on stderr", async () => {
    const r = await probeStderr("secrets.ts", "m.isGitRepoRoot(process.argv[2])");
    expect(r.stdout).toBe("false");
    expect(r.stderr).not.toMatch(/fatal: not a git repository/);
  }, 120_000);
});

import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// The line that ships (GitLab #1928): src/cli/escape-rate.ts builds the git argv and picks the
// default ref, which the library tests in src/escape-rate.test.ts never reach. A fake `git` and
// `glab` first on PATH record their argv; glab answers `[]` for every endpoint and git answers 7.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "escape-rate-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const gitCalls = join(scratch, "git.log");
const bin = join(scratch, "bin");
mkdirSync(bin);
writeFileSync(join(bin, "git"), `#!/bin/sh\necho "$*" >> "${gitCalls}"\necho 7\n`);
writeFileSync(join(bin, "glab"), "#!/bin/sh\necho '[]'\n");
chmodSync(join(bin, "git"), 0o755);
chmodSync(join(bin, "glab"), 0o755);

function cli(args: string[]): { code: number | null; stdout: string; stderr: string; git: string[] } {
  writeFileSync(gitCalls, "");
  const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/escape-rate.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` } });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, git: readFileSync(gitCalls, "utf8").split("\n").filter(Boolean) };
}

describe("escape-rate CLI (the shipping line)", () => {
  it("counts merges on the first-parent line of origin/main by default", () => {
    const r = cli(["--days", "7", "--json"]);
    expect(r.code, r.stderr).toBe(0);
    expect(r.git).toHaveLength(1);
    expect(r.git[0]).toMatch(/^rev-list --merges --first-parent --count --since=\S+ --until=\S+ origin\/main$/);
    expect((JSON.parse(r.stdout) as { mergeCount: number; ref: string }).mergeCount).toBe(7);
  });

  it("passes --ref through as the counted ref", () => {
    const r = cli(["--days", "7", "--json", "--ref", "release/x"]);
    expect(r.code, r.stderr).toBe(0);
    expect(r.git[0]).toMatch(/ release\/x$/);
  });
});

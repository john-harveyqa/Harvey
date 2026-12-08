import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// GitLab #2695, the line that ships: src/cli/reader-report.ts diffs two commits of a real repository and reads a
// manifest file, which the library tests in src/reader-report.test.ts never reach. The repository is a scratch one
// holding the !504 shape: a registry module changed, and the membrane test that imports it.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "reader-report-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const REGISTRY = "src/scan/mechanical-dependency-registry.ts";
const MEMBRANE = "src/scan/mechanical-context-membrane.test.ts";
const repo = join(scratch, "repo");
const git = (...args: string[]): string =>
  execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args], { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

mkdirSync(join(repo, "src/scan"), { recursive: true });
git("init", "-q");
writeFileSync(join(repo, REGISTRY), "export const a = 1;\n");
writeFileSync(join(repo, MEMBRANE), "import \"./mechanical-dependency-registry.js\";\n");
git("add", "-A");
git("commit", "-q", "-m", "base");
const base = git("rev-parse", "HEAD");
writeFileSync(join(repo, REGISTRY), "export const a = 2;\n");
git("commit", "-q", "-am", "change the registry");
const head = git("rev-parse", "HEAD");

const row = (edges: Record<string, string[]>) => ({ imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], digest: "d", ...edges });
const manifest = join(scratch, "manifest.json");
// The version is the one src/test-deps.ts parses; a bump makes the CLI exit 2 here, loudly.
writeFileSync(manifest, JSON.stringify({ version: 3, generator: "test", commit: "a".repeat(40), paths: { [REGISTRY]: "h" }, listings: {}, contents: {}, tests: { [MEMBRANE]: row({ imports: [REGISTRY] }) } }));

function cli(...args: string[]): { code: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/reader-report.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}
const report = (name: string, body: unknown): string => {
  const path = join(scratch, name);
  writeFileSync(path, JSON.stringify({ reader_report: body }));
  return path;
};
const common = ["--base", base, "--head", head, "--repo", repo, "--manifest", manifest];

describe("reader-report CLI (GitLab #2695)", () => {
  it("exits 1 naming the membrane test when the report leaves it out (the !504 shape)", () => {
    const r = cli("check", ...common, "--report", report("omitted.json", [{ file: REGISTRY, readers: [], broadReason: "hosted" }]));
    expect(r.code).toBe(1);
    expect(r.stderr).toContain(`FAIL     ${REGISTRY} <- ${MEMBRANE}: reader not in the report`);
  });

  it("exits 1 for a NOT RUN with no reason", () => {
    const r = cli("check", ...common, "--report", report("silent.json", [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN" }] }]));
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("NOT RUN without a reason");
  });

  it("exits 0 for a run reader, and for a NOT RUN with a reason it prints that reason", () => {
    expect(cli("check", ...common, "--report", report("run.json", [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "run", count: 21 }] }])).code).toBe(0);
    const r = cli("check", ...common, "--report", report("reasoned.json", [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN", reason: "local-yield refused, exit 75" }] }]));
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("NOT RUN  src/scan/mechanical-dependency-registry.ts <- src/scan/mechanical-context-membrane.test.ts: NOT RUN local-yield refused, exit 75");
  });

  it("prints a template listing the membrane test, and refuses a missing manifest or a bad ref with exit 2", () => {
    const t = cli("template", ...common);
    expect(t.code).toBe(0);
    expect(JSON.parse(t.stdout)).toEqual({ reader_report: [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN", reason: "" }], broadReason: "" }] });
    expect(cli("template", "--base", base, "--head", head, "--repo", repo, "--manifest", join(scratch, "absent.json")).code).toBe(2);
    expect(cli("template", "--base", "no-such-ref", "--head", head, "--repo", repo, "--manifest", manifest).code).toBe(2);
    expect(cli("check", ...common).code).toBe(2);
  });
});

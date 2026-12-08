import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { storedObjectsGit } from "../client-git.js";
import { runReaderReport, type ReaderReportDeps } from "../reader-report.js";
import { parseManifest, type Manifest } from "../test-deps.js";

// GitLab #2695, the run the CLI makes: refs resolved to commits in a real repository through the audited git runner,
// the diff between them, a manifest the run fetched (injected here: no network, none on disk), and the report. The
// repository is a scratch one holding the !504 shape (a registry module changed, and the membrane test that imports it)
// and a branch that adds a production file together with the test that imports it.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "reader-report-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const REGISTRY = "src/scan/mechanical-dependency-registry.ts";
const MEMBRANE = "src/scan/mechanical-context-membrane.test.ts";
const NEW_FILE = "src/scan/brand-new.ts";
const NEW_TEST = "src/scan/brand-new.test.ts";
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
const registryHead = git("rev-parse", "HEAD");
git("checkout", "-q", "-b", "adds", base);
writeFileSync(join(repo, NEW_FILE), "export const b = 1;\n");
writeFileSync(join(repo, NEW_TEST), "import \"./brand-new.js\";\n");
git("add", "-A");
git("commit", "-q", "-m", "add a file and its test");
const addsHead = git("rev-parse", "HEAD");
git("checkout", "-q", "main");

const row = (edges: Record<string, string[]>) => ({ imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], digest: "d", ...edges });
// The version is the one src/test-deps.ts parses; a bump makes parseManifest throw here, loudly.
const manifest: Manifest = parseManifest(JSON.stringify({ version: 3, generator: "test", commit: "a".repeat(40), paths: { [REGISTRY]: "h" }, listings: {}, contents: {}, tests: { [MEMBRANE]: row({ imports: [REGISTRY] }) } }));

async function check(head: string, report: unknown, options: { base?: string; main?: string; manifest?: Manifest | string } = {}) {
  const supplied = options.manifest ?? manifest;
  const deps: ReaderReportDeps = {
    git: storedObjectsGit(repo),
    manifest: async () => (typeof supplied === "string" ? { reason: supplied } : { manifest: supplied }),
    readReport: () => JSON.stringify({ reader_report: report }),
  };
  return runReaderReport({ mode: "check", base: options.base ?? base, head, main: options.main ?? "main", report: "report.json" }, deps);
}
const ok = (test: string, count = 3) => ({ test, status: "run", count });

describe("reader-report run (GitLab #2695)", () => {
  it("fails the !504 shape: the membrane test is missing, or NOT RUN with no reason, and passes once run or reasoned", async () => {
    const missing = await check(registryHead, [{ file: REGISTRY, readers: [] }]);
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain(`FAIL     ${REGISTRY} <- ${MEMBRANE}: reader not in the report`);
    const silent = await check(registryHead, [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN" }] }]);
    expect(silent.code).toBe(1);
    expect(silent.stderr.join("\n")).toContain("NOT RUN without a reason");
    expect((await check(registryHead, [{ file: REGISTRY, readers: [ok(MEMBRANE, 21)] }])).code).toBe(0);
    const reasoned = await check(registryHead, [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN", reason: "local-yield refused, exit 75" }] }]);
    expect(reasoned.code).toBe(0);
    expect(reasoned.stdout.join("\n")).toContain("NOT RUN local-yield refused, exit 75");
  });

  it("fails a branch that adds a production file and the test importing it when that test is missing from the report", async () => {
    const without = await check(addsHead, [{ file: NEW_FILE, readers: [] }, { file: NEW_TEST, readers: [] }]);
    expect(without.code).toBe(1);
    expect(without.stderr).toEqual([`FAIL     ${NEW_TEST} <- ${NEW_TEST}: reader not in the report`]);
    expect((await check(addsHead, [{ file: NEW_FILE, readers: [] }])).stderr).toContain(`FAIL     ${NEW_TEST}: no reader_report row for a changed file`);
    expect((await check(addsHead, [{ file: NEW_FILE, readers: [] }, { file: NEW_TEST, readers: [ok(NEW_TEST)] }])).code).toBe(0);
  });

  it("exits 2, not 0, when the change list is empty (--base equal to --head) in check and in template", async () => {
    const same = await check(base, []);
    expect(same.code).toBe(2);
    expect(same.stderr.join("\n")).toContain(`no changed files between --base ${base} (${base}) and --head ${base}`);
    const template = await runReaderReport({ mode: "template", base, head: base, main: "main" }, { git: storedObjectsGit(repo), manifest: async () => ({ manifest }), readReport: () => "" });
    expect(template.code).toBe(2);
    const swapped = await check(base, [], { base: registryHead });
    expect(swapped.code).toBe(2);
    expect(swapped.stderr.join("\n")).toContain("is not an ancestor of --head");
  });

  it("exits 2 for a ref that is not a commit, however it is spelled, and for a base that is not an ancestor of main", async () => {
    for (const ref of [REGISTRY, "no-such-ref", "--output=x", `${base}..${registryHead}`, "HEAD:src/scan"]) {
      const refused = await check(registryHead, [], { base: ref });
      expect({ ref, code: refused.code }).toEqual({ ref, code: 2 });
    }
    const notAncestor = await check(registryHead, [], { base: registryHead, main: "adds" });
    expect(notAncestor.code).toBe(2);
    expect(notAncestor.stderr.join("\n")).toContain("is not an ancestor of --main adds");
  });

  it("diffs the two 40-hex shas the runner resolved, never the spelling it was given", async () => {
    const calls: string[][] = [];
    const real = storedObjectsGit(repo);
    const deps: ReaderReportDeps = { git: (args) => { calls.push([...args]); return real(args); }, manifest: async () => ({ manifest }), readReport: () => JSON.stringify([{ file: REGISTRY, readers: [ok(MEMBRANE)] }]) };
    const result = await runReaderReport({ mode: "check", base: "main~1", head: "main", main: "main", report: "r.json" }, deps);
    expect(result.code).toBe(0);
    expect(calls.filter((c) => c[0] === "rev-parse")).toEqual([
      ["rev-parse", "--verify", "--end-of-options", "main~1^{commit}"],
      ["rev-parse", "--verify", "--end-of-options", "main^{commit}"],
      ["rev-parse", "--verify", "--end-of-options", "main^{commit}"],
    ]);
    expect(calls.find((c) => c[0] === "diff")).toEqual(["diff", "--name-only", "--no-renames", "--diff-filter=d", "-z", base, registryHead]);
  });

  it("exits 2 when no verified manifest could be fetched, and never reads one from the checkout", async () => {
    writeFileSync(join(repo, "manifest.json"), "{}");
    const none = await check(registryHead, [{ file: REGISTRY, readers: [] }], { manifest: "no credential" });
    expect(none.code).toBe(2);
    expect(none.stderr.join("\n")).toContain("no manifest: no credential");
  });
});

describe("reader-report CLI usage (GitLab #2695)", () => {
  const cli = (...args: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/reader-report.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000 });

  it("exits 2 naming what it needs when a mode or a ref is missing, and refuses a second positional and an unknown flag", () => {
    const bare = cli();
    expect(bare.status).toBe(2);
    expect(bare.stderr).toContain("--base and --head are required");
    expect(cli("check", "--base", "a", "--head", "b").stderr).toContain("check needs --report");
    const second = cli("check", "stray-positional-path");
    expect(second.status).toBe(2);
    expect(second.stderr).toContain("Unexpected positional argument: stray-positional-path");
    expect(cli("check", "--manifest", "m.json").status).toBe(2);
  });
});

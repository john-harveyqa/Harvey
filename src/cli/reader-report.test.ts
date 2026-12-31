import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./ci-context-test-support.js";
import { storedObjectsGit } from "../client-git.js";
import { runningCodeRefusal, runReaderReport, type FileReaders, type ReaderReportDeps } from "../reader-report.js";
import { importClosure } from "../review-scope.js";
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
git("checkout", "-q", "-b", "deletes", base);
git("rm", "-q", REGISTRY);
git("commit", "-q", "-m", "delete the registry");
const deletesHead = git("rev-parse", "HEAD");
git("checkout", "-q", "main");

const row = (edges: Record<string, string[]>) => ({ imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], digest: "d", ...edges });
// The version is the one src/test-deps.ts parses; a bump makes parseManifest throw here, loudly.
const manifest: Manifest = parseManifest(JSON.stringify({ version: 3, generator: "test", commit: base, paths: { [REGISTRY]: "h" }, listings: {}, contents: {}, tests: { [MEMBRANE]: row({ imports: [REGISTRY] }) } }));

async function check(head: string, report: unknown, options: { base?: string; main?: string; manifest?: Manifest | string } = {}) {
  const supplied = options.manifest ?? manifest;
  const deps: ReaderReportDeps = {
    git: storedObjectsGit(repo),
    manifest: async () => (typeof supplied === "string" ? { reason: supplied } : { manifest: supplied }),
    readReport: () => JSON.stringify({ reader_report: report }),
    freshness: async () => ({ red: null }),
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

  it("fails a branch that deletes a file an unchanged test reads when that test is missing from the report, and needs no self-reader for the deleted path", async () => {
    const without = await check(deletesHead, [{ file: REGISTRY, readers: [] }]);
    expect(without.code).toBe(1);
    expect(without.stderr).toEqual([`FAIL     ${REGISTRY} <- ${MEMBRANE}: reader not in the report`]);
    expect((await check(deletesHead, [])).stderr).toEqual([`FAIL     ${REGISTRY}: no reader_report row for a changed file`]);
    expect((await check(deletesHead, [{ file: REGISTRY, readers: [ok(MEMBRANE)] }])).code).toBe(0);
  });

  it("exits 2, not 0, when the change list is empty (--base equal to --head) in check and in template", async () => {
    const same = await check(base, []);
    expect(same.code).toBe(2);
    expect(same.stderr.join("\n")).toContain(`no changed files between --base ${base} (${base}) and --head ${base}`);
    const template = await runReaderReport({ mode: "template", base, head: base, main: "main" }, { git: storedObjectsGit(repo), manifest: async () => ({ manifest }), readReport: () => "", freshness: async () => ({ red: null }) });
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
    const deps: ReaderReportDeps = { git: (args) => { calls.push([...args]); return real(args); }, manifest: async () => ({ manifest }), readReport: () => JSON.stringify([{ file: REGISTRY, readers: [ok(MEMBRANE)] }]), freshness: async () => ({ red: null }) };
    const result = await runReaderReport({ mode: "check", base: "main~1", head: "main", main: "main", report: "r.json" }, deps);
    expect(result.code).toBe(0);
    expect(calls.filter((c) => c[0] === "rev-parse")).toEqual([
      ["rev-parse", "--verify", "--end-of-options", "main~1^{commit}"],
      ["rev-parse", "--verify", "--end-of-options", "main^{commit}"],
      ["rev-parse", "--verify", "--end-of-options", "main^{commit}"],
    ]);
    expect(calls.find((c) => c[0] === "diff")).toEqual(["diff", "--name-only", "--no-renames", "-z", base, registryHead]);
  });

  it("exits 2 when no verified manifest could be fetched, and never reads one from the checkout", async () => {
    writeFileSync(join(repo, "manifest.json"), "{}");
    const none = await check(registryHead, [{ file: REGISTRY, readers: [] }], { manifest: "no credential" });
    expect(none.code).toBe(2);
    expect(none.stderr.join("\n")).toContain("no manifest: no credential");
  });
});

describe("the template names every reader the check requires (GitLab #3330)", () => {
  const WHOLE = "src/whole-tree.test.ts";
  const SPAWNER = "src/python-child.test.ts";
  const LISTER = "src/scan/lister.test.ts";
  const wide: Manifest = parseManifest(JSON.stringify({ ...manifest, tests: { ...manifest.tests, [WHOLE]: row({ content: ["src"] }), [SPAWNER]: row({ opaque: ["python3"] }), [LISTER]: row({ lists: ["src/scan"] }) } }));

  async function run(mode: "check" | "template", head: string, report = "") {
    return runReaderReport({ mode, base, head, main: "main", report: "report.json" }, { git: storedObjectsGit(repo), manifest: async () => ({ manifest: wide }), readReport: () => report, freshness: async () => ({ red: null }) });
  }

  it("lists under readers or broadReaders exactly what an empty report is failed for, and the filled skeleton passes", async () => {
    for (const head of [registryHead, addsHead, deletesHead]) {
      const printed = await run("template", head);
      const rows = (JSON.parse(printed.stdout.join("\n")) as { reader_report: FileReaders[] }).reader_report;
      const listed = rows.flatMap((r) => [...r.readers.map((e) => e.test), ...(r.broadReaders ?? [])].map((test) => `${r.file} <- ${test}`));
      const required = (await run("check", head, JSON.stringify(rows.map((r) => ({ file: r.file, readers: [] }))))).stderr.map((line) => line.slice("FAIL     ".length).split(":")[0]!);
      expect(listed.sort()).toEqual(required.sort());
      expect(rows.flatMap((r) => r.broadReaders ?? [])).toContain(WHOLE);
      const left = rows.reduce((sum, r) => sum + (r.broadReaders ?? []).length, 0);
      expect(printed.stderr.join("\n")).toContain(`${left} broad reader(s) left under`);
      const filled = rows.map((r) => ({ ...r, broadReason: "hosted", readers: r.readers.map((e) => ({ ...e, reason: "hosted" })) }));
      expect((await run("check", head, JSON.stringify(filled))).code).toBe(0);
    }
  });

  it("requires the test that lists a deleted file's directory", async () => {
    const without = await run("check", deletesHead, JSON.stringify([{ file: REGISTRY, readers: [ok(MEMBRANE)], broadReason: "hosted" }]));
    expect(without.stderr).toEqual([`FAIL     ${REGISTRY} <- ${LISTER}: reader not in the report`]);
  });
});

describe("reader-report CLI usage (GitLab #2695)", () => {
  const cli = (...args: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/reader-report.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: cleanCiEnv() });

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

  // GitLab #4078: the launcher's refusal was thrown out of main, so node exited 1, the code of a failed report. A stand-in
  // git makes the launcher refuse whatever git is installed.
  it("exits 2 saying it could not answer, not 1, when something throws on the way", () => {
    const bin = join(scratch, "refusing-git");
    mkdirSync(bin);
    writeFileSync(join(bin, "git"), '#!/bin/sh\nif [ "$1" = version ]; then echo "git version 2.43.0"; exit 0; fi\nexit 128\n', { mode: 0o755 });
    for (const mode of ["check", "template"]) {
      const run = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/reader-report.ts"), mode, "--base", "a", "--head", "b", "--report", "r.json"], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...cleanCiEnv(), PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` } });
      expect({ mode, status: run.status }).toEqual({ mode, status: 2 });
      expect(run.stderr).toContain("reader-report: could not answer: client-git:");
    }
  });
});

describe("the code the tool runs must be HEAD's of its checkout (GitLab #2695, 508-S2-1)", () => {
  // A scratch checkout holding a copy of the tool's closure: the CLI, the library it imports, and a tsconfig.
  const gate = join(scratch, "gate");
  const gateGit = (...args: string[]): string =>
    execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args], { cwd: gate, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  mkdirSync(join(gate, "src/cli"), { recursive: true });
  gateGit("init", "-q");
  writeFileSync(join(gate, "src/cli/tool.ts"), 'import "../lib.js";\n');
  writeFileSync(join(gate, "src/lib.ts"), "export const x = 1;\n");
  writeFileSync(join(gate, "tsconfig.json"), "{}\n");
  gateGit("add", "-A");
  gateGit("commit", "-q", "-m", "tool");
  const refusal = (): string | undefined => runningCodeRefusal(gate, "src/cli/tool.ts", storedObjectsGit(gate));

  it("is silent for a clean checkout, and names an uncommitted edit, a staged edit and an untracked imported file", () => {
    expect(refusal()).toBeUndefined();
    writeFileSync(join(gate, "src/lib.ts"), "export const x = 2;\n");
    expect(refusal()).toContain("differing: src/lib.ts");
    gateGit("add", "src/lib.ts");
    expect(refusal()).toContain("differing: src/lib.ts");
    gateGit("commit", "-q", "-m", "commit the edit");
    expect(refusal()).toBeUndefined();
    writeFileSync(join(gate, "src/extra.ts"), "export const y = 1;\n");
    writeFileSync(join(gate, "src/lib.ts"), 'import "./extra.js";\nexport const x = 2;\n');
    expect(refusal()).toContain("src/extra.ts");
    gateGit("checkout", "--", "src/lib.ts");
    rmSync(join(gate, "src/extra.ts"));
    expect(refusal()).toBeUndefined();
  });

  it("refuses an uncommitted edit to the tsconfig tsx compiles with", () => {
    writeFileSync(join(gate, "tsconfig.json"), '{"compilerOptions":{"paths":{"x":["./y"]}}}\n');
    expect(refusal()).toContain("differing: tsconfig.json");
    gateGit("checkout", "--", "tsconfig.json");
    expect(refusal()).toBeUndefined();
  });

  it("makes the real CLI exit 2 on an edited copy of its own closure, and runs on the clean copy", () => {
    // The CLI and every module it imports, copied into a scratch repository of their own, so an edit there is not an edit of this checkout.
    const copy = join(scratch, "copy");
    const closure = importClosure("src/cli/reader-report.ts", (path) => { try { return readFileSync(join(REPO_ROOT, path), "utf8"); } catch { return undefined; } });
    for (const file of [...closure, "tsconfig.json", "package.json"]) {
      mkdirSync(dirname(join(copy, file)), { recursive: true });
      copyFileSync(join(REPO_ROOT, file), join(copy, file));
    }
    symlinkSync(join(REPO_ROOT, "node_modules"), join(copy, "node_modules"));
    const copyGit = (...args: string[]): string =>
      execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args], { cwd: copy, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
    copyGit("init", "-q");
    writeFileSync(join(copy, ".gitignore"), "node_modules\n");
    copyGit("add", "-A");
    copyGit("commit", "-q", "-m", "copy");
    const run = () => spawnSync(process.execPath, ["--import", "tsx", join(copy, "src/cli/reader-report.ts"), "template", "--base", "no-such-ref", "--head", "no-such-ref"], { cwd: copy, encoding: "utf8", env: cleanCiEnv(), timeout: 25_000 });
    const clean = run();
    expect(clean.stderr).toContain("does not resolve to a commit");
    expect({ status: clean.status, refused: clean.stderr.includes("not HEAD's") }).toEqual({ status: 2, refused: false });
    expect(clean.stderr).toContain("does not resolve to a commit");
    writeFileSync(join(copy, "src/reader-report.ts"), `${readFileSync(join(copy, "src/reader-report.ts"), "utf8")}\nexport const edited = true;\n`);
    const edited = run();
    expect(edited.status).toBe(2);
    expect(edited.stderr).toContain("not HEAD's");
    expect(edited.stderr).toContain("differing: src/reader-report.ts");
  });

  it("refuses a --repo checkout named by a ref instead of a 40-hex sha", () => {
    const named = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/reader-report.ts"), "template", "--base", "a", "--head", "HEAD", "--repo", repo], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: cleanCiEnv() });
    expect(named.status).toBe(2);
    expect(named.stderr).toContain("--head must be a 40-hex sha");
  });
});

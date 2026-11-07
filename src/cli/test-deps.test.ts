import { spawn, spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildManifest, emptyEdges, manifestJson, parseManifest } from "../test-deps.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const created: string[] = [];
afterEach(() => { for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/**
 * The CLI through the guarded launcher, with every selection-relevant variable cleared first. The
 * trace and registry-version overrides are cleared too: a traced CI run that publishes under a probe
 * version otherwise leaks that version into the child and the asserted URL (MEASURED 2026-11-01,
 * MR !131 pipeline 3013480365).
 */
function cli(args: string[], env: Record<string, string> = {}): { code: number | null; stdout: string; stderr: string } {
  const clean = { ...process.env };
  for (const key of Object.keys(clean)) if (key.startsWith("CI_") || key.startsWith("HARVEY_TEST_SELECTION")) delete clean[key];
  delete clean.HARVEY_TEST_DEPS_TRACE;
  delete clean.HARVEY_TEST_DEPS_PACKAGE_VERSION;
  const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args], { cwd: ROOT, encoding: "utf8", env: { ...clean, ...env } });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

/**
 * A one-commit git repo with one light test whose manifest row reads data.txt, so the selector's
 * diff is exercised against a tree this test controls. The node_modules symlink (how vitest is
 * reached) and the manifest are ignored, so neither shows up as an untracked path. The manifest is
 * traced "at" the fixture's own commit, as a published one is at main's.
 */
function fixtureRepo(): { root: string; manifest: string; commit: string } {
  const root = mkdtempSync(join(tmpdir(), "harvey-test-deps-fixture-"));
  created.push(root);
  symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
  writeFileSync(join(root, ".gitignore"), "node_modules\nmanifest.json\n");
  writeFileSync(join(root, "data.txt"), "one\n");
  writeFileSync(join(root, "a.test.ts"), 'import { it } from "vitest";\nit("reads data.txt", () => {});\n');
  for (const args of [["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]]) {
    const result = spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
    if (result.status !== 0) throw new Error(`git ${args[0]} failed: ${result.stderr}`);
  }
  const commit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).stdout.trim();
  const edges = { ...emptyEdges(), imports: ["a.test.ts"], reads: ["data.txt"] };
  const manifest = buildManifest({ "a.test.ts": { ...edges, digest: "" } }, root, new Set([".gitignore", "a.test.ts", "data.txt"]), "fixture", commit);
  const path = join(root, "manifest.json");
  writeFileSync(path, manifestJson(manifest));
  return { root, manifest: path, commit };
}

/** The fixture manifest with its row's read edge removed by hand, digest left as traced. */
function tamperedManifest(): { root: string; path: string } {
  const { root, manifest } = fixtureRepo();
  const parsed = parseManifest(readFileSync(manifest, "utf8"));
  parsed.tests["a.test.ts"]!.reads = [];
  const path = join(root, "tampered.json");
  writeFileSync(path, JSON.stringify(parsed));
  return { root, path };
}

describe("test-deps CLI (GitLab #1603)", () => {
  it("is full before reading any diff on a schedule, on the default branch, and with no base at all", () => {
    expect(cli(["select"], { CI_PIPELINE_SOURCE: "schedule", CI_MERGE_REQUEST_DIFF_BASE_SHA: "abc" })).toMatchObject({ code: 0, stdout: "test selection: FULL: scheduled pipeline\n" });
    expect(cli(["select"], { CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_SELECTION_BASE: "HEAD" })).toMatchObject({ code: 0, stdout: "test selection: FULL: pipeline on the default branch main\n" });
    expect(cli(["select"])).toMatchObject({ code: 0, stdout: "test selection: FULL: no selection base (not a merge-request pipeline and HARVEY_TEST_SELECTION_BASE unset)\n" });
  });

  it("a missing manifest that cannot be fetched is full, naming both reasons", () => {
    // With every CI_ variable cleared there is no job token and no project id, so nothing is fetched.
    const missing = cli(["select", "--base", "HEAD", "--manifest", join(tmpdir(), "harvey-no-such-manifest.json")]);
    expect(missing).toMatchObject({ code: 0 });
    expect(missing.stdout).toMatch(/^test selection: FULL: .*harvey-no-such-manifest\.json is missing; no project id \(CI_PROJECT_ID or HARVEY_GITLAB_PROJECT_ID\)\n$/);
    // A manifest of an older version is not a usable measurement either: full, with the reason, never a crash.
    const dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-cli-"));
    created.push(dir);
    const old = join(dir, "manifest-v2.json");
    writeFileSync(old, JSON.stringify({ version: 2, paths: {}, listings: {}, contents: {}, tests: {} }));
    const stale = cli(["select", "--base", "HEAD", "--manifest", old]);
    expect(stale.code).toBe(0);
    expect(stale.stdout).toMatch(/^test selection: FULL: .*manifest-v2\.json is unreadable: test-deps manifest version 2 is not 3; no project id/);
    expect(cli(["--check", "--manifest", old]).code).toBe(1);
  });

  it("a fetch that reaches an unreachable or unauthorized artifact is full with the HTTP status, and `fetch` exits 1", () => {
    // A project id with a token that no GitLab accepts: the request is made and refused, never trusted.
    const env = { HARVEY_GITLAB_PROJECT_ID: "87481294", GITLAB_TOKEN: "not-a-real-token", CI_API_V4_URL: "https://gitlab.com/api/v4" };
    const path = join(tmpdir(), "harvey-no-such-manifest.json");
    const missing = cli(["select", "--base", "HEAD", "--manifest", path], env);
    expect(missing.code).toBe(0);
    expect(missing.stdout).toMatch(/^test selection: FULL: .* is missing; GET https:\/\/gitlab\.com\/api\/v4\/projects\/87481294\/packages\/generic\/test-deps-manifest\/main\/test-deps-manifest\.json\.gz (returned HTTP \d{3}|failed: )/);
    expect(cli(["fetch", "--manifest", path], env).code).toBe(1);
    expect(existsSync(path)).toBe(false);
  });

  // GitLab #1688: the `main` version is refused in code off the default branch, before any request is made.
  it("refuses to publish the `main` version from a traced merge-request pipeline, before any request", () => {
    const { manifest } = fixtureRepo();
    const env = { HARVEY_GITLAB_PROJECT_ID: "87481294", GITLAB_TOKEN: "not-a-real-token", CI_API_V4_URL: "https://gitlab.com/api/v4", CI: "true", CI_COMMIT_BRANCH: "feature/x", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_DEPS_TRACE: "1" };
    const refused = cli(["publish", "--manifest", manifest], env);
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain("test-deps: nothing published: refusing to publish test-deps-manifest/main from branch feature/x: only a pipeline on the default branch publishes that version");
    expect(refused.stderr).not.toContain("PUT ");
  });

  it("a manifest with an edge removed fails --check and makes the selection full", () => {
    const { root, path } = tamperedManifest();
    const check = cli(["--check", "--root", root, "--manifest", path]);
    expect(check.code).toBe(1);
    expect(check.stderr).toContain("row digest mismatch (edited by hand?): a.test.ts");
    expect(check.stderr).toContain("manifest is stale");
    const select = cli(["select", "--base", "HEAD", "--root", root, "--manifest", path]);
    expect(select.code).toBe(0);
    expect(select.stdout).toMatch(/\ntest selection: FULL: manifest is stale \(/);
  });

  // `pnpm verify:changed` selects against the merge base with the developer's edits still
  // uncommitted, so the diff must be base..working-tree plus untracked files, not base..HEAD.
  it("diffs the working tree: an uncommitted edit and an untracked file are both changed paths", () => {
    const { root, manifest, commit } = fixtureRepo();
    const args = ["select", "--base", "HEAD", "--root", root, "--manifest", manifest];
    expect(cli(args)).toMatchObject({ code: 0, stdout: `test selection: manifest traced at ${commit}; selecting against --base HEAD\ntest selection: FULL: no changed paths against the base\n` });
    appendFileSync(join(root, "data.txt"), "two\n");
    const edited = cli(args).stdout;
    expect(edited).toContain("test selection: 1 of 1 light-suite files (base HEAD, 1 changed paths)");
    expect(edited).toContain("a.test.ts <- data.txt (read at runtime)");
    writeFileSync(join(root, "extra.txt"), "");
    expect(cli(args).stdout).toContain("test selection: FULL: extra.txt changed and no light-suite test depends on it");
  });

  // GitLab #1688: the manifest names the commit it was traced at. When HEAD descends from it the
  // selection diffs against that commit, so everything that landed since the trace is selected too;
  // when HEAD does not, the given base is used and the receipts decide (stale through a path the
  // diff does not name is FULL).
  it("selects against the manifest's own commit when it is an ancestor of HEAD, and against the base otherwise", () => {
    const { root, manifest, commit } = fixtureRepo();
    const git = (args: string[]) => spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
    appendFileSync(join(root, "data.txt"), "two\n");
    git(["commit", "-qam", "data"]);
    const descendant = cli(["select", "--root", root, "--manifest", manifest], { HARVEY_TEST_SELECTION_BASE: "HEAD" });
    expect(descendant.stdout).toContain(`manifest traced at ${commit}; an ancestor of HEAD, so selecting against it`);
    expect(descendant.stdout).toContain("manifest is stale for 1 row(s), all through paths in this change; they are selected");
    expect(descendant.stdout).toContain(`1 of 1 light-suite files (base ${commit}, 1 changed paths)`);
    // Rewrite history so HEAD no longer descends from the manifest's commit: the given base is used,
    // and the receipt for data.txt (now "two", not the traced "one") is stale through a path the
    // diff does not name, so the run is FULL.
    git(["checkout", "-q", "--orphan", "rewritten"]);
    git(["commit", "-qam", "rewritten root"]);
    const unrelated = cli(["select", "--root", root, "--manifest", manifest], { HARVEY_TEST_SELECTION_BASE: "HEAD" });
    expect(unrelated.stdout).toContain(`manifest traced at ${commit}; not an ancestor of HEAD, so selecting against HEAD`);
    expect(unrelated.stdout).toContain("test selection: FULL: manifest is stale (dependency changed: data.txt)");
  });

  it("refuses contradictory arguments", () => {
    expect(cli(["--check", "run"])).toMatchObject({ code: 1, stderr: "--check takes no command, --full or --base\n" });
    expect(cli(["generate", "--base", "HEAD"])).toMatchObject({ code: 1, stderr: "--base is only valid with select or run\n" });
    expect(cli(["--bogus"])).toMatchObject({ code: 1, stderr: "unknown argument --bogus\n" });
  });

  // GitLab #1530: a signalled `test-deps run` left its vitest workers running (PPID 1) for close to an
  // hour, because the blocking spawn it ran vitest under dies on the signal with the child still alive.
  // Only processes THIS test started are ever signalled: the fixture's test records its own pids.
  it.each(["SIGTERM", "SIGINT"] as const)("a %s to a running `run` stops the vitest workers and the test's own children before it exits", async (signal) => {
    const fixture = fixtureRepo();
    // vitest resolves its root through the /var -> /private/var symlink, so a file filter spelled with the unresolved path matches nothing.
    const root = realpathSync(fixture.root);
    const manifest = fixture.manifest;
    const pidFile = join(root, "pids.json");
    writeFileSync(join(root, "a.test.ts"), [
      'import { spawn } from "node:child_process";',
      'import { writeFileSync } from "node:fs";',
      'import { it } from "vitest";',
      'it("holds a worker and a child open", async () => {',
      '  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });',
      `  writeFileSync(${JSON.stringify(pidFile)}, JSON.stringify([process.pid, process.ppid, child.pid]));`,
      "  await new Promise((resolve) => setTimeout(resolve, 120000));",
      "});",
      "",
    ].join("\n"));
    const clean = { ...process.env };
    for (const key of Object.keys(clean)) if (key.startsWith("CI_") || key.startsWith("HARVEY_TEST_SELECTION")) delete clean[key];
    // Its own process group, so the signal below reaches only the launcher, the way a supervisor signals the verify entry point.
    const entry = spawn(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), "run", "--base", "HEAD", "--root", root, "--manifest", manifest], { cwd: root, env: clean, stdio: ["ignore", "pipe", "pipe"], detached: true });
    let output = "";
    entry.stdout!.on("data", (chunk: Buffer) => { output += chunk; });
    entry.stderr!.on("data", (chunk: Buffer) => { output += chunk; });
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done) => entry.on("exit", (code, sig) => done({ code, signal: sig })));
    const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
    let pids: number[] = [];
    try {
      const deadline = Date.now() + 40000;
      while (!existsSync(pidFile) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
      expect(existsSync(pidFile), `the fixture test never started; the run printed: ${output}`).toBe(true);
      pids = JSON.parse(readFileSync(pidFile, "utf8")) as number[];
      expect(pids.every(alive)).toBe(true);
      process.kill(entry.pid!, signal);
      const result = await Promise.race([exited, new Promise<null>((r) => setTimeout(() => r(null), 20000))]);
      expect(result, "the entry point did not exit after the signal").not.toBeNull();
      // 128 + signal number is what a shell reports; a bare re-kill reports `signal` instead. Either is "died of the signal".
      expect(result!.code === (signal === "SIGTERM" ? 143 : 130) || result!.signal === signal).toBe(true);
      const settle = Date.now() + 5000;
      while (pids.some(alive) && Date.now() < settle) await new Promise((r) => setTimeout(r, 100));
      expect(pids.filter(alive), "processes from the run that survived its exit").toEqual([]);
    } finally {
      for (const pid of pids) if (alive(pid)) try { process.kill(pid, "SIGKILL"); } catch { /* already gone */ }
      if (entry.exitCode === null && entry.signalCode === null) try { process.kill(entry.pid!, "SIGKILL"); } catch { /* already gone */ }
    }
  }, 90000);
});

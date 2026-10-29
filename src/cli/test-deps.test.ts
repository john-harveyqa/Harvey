import { spawnSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildManifest, emptyEdges, MANIFEST_PATH, manifestJson, parseManifest } from "../test-deps.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const created: string[] = [];
afterEach(() => { for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/** The CLI through the guarded launcher, with every selection-relevant variable cleared first. */
function cli(args: string[], env: Record<string, string> = {}): { code: number | null; stdout: string; stderr: string } {
  const clean = { ...process.env };
  for (const key of Object.keys(clean)) if (key.startsWith("CI_") || key.startsWith("HARVEY_TEST_SELECTION")) delete clean[key];
  const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args], { cwd: ROOT, encoding: "utf8", env: { ...clean, ...env } });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

/**
 * A one-commit git repo with one light test whose manifest row reads data.txt, so the selector's
 * diff is exercised against a tree this test controls. The node_modules symlink (how vitest is
 * reached) and the manifest are ignored, so neither shows up as an untracked path.
 */
function fixtureRepo(): { root: string; manifest: string } {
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
  const edges = { ...emptyEdges(), imports: ["a.test.ts"], reads: ["data.txt"] };
  const manifest = buildManifest({ "a.test.ts": { ...edges, digest: "" } }, root, new Set([".gitignore", "a.test.ts", "data.txt"]), "fixture");
  const path = join(root, "manifest.json");
  writeFileSync(path, manifestJson(manifest));
  return { root, manifest: path };
}

function tamperedManifest(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-cli-"));
  created.push(dir);
  const manifest = parseManifest(readFileSync(join(ROOT, MANIFEST_PATH), "utf8"));
  const [test, row] = Object.entries(manifest.tests).find(([, r]) => r.reads.length > 0)!;
  row.reads = row.reads.slice(1);
  const path = join(dir, "manifest.json");
  writeFileSync(path, JSON.stringify(manifest));
  return `${path}#${test}`;
}

describe("test-deps CLI (GitLab #1603)", () => {
  it("is full before reading any diff on a schedule, on the default branch, and with no base at all", () => {
    expect(cli(["select"], { CI_PIPELINE_SOURCE: "schedule", CI_MERGE_REQUEST_DIFF_BASE_SHA: "abc" })).toMatchObject({ code: 0, stdout: "test selection: FULL: scheduled pipeline\n" });
    expect(cli(["select"], { CI_PIPELINE_SOURCE: "push", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", HARVEY_TEST_SELECTION_BASE: "HEAD" })).toMatchObject({ code: 0, stdout: "test selection: FULL: pipeline on the default branch main\n" });
    expect(cli(["select"])).toMatchObject({ code: 0, stdout: "test selection: FULL: no selection base (not a merge-request pipeline and HARVEY_TEST_SELECTION_BASE unset)\n" });
  });

  it("a missing manifest is full", () => {
    const missing = cli(["select", "--base", "HEAD", "--manifest", join(tmpdir(), "harvey-no-such-manifest.json")]);
    expect(missing).toMatchObject({ code: 0 });
    expect(missing.stdout).toMatch(/^test selection: FULL: .*harvey-no-such-manifest\.json is missing\n$/);
    // A manifest of an older version is not a usable measurement either: full, with the reason, never a crash.
    const dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-cli-"));
    created.push(dir);
    const old = join(dir, "manifest-v1.json");
    writeFileSync(old, JSON.stringify({ version: 1, paths: {}, listings: {}, contents: {}, tests: {} }));
    const stale = cli(["select", "--base", "HEAD", "--manifest", old]);
    expect(stale.code).toBe(0);
    expect(stale.stdout).toMatch(/^test selection: FULL: .*manifest-v1\.json is unreadable: test-deps manifest version 1 is not 2\n$/);
    expect(cli(["--check", "--manifest", old]).code).toBe(1);
  });

  // Skipped only while no committed manifest of the current version exists (the bootstrap `pnpm test-deps --full`).
  const committedManifestIsCurrent = (): boolean => { try { parseManifest(readFileSync(join(ROOT, MANIFEST_PATH), "utf8")); return true; } catch { return false; } };
  it.skipIf(!committedManifestIsCurrent())("a manifest with an edge removed fails --check and makes the selection full", () => {
    const [path, test] = tamperedManifest().split("#");
    const check = cli(["--check", "--manifest", path!]);
    expect(check.code).toBe(1);
    expect(check.stderr).toContain(`row digest mismatch (edited by hand?): ${test}`);
    expect(check.stderr).toContain("manifest is stale");
    const select = cli(["select", "--base", "HEAD", "--manifest", path!]);
    expect(select.code).toBe(0);
    expect(select.stdout).toMatch(/^test selection: FULL: manifest is stale \(/);
  });

  // `pnpm verify:changed` selects against the merge base with the developer's edits still
  // uncommitted, so the diff must be base..working-tree plus untracked files, not base..HEAD.
  it("diffs the working tree: an uncommitted edit and an untracked file are both changed paths", () => {
    const { root, manifest } = fixtureRepo();
    const args = ["select", "--base", "HEAD", "--root", root, "--manifest", manifest];
    expect(cli(args)).toMatchObject({ code: 0, stdout: "test selection: FULL: no changed paths against the base\n" });
    appendFileSync(join(root, "data.txt"), "two\n");
    const edited = cli(args).stdout;
    expect(edited).toContain("test selection: 1 of 1 light-suite files (base HEAD, 1 changed paths)");
    expect(edited).toContain("a.test.ts <- data.txt (read at runtime)");
    writeFileSync(join(root, "extra.txt"), "");
    expect(cli(args).stdout).toContain("test selection: FULL: extra.txt changed and no light-suite test depends on it");
  });

  it("refuses contradictory arguments", () => {
    expect(cli(["--check", "run"])).toMatchObject({ code: 1, stderr: "--check takes no command, --full or --base\n" });
    expect(cli(["generate", "--base", "HEAD"])).toMatchObject({ code: 1, stderr: "--base is only valid with select or run\n" });
    expect(cli(["--bogus"])).toMatchObject({ code: 1, stderr: "unknown argument --bogus\n" });
  });
});

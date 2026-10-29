import "./sync-stdio.js";
// Light-suite dependency manifest and test selection (GitLab #1603).
//
//   test-deps [--full]          regenerate src/test-deps-manifest.json: trace the stale rows (or all)
//   test-deps --check           recompute every receipt from the tree and fail on any difference
//   test-deps select [--base R] print the selection the run would make, without running anything
//   test-deps run    [--base R] print the selection, then run exactly those files (or the full suite)
//
// The base is `--base`, else HARVEY_TEST_SELECTION_BASE, else the merge-request diff base on a
// merge-request pipeline. Anything else is FULL, including a bare `pnpm verify`, main and schedules.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildManifest, checkManifest, classifyTrace, formatSelection, MANIFEST_PATH, manifestJson, parseManifest, parseNameStatus,
  selectionBase, selectTests, staleExplained, type ChangedPath, type Manifest, type TestRow, type TraceRecord,
} from "../test-deps.js";

const GENERATOR = "tools/harvey-tsx src/cli/test-deps.ts";
const TRACE_CONFIG = "tools/test-deps.vitest.config.ts";

function git(root: string, args: string[]): string {
  return execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

/** Tracked plus unignored paths: the same universe the environment census reads in check mode. */
function gitUniverse(root: string): Set<string> {
  return new Set(git(root, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"]).split("\0").filter(Boolean));
}

function vitestBin(root: string): string {
  return join(root, "node_modules", ".bin", "vitest");
}

/** What the ordinary light config collects today, from vitest itself rather than a restated glob. */
function lightSuite(root: string): string[] {
  const env = { ...process.env };
  delete env.HARVEY_HEAVY_CLI_TESTS;
  const out = execFileSync(vitestBin(root), ["list", "--filesOnly"], { cwd: root, encoding: "utf8", env, maxBuffer: 64 * 1024 * 1024 });
  return out.split("\n").map((line) => line.trim()).filter((line) => line.endsWith(".test.ts")).sort();
}

function readManifest(path: string): Manifest | null {
  if (!existsSync(path)) return null;
  return parseManifest(readFileSync(path, "utf8"));
}

/** Missing, unparseable or older-version manifests all read as "none", with the reason. */
function readManifestOrReason(path: string): { manifest: Manifest } | { reason: string } {
  try {
    const manifest = readManifest(path);
    return manifest ? { manifest } : { reason: `${path} is missing` };
  } catch (error) {
    return { reason: `${path} is unreadable: ${error instanceof Error ? error.message : String(error)}` };
  }
}

function isSuiteTestIn(suite: readonly string[]): (path: string) => boolean {
  const set = new Set(suite);
  return (path) => set.has(path);
}

/** One traced vitest run over `files`; returns the test files vitest reported as not passed. */
function traceRun(root: string, files: readonly string[], out: string, results: string): { status: number | null; failed: string[] } {
  const result = spawnSync(vitestBin(root), ["run", "--config", TRACE_CONFIG, "--reporter=default", "--reporter=json", `--outputFile.json=${results}`, ...files.map((f) => join(root, f))], {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, HARVEY_TEST_DEPS_ROOT: root, HARVEY_TEST_DEPS_OUT: out },
  });
  let failed: string[] = [];
  try {
    const report = JSON.parse(readFileSync(results, "utf8")) as { testResults?: Array<{ name: string; status: string }> };
    failed = (report.testResults ?? []).filter((t) => t.status !== "passed" && t.status !== "skipped").map((t) => relative(root, t.name));
  } catch { /* no report: the status alone decides */ }
  return { status: result.status, failed };
}

function trace(root: string, files: readonly string[]): TraceRecord[] {
  const dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-"));
  const out = join(dir, "trace.jsonl");
  try {
    writeFileSync(out, "");
    console.log(`test-deps: tracing ${files.length} test file(s) under ${TRACE_CONFIG}`);
    const first = traceRun(root, files, out, join(dir, "results-1.json"));
    if (first.status !== 0) {
      // A file that fails only under the load of the whole suite is a load artifact, not a defect
      // (CLAUDE.md: re-run the failed file isolated before reading a timeout as a failure). Its
      // second run appends to the same trace, so its edge set is the union of both attempts.
      if (first.failed.length === 0) throw new Error(`test-deps: the trace run exited ${String(first.status)} without naming a failed file; nothing was written`);
      console.log(`test-deps: ${first.failed.length} file(s) failed under full load; re-running each one alone: ${first.failed.join(", ")}`);
      // One file per vitest invocation: re-running the failed files together re-created the
      // contention (MEASURED 2026-10-29: a first-byte timing test failed in a four-file re-run at
      // load ~8 and passed alone under the same trace config).
      const stillFailing: string[] = [];
      first.failed.forEach((file, index) => {
        const again = traceRun(root, [file], out, join(dir, `results-${index + 2}.json`));
        if (again.status !== 0) stillFailing.push(file);
      });
      if (stillFailing.length > 0) throw new Error(`test-deps: ${stillFailing.join(", ")} failed alone too; a failing test's edge set is partial, so nothing was written`);
    }
    const records: TraceRecord[] = [];
    for (const line of readFileSync(out, "utf8").split("\n")) {
      if (!line) continue;
      records.push(JSON.parse(line) as TraceRecord);
    }
    return records;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function generate(root: string, manifestPath: string, full: boolean): void {
  const universe = gitUniverse(root);
  const suite = lightSuite(root);
  const read = full ? null : readManifestOrReason(manifestPath);
  const existing = read && "manifest" in read ? read.manifest : null;
  if (read && "reason" in read) console.log(`test-deps: ${read.reason}; tracing everything`);
  let rows: Record<string, TestRow> = {};
  let toTrace: string[] = suite;
  if (existing) {
    const check = checkManifest(existing, root, universe, suite);
    toTrace = suite.filter((test) => check.stale.has(test));
    rows = Object.fromEntries(Object.entries(existing.tests).filter(([test]) => !check.stale.has(test) && !check.removed.has(test)));
    console.log(`test-deps: ${check.stale.size} stale row(s), ${check.removed.size} removed, ${Object.keys(rows).length} kept`);
  }
  if (toTrace.length > 0) {
    const records = trace(root, toTrace);
    Object.assign(rows, classifyTrace(records, universe, toTrace));
  } else console.log("test-deps: every row is current; nothing to trace");
  const manifest = buildManifest(rows, root, universe, GENERATOR);
  writeFileSync(manifestPath, manifestJson(manifest));
  console.log(`test-deps: wrote ${manifestPath}: ${Object.keys(manifest.tests).length} tests, ${Object.keys(manifest.paths).length} files, ${Object.keys(manifest.listings).length} listings`);
}

function check(root: string, manifestPath: string): boolean {
  const manifest = readManifest(manifestPath);
  if (!manifest) {
    console.error(`test-deps: ${manifestPath} is missing; run \`pnpm test-deps --full\``);
    return false;
  }
  const result = checkManifest(manifest, root, gitUniverse(root), lightSuite(root));
  console.log(`test-deps: ${Object.keys(manifest.tests).length} tests, ${Object.keys(manifest.paths).length} files, ${Object.keys(manifest.listings).length} listings checked against the working tree`);
  if (result.ok) {
    console.log("test-deps: manifest is current");
    return true;
  }
  console.error(result.problems.join("\n"));
  console.error(`test-deps: manifest is stale (${result.stale.size} row(s) to re-trace, ${result.removed.size} to drop). Run \`pnpm test-deps\` and commit the result; check mode never rewrites it.`);
  return false;
}

function changedPaths(root: string, base: string): ChangedPath[] | null {
  try {
    const diff = parseNameStatus(git(root, ["diff", "--name-status", "--no-renames", base]));
    const untracked = git(root, ["ls-files", "--others", "--exclude-standard", "-z"]).split("\0").filter(Boolean);
    const seen = new Set(diff.map((c) => c.path));
    for (const path of untracked) if (!seen.has(path)) diff.push({ path, status: "A" });
    return diff;
  } catch {
    return null;
  }
}

function select(root: string, manifestPath: string, baseFlag: string | undefined): { files: string[] | null; text: string } {
  const where = baseFlag ? { base: baseFlag } : selectionBase(process.env);
  if ("full" in where) return { files: null, text: `test selection: FULL: ${where.full}` };
  const read = readManifestOrReason(manifestPath);
  if ("reason" in read) return { files: null, text: `test selection: FULL: ${read.reason}` };
  const manifest = read.manifest;
  const suite = lightSuite(root);
  const checked = checkManifest(manifest, root, gitUniverse(root), suite);
  const changed = changedPaths(root, where.base);
  if (changed === null) return { files: null, text: `test selection: FULL: could not diff against ${where.base}` };
  const notes: string[] = [];
  if (!checked.ok) {
    // Stale only through dependencies this very change set names: every stale row is then a
    // selected row, so selection is sound and the gate (`validate:test-deps`) still says regenerate.
    if (!staleExplained(checked, changed)) return { files: null, text: `test selection: FULL: manifest is stale (${checked.problems[0]}${checked.problems.length > 1 ? `; +${checked.problems.length - 1} more` : ""})` };
    notes.push(`test selection: manifest is stale for ${checked.stale.size} row(s), all through paths in this change; run \`pnpm test-deps\` and commit before pushing`);
  }
  const selection = selectTests(manifest, changed, isSuiteTestIn(suite));
  const text = [...notes, formatSelection(selection, where.base, changed.length)].join("\n");
  return { files: selection.kind === "full" ? null : [...selection.files.keys()].sort(), text };
}

function run(root: string, manifestPath: string, baseFlag: string | undefined): number {
  const { files, text } = select(root, manifestPath, baseFlag);
  console.log(text);
  if (files !== null && files.length === 0) {
    console.log("test selection: nothing selected; every changed path is on the reviewed affects-nothing list");
    return 0;
  }
  const args = files === null ? ["run", "--passWithNoTests"] : ["run", ...files.map((f) => join(root, f))];
  const result = spawnSync(vitestBin(root), args, { cwd: root, stdio: "inherit", env: process.env });
  return result.status ?? 1;
}

function main(argv: string[]): number {
  const options: Record<string, string> = {};
  const flags = new Set<string>();
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--root" || arg === "--manifest" || arg === "--base") {
      const value = argv[++i];
      if (!value || value.startsWith("--") || options[arg]) throw new Error(`${arg} needs one value`);
      options[arg] = value;
    } else if (arg === "--check" || arg === "--full") {
      if (flags.has(arg)) throw new Error(`duplicate ${arg}`);
      flags.add(arg);
    } else if (arg.startsWith("--")) throw new Error(`unknown argument ${arg}`);
    else positional.push(arg);
  }
  const root = resolve(options["--root"] ?? fileURLToPath(new URL("../..", import.meta.url)));
  const manifestPath = resolve(root, options["--manifest"] ?? MANIFEST_PATH);
  const command = positional[0];
  if (positional.length > 1) throw new Error(`unexpected arguments ${positional.slice(1).join(" ")}`);
  if (flags.has("--check")) {
    if (command || flags.has("--full") || options["--base"]) throw new Error("--check takes no command, --full or --base");
    return check(root, manifestPath) ? 0 : 1;
  }
  if (command === "select") {
    console.log(select(root, manifestPath, options["--base"]).text);
    return 0;
  }
  if (command === "run") return run(root, manifestPath, options["--base"]);
  if (command === undefined || command === "generate") {
    if (options["--base"]) throw new Error("--base is only valid with select or run");
    generate(root, manifestPath, flags.has("--full"));
    return 0;
  }
  throw new Error(`unknown command ${command}`);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}

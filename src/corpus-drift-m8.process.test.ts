// GitLab #1738 (remainder of #1568 criterion 1): the corpus-drift `--m8` PROCESS, started for real.
//
// src/scan/m8-drift-row.test.ts drives m8DriftRow and corpusDriftExitCode with a stubbed Stryker run,
// which proves the row and the exit decision but not that the CLI delivers them: replacing `pass:
// row.pass` with `pass: true` in src/cli/corpus-drift.ts left every test green. These cases start
// `corpus-drift.ts --m8 --install` as a child process against a local git fixture target (the pattern
// of src/corpus-cache-preflight.test.ts: only the target list is substituted, through that test's hook).
// Clone, dependency preparation, vendored-config materialization, `pnpm mutation-scan` and its report
// parsing are the shipping code. Stryker's own binary is the one stand-in: the fixture declares a local
// package (`file:` dependency, no network) whose bin is named `stryker`, so the target's own
// node_modules/.bin/stryker wins mutation-scan's lookup over Harvey's installed Stryker, and it writes a
// report in Stryker's mutation-testing JSON shape with a fixed number of killed and surviving mutants.
// No real Stryker run happens.
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const root = process.cwd();
const fixtures = join(root, "src", "__fixtures__", "corpus-cache-preflight");
const directories: string[] = [];
const temporary = (prefix: string): string => { const dir = mkdtempSync(join(tmpdir(), prefix)); directories.push(dir); return dir; };
afterAll(() => { for (const dir of directories.splice(0)) rmSync(dir, { recursive: true, force: true }); });

// The recorded baseline: 7 of 35 valid mutants killed, tolerance 0 (exact). boxyhq's real baseline carries
// tolerance 1 and would pass an 8/35 run, so this fixture target is the strict case.
const BASELINE = { mutationScore: 20, killed: 7, valid: 35 };

function strykerStandIn(killed: number, valid: number): string {
  return `#!/usr/bin/env node
// Stand-in for the stryker binary: writes a report in Stryker's mutation-testing JSON shape for src/add.ts
// where Stryker's own jsonReporter.fileName (rewritten by mutation-scan, #1285) says to put it.
const fs = require("node:fs");
const path = require("node:path");
const config = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const mutants = Array.from({ length: ${valid} }, (_unused, index) => ({
  id: String(index), mutatorName: "ArithmeticOperator", replacement: "a - b",
  status: index < ${killed} ? "Killed" : "Survived", testsCompleted: 1,
  location: { start: { line: 1, column: 20 + index }, end: { line: 1, column: 25 + index } },
}));
const report = { schemaVersion: "2", thresholds: { high: 80, low: 60 }, config, files: { "src/add.ts": { language: "typescript", source: "export const add = (a, b) => a + b;", mutants } }, testFiles: { "src/add.test.ts": { tests: [{ id: "0", name: "adds" }] } } };
const out = path.resolve(process.cwd(), config.jsonReporter.fileName);
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(report));
process.exit(0);
`;
}

function git(repository: string, ...args: string[]): string {
  return execFileSync("git", ["-C", repository, "-c", "user.name=M8 fixture", "-c", "user.email=m8@example.invalid", ...args], { encoding: "utf8" });
}

function fixtureTarget(killed: number, valid: number): { repository: string; commit: string } {
  const repository = temporary("harvey-m8-drift-target-");
  writeFileSync(join(repository, "package.json"), `${JSON.stringify({ name: "m8-drift-fixture", version: "1.0.0", private: true, license: "MIT", devDependencies: { "stryker-stand-in": "file:./stryker-stand-in" } })}\n`);
  mkdirSync(join(repository, "stryker-stand-in"));
  writeFileSync(join(repository, "stryker-stand-in", "package.json"), `${JSON.stringify({ name: "stryker-stand-in", version: "1.0.0", license: "MIT", bin: { stryker: "stryker.js" } })}\n`);
  writeFileSync(join(repository, "stryker-stand-in", "stryker.js"), strykerStandIn(killed, valid));
  chmodSync(join(repository, "stryker-stand-in", "stryker.js"), 0o755);
  mkdirSync(join(repository, "src"));
  writeFileSync(join(repository, "src", "add.ts"), "export const add = (a: number, b: number): number => a + b;\n");
  writeFileSync(join(repository, "src", "add.test.ts"), 'import { expect, it } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\n');
  // A lock that resolves only the local package: no registry is contacted.
  execFileSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], { cwd: repository, stdio: "ignore" });
  git(repository, "init", "-q");
  git(repository, "add", ".");
  git(repository, "commit", "-qm", "Pin M8 drift fixture");
  return { repository, commit: git(repository, "rev-parse", "HEAD").trim() };
}

interface Row { slug: string; check: string; pass: boolean; detail: string }

async function driftRun(counts: { killed: number; valid: number }): Promise<{ status: number | null; rows: Row[]; stderr: string }> {
  const { repository, commit } = fixtureTarget(counts.killed, counts.valid);
  const work = temporary("harvey-m8-drift-run-");
  const targets = join(work, "targets.json");
  writeFileSync(targets, JSON.stringify([{
    slug: "m8-fixture", repo: "fixture/m8-target", commit,
    modules: { M8: { ...BASELINE, coveredScope: ["src/add.ts"], note: "fixture baseline, tolerance 0" } },
    m8: { strykerPackages: [], installFlags: [], config: { testRunner: "vitest", coverageAnalysis: "perTest", reporters: ["json"], mutate: ["src/add.ts"] } },
  }]));
  const scorecard = join(work, "scorecard.json");
  const child = spawn(process.execPath, ["--import", "tsx", "--import", join(fixtures, "hook.mjs"), join(root, "src", "cli", "corpus-drift.ts"), "--install", "--m8", "--target", "m8-fixture", "--json", scorecard], {
    cwd: root,
    stdio: ["ignore", "ignore", "pipe"],
    env: {
      ...process.env,
      pnpm_config_verify_deps_before_run: "false",
      HARVEY_PREFLIGHT_TARGETS: targets,
      HARVEY_CORPUS_EXTERNAL_STATE_MODE: "live",
      HARVEY_CURRENT_MECHANICAL_READINESS: "0",
      HARVEY_CORPUS_CACHE_DIR: join(work, "clone-cache"),
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: `url.file://${repository}.insteadOf`,
      GIT_CONFIG_VALUE_0: "https://github.com/fixture/m8-target",
    },
  });
  let stderr = "";
  child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
  const status = await new Promise<number | null>((resolve) => { child.on("error", () => resolve(null)); child.on("close", resolve); });
  const rows = existsSync(scorecard) ? (JSON.parse(readFileSync(scorecard, "utf8")) as { rows: Row[] }).rows : [];
  return { status, rows, stderr };
}

describe("corpus-drift --m8 as a process (#1738, #1568 criterion 1)", () => {
  it("baseline-identical aggregates (7/35 against 7/35) write a passing M8 row and exit 0", async () => {
    const run = await driftRun({ killed: 7, valid: 35 });
    expect(run.rows, run.stderr.slice(-1200)).toEqual([expect.objectContaining({ slug: "m8-fixture", check: "M8 mutation baseline", pass: true })]);
    expect(run.rows[0]!.detail).toContain("matches baseline exactly");
    expect(run.stderr, "the target's stand-in answered, not Harvey's installed Stryker").not.toContain("ProjectReader");
    expect(run.status).toBe(0);
  });

  it("a changed killed count (8/35 against 7/35, tolerance 0) writes a failing M8 row and exits non-zero", async () => {
    const run = await driftRun({ killed: 8, valid: 35 });
    expect(run.rows, run.stderr.slice(-1200)).toEqual([expect.objectContaining({ slug: "m8-fixture", check: "M8 mutation baseline", pass: false })]);
    expect(run.rows[0]!.detail).toContain("DRIFT: expected 20% (7/35 killed)");
    expect(run.rows[0]!.detail).toContain("got 8/35");
    expect(run.status).toBe(1);
  });

  it("a changed denominator (7/45 against 7/35) writes a failing M8 row and exits non-zero", async () => {
    const run = await driftRun({ killed: 7, valid: 45 });
    expect(run.rows, run.stderr.slice(-1200)).toEqual([expect.objectContaining({ slug: "m8-fixture", check: "M8 mutation baseline", pass: false })]);
    expect(run.rows[0]!.detail).toContain("got 7/45");
    expect(run.status).toBe(1);
  });
});

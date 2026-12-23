import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { spawnSync } from "node:child_process";
import { startCpuBoundedChild } from "../cli/cpu-bound-child-test-support.js";
import { createBoundHitCap } from "../cli/corpus-preflight-cpu-bound-test-support.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { runAudit, type RunContext } from "../audit-runner.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { renderReport } from "../../report-template/render.mjs";
import type { ReportMeta } from "../findings.js";
import type { MutationRunnerValidity, StrykerReport } from "../mutation-scan.js";
import { assertCommandExecutionReceipt, verifyCommandExecutionReceiptArtifacts, type CommandExecutionReceipt } from "../producer-execution-receipt.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const FIXTURE = join(ROOT, "src", "__fixtures__", "mutation-runner-validity");
// The receipt must record the toolchain the workspace actually ran, so the expectation is the installed
// version (the fixture symlinks ROOT's node_modules), not a literal that every renovate bump falsifies (#1723).
function installedVersion(pkg: string): string {
  const { version } = JSON.parse(readFileSync(join(ROOT, "node_modules", pkg, "package.json"), "utf8")) as { version: string };
  if (!/^\d+\.\d+\.\d+/.test(version)) throw new Error(`${pkg} has no installed semver version: ${version}`);
  return version;
}
const INSTALLED_STRYKER = installedVersion("@stryker-mutator/core");
const INSTALLED_VITEST = installedVersion("vitest");
const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

// GitLab #2448: on macOS the real Stryker and vitest run in the client-code sandbox, which opens the target and the
// node_modules folders above it, never a folder a node_modules link leads out to. So the copy sits below ROOT, whose
// node_modules its packages lead to, and this test drives the installed runners through the sandbox. 431-R1-1: its
// node_modules is a real folder, as an npm, yarn or pnpm install leaves it, so Stryker links it into its own sandbox as it
// does on a client, and the fixture's ESM config (a "type": "module" package) makes Vite write its bundled config there.
function copyFixture(): string {
  mkdirSync(join(ROOT, ".harvey-verify"), { recursive: true });
  const dir = mkdtempSync(join(ROOT, ".harvey-verify", "harvey-runner-validity-"));
  dirs.push(dir);
  cpSync(FIXTURE, dir, { recursive: true });
  for (const file of ["vitest.config.ts", "src/subject.ts", "src/subject.test.ts"]) renameSync(join(dir, `${file}.txt`), join(dir, file));
  mkdirSync(join(dir, "node_modules"));
  for (const name of readNamesSafe(join(ROOT, "node_modules"))) {
    if (!/^\.(?:cache|vite|vite-temp)$/.test(name)) symlinkSync(join(ROOT, "node_modules", name), join(dir, "node_modules", name));
  }
  return dir;
}

// GitLab #2553 (the class of #1668): a fixed wall limit on the real-Stryker CLI measured the host. The two 431-R2-1 rows ran
// 18 s and 22 s at a load average of 7-8 against a fixed 25 s kill and the second was killed (exit 143) once the host was
// busier. A load-scaled spawnSync limit would block the vitest worker past its 60 s RPC ack (flaky-test-policy.md,
// "Timing"), so the CLI is the CPU-bound runner's child. The stall window ends a group that gains NO CPU for 60 s; a stuck
// tsx group keeps gaining a little (reviewer probe of !454: 240 to 280 ms over 60 s, and the judge counts any gain as progress),
// so a hung CLI in practice ends at the wall ceiling. The ceiling is 150 s: the slowest row measured at load 11-12 took
// 43 s, so it holds 3.5 times that. One bound hit refuses every later row (the hang-cost cap, createBoundHitCap), so a
// hung CLI costs one ceiling, not one per row.
const MUTATION_CLI_STALL_MS = 60_000;
const MUTATION_CLI_WALL_CEILING_MS = 150_000;
// The row's own timeout must outlast the backstop so the runner's bound fires first.
const MUTATION_CLI_TEST_MS = MUTATION_CLI_WALL_CEILING_MS + 60_000;
const mutationCliBoundCap = createBoundHitCap(1, "mutation CLI invocations");

async function runMutationCli(dir: string, artifactPath: string, flags: readonly string[] = []) {
  mutationCliBoundCap.assertRoom();
  const owned = startCpuBoundedChild({
    command: join(ROOT, "node_modules", ".bin", "tsx"), args: [join(ROOT, "src", "cli", "mutation-scan.ts"), dir, "--out", artifactPath, ...flags],
    cwd: ROOT, stallMs: MUTATION_CLI_STALL_MS, wallCeilingMs: MUTATION_CLI_WALL_CEILING_MS,
  });
  const result = await owned.result;
  if (result.killed) mutationCliBoundCap.hit();
  return { status: result.code, stdout: result.stdout, stderr: result.stderr, killed: result.killed, cause: result.cause };
}

function runVitest(dir: string, suffix: string) {
  const resultPath = join(dir, `vitest-${suffix}.json`);
  const args = ["run", "--config", "vitest.config.ts", "src/subject.test.ts", "--reporter=json", `--outputFile=${resultPath}`];
  const run = spawnSync(join(ROOT, "node_modules", ".bin", "vitest"), args, { cwd: dir, encoding: "utf8", timeout: 15_000 });
  const report = existsSync(resultPath) ? JSON.parse(readFileSync(resultPath, "utf8")) as {
    numPassedTests?: number; numFailedTests?: number; testResults?: { message?: string }[];
  } : undefined;
  const completedTests = Number(report?.numPassedTests ?? 0) + Number(report?.numFailedTests ?? 0);
  const suiteErrors = (report?.testResults ?? []).flatMap((test) => test.message?.trim() ? [test.message.trim()] : []);
  return { run, args, completedTests, suiteErrors };
}

// GitLab #3312: the installed Stryker's command test runner on a node:test suite, with no Stryker configuration in the
// project. `sumTo` has a loop one mutant makes endless; `neverRun` is reached by no test.
describe("a node:test suite through the installed Stryker's command runner (GitLab #3312)", () => {
  function nodeTestFixture(kind: "ESM" | "CommonJS", imported = "../src/sum.js"): string {
    mkdirSync(join(ROOT, ".harvey-verify"), { recursive: true });
    const dir = mkdtempSync(join(ROOT, ".harvey-verify", "harvey-node-test-"));
    dirs.push(dir);
    const esm = kind === "ESM";
    const write = (path: string, text: string) => { mkdirSync(dirname(join(dir, path)), { recursive: true }); writeFileSync(join(dir, path), text); };
    write("package.json", JSON.stringify({ name: "node-test-fixture", private: true, ...(esm ? { type: "module" } : {}), scripts: { test: "node --test" } }));
    const body = "{\n  let total = 0;\n  for (let i = 0; i < limit; i++) total += i;\n  return total;\n}";
    const source = esm ? `export function sumTo(limit) ${body}\nexport const neverRun = (a) => a > 1;\n` : `exports.sumTo = function (limit) ${body};\nexports.neverRun = (a) => a > 1;\n`;
    write("src/sum.js", source);
    write("dist/sum.js", source);
    const imports = esm
      ? `import test from "node:test";\nimport assert from "node:assert/strict";\nimport { sumTo } from "${imported}";\n`
      : `const test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { sumTo } = require("${imported}");\n`;
    write("test/sum.test.js", `${imports}test("sums", () => { assert.equal(sumTo(4), 6); });\n`);
    for (const name of ["@stryker-mutator/core", ".bin/stryker"]) {
      mkdirSync(dirname(join(dir, "node_modules", name)), { recursive: true });
      symlinkSync(join(ROOT, "node_modules", name), join(dir, "node_modules", name));
    }
    return dir;
  }
  interface CommandRunArtifact { summary?: { overall: Record<string, number> }; findings?: unknown[]; moduleRecord: { status: string; note: string }; rawReport?: StrykerReport; executionReceipt?: CommandExecutionReceipt }
  async function scan(dir: string, flags: readonly string[] = [], captureDir = mkdtempSync(join(tmpdir(), "harvey-node-test-artifact-"))): Promise<{ artifact: CommandRunArtifact; captureDir: string; stdout: string }> {
    dirs.push(captureDir);
    const cli = await runMutationCli(dir, join(captureDir, "m8.json"), flags);
    expect(cli.killed, `mutation-scan stopped for ${cli.killed}: ${cli.cause}`).toBeNull();
    expect(cli.status, cli.stderr.slice(-4000)).toBe(0);
    return { artifact: JSON.parse(readFileSync(join(captureDir, "m8.json"), "utf8")) as CommandRunArtifact, captureDir, stdout: cli.stdout };
  }

  it.each(["ESM", "CommonJS"] as const)("scores it, ends the endless mutant and says in the row and the report that there is no coverage analysis (%s)", async (kind) => {
    const dir = nodeTestFixture(kind);
    const { artifact, captureDir, stdout } = await scan(dir);
    expect(artifact.rawReport?.config, artifact.moduleRecord.note).toMatchObject({ testRunner: "command", coverageAnalysis: "off" });
    const overall = artifact.summary!.overall;
    expect(overall.killed).toBeGreaterThan(0);
    expect(overall.timeout).toBeGreaterThan(0);
    expect(overall.survived).toBeGreaterThan(0);
    expect(overall.mutationScore).toBeGreaterThan(0);
    expect(overall.mutationScore).toBeLessThan(100);

    const context: RunContext = {
      targetDir: dir, env: { connected: false, dynamic: false, llm: false }, captureDir,
      exists: existsSync, readFindings: () => [], readArtifact: () => artifact as unknown as Record<string, unknown>,
      exec: async (_command, args) => args.includes("mutation-scan") ? { ok: true, output: stdout } : { ok: false, output: "This fixture measures the installed mutation runner only" },
    };
    const runners = AUDIT_RUNNERS.map((runner) => runner.module === "M8" ? runner : {
      ...runner, run: () => ({ kind: "not-assessed" as const, reason: "Outside this installed-runner fixture", provenance: "TRIED" as const, falsifier: "pnpm audit" }),
    });
    const delivered = await runAudit(runners, context);
    expect(delivered.recorded.find((row) => row.module === "M8")).toMatchObject({ status: "partial", reason: expect.stringContaining("no per-test coverage analysis") });
    const meta: ReportMeta = { client: "Synthetic", subtitle: "Command runner", date: "2026-12-22", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "node:test", scope: "Synthetic mutants", methodology: "M8", outOfScope: "Other modules" };
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta, undefined, undefined, delivered.testQuality);
    const htmlPath = join(captureDir, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain(`${overall.mutationScore}<span class="tq-unit">% mutation</span>`);
    expect(html).toContain("Every mutant ran the whole test suite");
    expect(html).not.toContain("% of COVERED code");
  }, MUTATION_CLI_TEST_MS);

  // 247-R1-1: the runner reports no coverage, so an incremental Stryker run repeats every old result on unchanged source.
  // Asked for both ways here, by the flag and by the client's own configuration.
  it("measures again after the tests changed, although incremental mode was asked for", async () => {
    const dir = nodeTestFixture("ESM");
    writeFileSync(join(dir, "stryker.config.json"), JSON.stringify({ testRunner: "command", mutate: ["src/**/*.js"], concurrency: 1, incremental: true }));
    const before = await scan(dir, ["--incremental"]);
    writeFileSync(join(dir, "test", "never.test.js"), 'import test from "node:test";\nimport assert from "node:assert/strict";\nimport { neverRun } from "../src/sum.js";\ntest("bounds", () => { assert.deepEqual([0, 1, 2].map(neverRun), [false, false, true]); });\n');
    // The same output folder, where Harvey keeps the incremental file between runs.
    const { artifact } = await scan(dir, ["--incremental"], before.captureDir);
    expect(artifact.summary!.overall.mutationScore).toBeGreaterThan(before.artifact.summary!.overall.mutationScore!);
    expect(artifact.rawReport?.config).toMatchObject({ incremental: false });
    expect(JSON.stringify(artifact.executionReceipt?.command)).not.toContain("--incremental");
    expect(artifact.moduleRecord.note).toContain("Every mutant ran the whole test suite");
  }, MUTATION_CLI_TEST_MS * 2);

  it("gives no score and no finding for tests that run built files, where every mutant survives, and keeps the report a break threshold's exit 1 is judged by (247-R1-2)", async () => {
    const dir = nodeTestFixture("ESM", "../dist/sum.js");
    writeFileSync(join(dir, "stryker.config.json"), JSON.stringify({ testRunner: "command", mutate: ["src/**/*.js"], concurrency: 1, thresholds: { high: 80, low: 60, break: 50 } }));
    const { artifact } = await scan(dir);
    expect(artifact.executionReceipt?.outcome).toMatchObject({ state: "exited", exitCode: 1 });
    expect(artifact.rawReport?.files).toBeDefined();
    expect(artifact.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("tests that run built files") });
    expect(artifact.summary).toBeUndefined();
    expect(artifact.findings).toBeUndefined();
  }, MUTATION_CLI_TEST_MS);
});

describe("installed Vitest/Stryker completed-test validity (#2089)", () => {
  it("distinguishes assertion kill, completed survivor, no coverage and a zero-test import failure", async () => {
    const dir = copyFixture();
    const baseline = runVitest(dir, "baseline");
    expect(baseline.run.status).toBe(0);
    expect(baseline.completedTests).toBe(2);

    const artifactPath = join(mkdtempSync(join(tmpdir(), "harvey-runner-artifact-")), "m8.json");
    dirs.push(dirname(artifactPath));
    const cli = await runMutationCli(dir, artifactPath);
    expect(cli.killed, `mutation-scan stopped for ${cli.killed}: ${cli.cause}`).toBeNull();
    expect(cli.status).toBe(0);
    const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as {
      moduleRecord: {status: string; note?: string};
      rawReport: StrykerReport;
      effectiveReport: StrykerReport;
      runnerValidity: MutationRunnerValidity;
      executionReceipt: CommandExecutionReceipt;
      summary: { overall: { survived: number; runtimeErrors: number; noCoverage: number; killed: number } };
    };
    const report = artifact.rawReport;
    expect(report, `CLI stderr:\n${cli.stderr}\nartifact:\n${JSON.stringify(artifact, null, 2)}`).toBeTruthy();
    expect(report.framework).toMatchObject({ name: "StrykerJS", version: INSTALLED_STRYKER });
    expect(report.config).toMatchObject({ testRunner: "vitest", coverageAnalysis: "perTest", vitest: { related: false, configFile: "vitest.config.ts" } });
    assertCommandExecutionReceipt(artifact.executionReceipt);
    verifyCommandExecutionReceiptArtifacts(artifact.executionReceipt);
    expect(artifact.executionReceipt).toMatchObject({
      outcome: { state: "exited", exitCode: 0 },
      toolchain: expect.arrayContaining([{ name: "StrykerJS", version: INSTALLED_STRYKER }, { name: "vitest", version: INSTALLED_VITEST }]),
      measurements: { completedTests: 2, testsDiscovered: 2, suiteLoadErrors: 1 },
      artifacts: [{ role: "report" }],
    });
    const arithmetic = report.files["src/subject.ts"]!.mutants.filter((mutant) => mutant.mutatorName === "ArithmeticOperator");
    expect(arithmetic.map(({ status, testsCompleted }) => ({ status, testsCompleted }))).toEqual([
      { status: "NoCoverage", testsCompleted: undefined },
      { status: "Killed", testsCompleted: 1 },
      { status: "Survived", testsCompleted: 1 },
      { status: "Survived", testsCompleted: 0 },
    ]);

    const importFailure = arithmetic.find((mutant) => mutant.status === "Survived" && mutant.testsCompleted === 0)!;
    expect(artifact.runnerValidity).toMatchObject({
      status: "uncheckable",
      completedTestEvidence: { killed: 1, survived: 1, zeroCompletedSurvivors: 1, missingCompletedCountSurvivors: 0 },
      issues: [{
        mutantId: importFailure.id, effectiveStatus: "RuntimeError", testsCompleted: 0,
        suiteErrors: [expect.stringContaining("dimension metadata failed to load")],
        nativeComparison: { completedTests: 0, exitCode: 1, selectedTests: ["src/subject.test.ts"] },
      }],
    });
    const nativeReceipt = artifact.runnerValidity.issues[0]!.nativeComparison!.receipt!;
    assertCommandExecutionReceipt(nativeReceipt);
    verifyCommandExecutionReceiptArtifacts(nativeReceipt);
    expect(nativeReceipt).toMatchObject({
      outcome: { state: "exited", exitCode: 1 },
      toolchain: [{ name: "vitest", version: INSTALLED_VITEST }],
      measurements: { completedTests: 0, testsDiscovered: 2, suiteLoadErrors: 1 },
      artifacts: [{ role: "report" }],
    });
    expect(artifact.effectiveReport.files["src/subject.ts"]!.mutants.find((mutant) => mutant.id === importFailure.id)).toMatchObject({ status: "RuntimeError", testsCompleted: 0 });
    expect(artifact.summary.overall).toMatchObject({ killed: 1, survived: 1, noCoverage: 1, runtimeErrors: 1 });
    expect(artifact.moduleRecord.status).toBe("partial");
    const context: RunContext = {
      targetDir: dir, env: {connected: false, dynamic: false, llm: false}, captureDir: dirname(artifactPath),
      exists: existsSync, readFindings: () => [], readArtifact: () => artifact,
      exec: async (_command, args) => args.includes("mutation-scan")
        ? {ok: true, output: cli.stdout, receipt: artifact.executionReceipt}
        : {ok: false, output: "This fixture measures the installed mutation runner only"},
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: () => ({kind: "not-assessed" as const, reason: "Outside this installed-runner fixture", provenance: "TRIED" as const, falsifier: "pnpm audit"}),
    });
    const delivered = await runAudit(runners, context);
    const meta: ReportMeta = {client: "Synthetic", subtitle: "Runner validity", date: "2026-09-25", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Installed runner", scope: "Synthetic mutants", methodology: "M8", outOfScope: "Other modules"};
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta, undefined, undefined, delivered.testQuality);
    expect(delivered.recorded.find(row => row.module === "M8")).toMatchObject({status: "partial", reason: expect.stringContaining("uncheckable")});
    expect(document.testQuality).toMatchObject({wholeRepo: false, scopeNote: expect.stringContaining("uncheckable")});
    const htmlPath = join(dirname(artifactPath), "runner-report.html");
    await renderReport(document, {htmlPath});
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("uncheckable");
    expect(html).toContain("positive completed-test counts");

    // Negative control: if the old raw `Survived` classification were restored to scoring, this
    // exact count would be 2 and the integration assertion above would fail.
    expect(report.files["src/subject.ts"]!.mutants.filter((mutant) => mutant.status === "Survived")).toHaveLength(2);
  }, MUTATION_CLI_TEST_MS);

  // 431-R2-1: Stryker runs from a copy Harvey stages, which must hold what Stryker reads in place: a declared build output
  // the source inventory leaves out of the scan's population (Vite's dist/, a package's TypeScript outDir) is still a file
  // a suite can need. Each row's test reaches one; with the inventory's filter the copy lacks it and the dry run fails.
  const BUILT_ROWS: Array<{ name: string; plant: (dir: string) => void; test: string }> = [
    {
      name: "a test that runs a built file under dist/",
      plant: (dir) => {
        const manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { devDependencies: Record<string, string> };
        writeFileSync(join(dir, "package.json"), JSON.stringify({ ...manifest, devDependencies: { ...manifest.devDependencies, vite: "7.3.7" } }, null, 2));
        mkdirSync(join(dir, "dist"));
        writeFileSync(join(dir, "dist", "cli.js"), "export const answer = () => 42;\n");
      },
      test: 'import { expect, it } from "vitest";\nimport { answer } from "../dist/cli.js";\nit("runs the built cli", () => { expect(answer()).toBe(42); });\n',
    },
    {
      name: "a test that imports a workspace package through its outDir",
      plant: (dir) => {
        const lib = join(dir, "packages", "lib");
        mkdirSync(join(lib, "src"), { recursive: true });
        mkdirSync(join(lib, "build"));
        writeFileSync(join(lib, "package.json"), JSON.stringify({ name: "lib", type: "module", main: "build/index.js" }));
        writeFileSync(join(lib, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "build" }, include: ["src"] }));
        writeFileSync(join(lib, "src", "index.ts"), "export const libValue = 7;\n");
        writeFileSync(join(lib, "build", "index.js"), "export const libValue = 7;\n");
        symlinkSync(lib, join(dir, "node_modules", "lib"), "dir");
      },
      test: 'import { expect, it } from "vitest";\nimport { libValue } from "lib";\nit("imports the built workspace package", () => { expect(libValue).toBe(7); });\n',
    },
  ];

  it.each(BUILT_ROWS)("runs Stryker from a copy that holds $name (431-R2-1)", async ({ plant, test }) => {
    const dir = copyFixture();
    plant(dir);
    writeFileSync(join(dir, "src", "built.test.ts"), test);
    const artifactPath = join(mkdtempSync(join(tmpdir(), "harvey-runner-artifact-")), "m8.json");
    dirs.push(dirname(artifactPath));
    const cli = await runMutationCli(dir, artifactPath);
    expect(cli.killed, `mutation-scan stopped for ${cli.killed}: ${cli.cause}`).toBeNull();
    expect(cli.status).toBe(0);
    const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as { rawReport?: StrykerReport; moduleRecord?: { note?: string }; executionReceipt?: CommandExecutionReceipt };
    expect(artifact.rawReport, `CLI stderr:\n${cli.stderr.slice(-4000)}\nmoduleRecord: ${artifact.moduleRecord?.note}`).toBeTruthy();
    expect(Object.keys(artifact.rawReport!.testFiles ?? {})).toContain("src/built.test.ts");
    expect(artifact.executionReceipt?.outcome).toMatchObject({ state: "exited", exitCode: 0 });
  }, MUTATION_CLI_TEST_MS);
});

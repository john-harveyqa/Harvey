// Installed-runner controls share this registered heavy workload and its serialized budget.
import "../__tests__/mutation-runner-validity.js";
// #470: the corpus-drift job provisions no Stryker, so it calls this CLI with --detect-only —
// which must NEVER attempt a Stryker run. These child-process tests are the missing-stryker
// simulation: the fixture repos have a runner dep in package.json but no stryker binary anywhere,
// exactly the CI condition that used to crash `runStryker()` mid-corpus with "stryker binary not
// found on PATH". A pre-#470 (no --detect-only) invocation on the real-suite fixture is the
// negative control: it still fails, proving the flag (not luck) is what protects the drift job.
//
// The same fixtures exercise #252's suite-absent threshold end-to-end through the CLI: a harness
// with a single placeholder spec emits M8-00; a harness with one MEANINGFUL spec does not.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import net from "node:net";
import { networkInterfaces, tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Finding, ReportMeta } from "../findings.js";
import { assertCommandExecutionReceipt, commandReceiptSucceeded, verifyCommandExecutionReceiptArtifacts, type CommandExecutionReceipt } from "../producer-execution-receipt.js";
import { plantLinkPair, withOverlongPath } from "../__tests__/client-links.js";
import { readNamesSafe, statSafe, readEntriesLstatSafe } from "../fs-walk.js";
import { clientSandbox } from "../client-sandbox.js";
import { sandboxNotAssessedModuleRecord, testQualityFromArtifact, TS7_TSCONFIG_BYPASS_FILENAME } from "../mutation-scan.js";
import { RUN_FOLDER_MOVED, setRunFolderMovedHandler, STRYKER_PORT_REFUSAL } from "../mutation-sandbox.js";
import { planMutationWorkspaces } from "../mutation-workspace.js";
import { runMutationWorkspaces } from "../mutation-workspace-runner.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { runAudit, type RunContext } from "../audit-runner.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { renderReport } from "../../report-template/render.mjs";
import { toSarif } from "../sarif.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "mutation-scan.ts");

// #839: every test in this file drives the real CLI as a tsx (or, #600's kill test, a raw node)
// child process — 5s (vitest's default) is tight enough to flake under a loaded machine
// (full-suite `pnpm verify`) even though each test passes reliably in isolation. Raised once here
// rather than annotating each of this file's ~20 `it()` calls.
vi.setConfig({ testTimeout: 30_000 });

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  vi.unstubAllEnvs();
});

// GitLab #2448: on macOS the CLI runs the client's suite in the client-code sandbox. The stand-ins of the tests that call
// this report through a file outside the run's folder, or write into the target on purpose to prove a check Harvey
// makes itself; the sandbox denies both. What they test holds on every host, and Linux runs them with no sandbox, so they
// run the CLI with it off. The sandbox is tested by "M8's client-code children run in the sandbox".
function sandboxOff(): void {
  vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
}

function fixtureRepo(testFiles: Record<string, string>): string {
  const repo = mkdtempSync(join(tmpdir(), "harvey-m8-cli-"));
  dirs.push(repo);
  writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
  for (const [rel, text] of Object.entries(testFiles)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), text);
  }
  return repo;
}

// #1134: awaited spawn, not execFileSync. execFileSync blocks the vitest worker's event loop for the
// call's duration, and a blocked worker cannot service the birpc ack for a task update it already
// sent — vitest hardcodes a 60s window for that ack (see vitest.config.ts's HEAVY_CLI_TESTS comment,
// and #1120/#1133 which found run-audit.test.ts's beforeAll actually over that line). Measured
// single-call windows in this file are well under a second on this hardware, but the standing
// constraint is "no single blocking window may approach 60s" for every heavy CLI test, not only the
// one already found over it. This also folds in the three near-identical `runCliOn` copies that used
// to live in the describe blocks below (#623/#932/#655) — same body, different local name.
function runCli(target: string, extraArgs: string[], extraEnv: Record<string, string> = {}): Promise<{ status: number; out: string }> {
  return runCliArgv([target, ...extraArgs], join(target, "m8-out.json"), extraEnv);
}

/** runCli with the arguments in the order given (438-R6-2: a flag and its value before the target). */
function runCliArgv(argv: string[], outPath: string, extraEnv: Record<string, string> = {}): Promise<{ status: number; out: string }> {
  return new Promise((resolve) => {
    const child = spawn("node_modules/.bin/tsx", [CLI, ...argv, "--out", outPath], {
      cwd: REPO_ROOT,
      stdio: "ignore",
      // A PATH with node but no stryker anywhere — the exact CI condition of issue #470.
      env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`, ...extraEnv },
    });
    child.on("error", () => resolve({ status: 1, out: "" }));
    child.on("close", (code) => {
      const status = code ?? 1;
      resolve({ status, out: status === 0 && existsSync(outPath) ? readFileSync(outPath, "utf8") : "" });
    });
  });
}

// 431-R2-3: what the M8 row and the rendered report say for one M8 artifact, through runAudit, the assembled document and
// renderReport, with every other module recorded as outside the fixture.
let reports = 0;
async function m8RowAndReport(targetDir: string, captureDir: string, artifact: Record<string, unknown>): Promise<{ status?: string; reason: string; html: string; exports: string }> {
  const output = JSON.stringify(artifact);
  const context: RunContext = {
    targetDir, env: { connected: false, dynamic: false, llm: false }, captureDir,
    exists: existsSync, readFindings: () => [], readArtifact: () => artifact,
    exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output } : { ok: true, output: "loaded 2 source files (1 product source, 1 test)" },
  };
  const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
    ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this M8 fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
  });
  const delivered = await runAudit(runners, context);
  const row = delivered.recorded.find(entry => entry.module === "M8");
  const meta: ReportMeta = { client: "Synthetic", subtitle: "M8 reasons", date: "2026-12-03", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "M8", scope: "Synthetic child", methodology: "M8", outOfScope: "Other modules" };
  const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta, undefined, undefined, delivered.testQuality);
  const htmlPath = join(captureDir, `m8-report-${++reports}.html`);
  await renderReport(document, { htmlPath });
  // The findings export (--findings-out) is this document, and the SARIF export (--sarif-out) is built from it.
  const exports = `${JSON.stringify(document)}\n${JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { baseUri: targetDir }))}`;
  return { status: row?.status, reason: String(row?.reason ?? ""), html: readFileSync(htmlPath, "utf8"), exports };
}

// 431-R2-3: Harvey could not open the port it holds Stryker's logging server to, so Stryker never ran and no receipt
// exists; the sandbox's flagged record is what the row and the report say.
describe("M8's sandbox reasons reach the row and the report (431-R2-3)", () => {
  it("says that Harvey could not open the one port, with its falsifier", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-reasons-")));
    dirs.push(base);
    const { status, reason, html } = await m8RowAndReport(base, base, { moduleRecord: sandboxNotAssessedModuleRecord(STRYKER_PORT_REFUSAL) });
    expect(status).toBe("partial");
    for (const text of [reason, html]) {
      expect(text).toContain("that port could not be opened on this machine");
      expect(text).toContain("HARVEY_CLIENT_SANDBOX_LOOPBACK=1");
    }
  });
});

const REAL_SPEC = `import { it, expect } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\nit("throws on NaN", () => { expect(() => add(NaN, 1)).toThrow(); });\n`;

const MINIMAL_REPORT_JSON = `JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } })`;

// A stand-in `stryker` that behaves like the real one on the two options #1285 redirects: it reads
// the config it was handed (argv[3]) and writes its report to that config's jsonReporter.fileName,
// resolved against cwd. `overrideRelPath`, when given, writes NEXT to that path instead — the
// "a Stryker version put its report somewhere else" case #820's glob fallback exists for.
function writeFakeStrykerBinaryHonoringConfig(repo: string, overrideRelPath?: string): void {
  const binDir = join(repo, "node_modules", ".bin");
  mkdirSync(binDir, { recursive: true });
  const script = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const declared = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
const outPath = ${overrideRelPath === undefined ? "declared" : `path.join(path.dirname(path.dirname(path.dirname(declared))), ${JSON.stringify(overrideRelPath)})`};
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, ${MINIMAL_REPORT_JSON});
process.exit(0);
`;
  writeFileSync(join(binDir, "stryker"), script);
  chmodSync(join(binDir, "stryker"), 0o755);
}

// Exercise the production 64 MiB parent limit: valid artifacts and a native zero exit must
// not turn parent-interrupted execution into a completed measurement.
const EXIT_ZERO_OVERFLOW = `
process.stdout.on('error', () => {});
process.on('SIGTERM', () => process.exit(0));
process.stdout.write('x'.repeat(66 * 1024 * 1024));
setInterval(() => {}, 1000);
`;

describe("M8 command receipt acceptance (#2215, real children)", () => {
  it.each(["discovery", "baseline", "mutation", "healthy"] as const)("checks the %s workspace command before accepting a complete report", stage => {
    const repo = fixtureRepo({ "src/add.ts": "export const add = (a, b) => a + b;", "src/add.test.ts": REAL_SPEC });
    const storage = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-workspace-receipts-"))); dirs.push(storage);
    const vitest = join(repo, "node_modules", "vitest"); mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), `
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
const args = process.argv.slice(2);
const discovery = args[0] === 'list';
const config = args[args.indexOf('--config') + 1];
writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (discovery) writeFileSync(args.find(arg => arg.startsWith('--json=')).slice(7), JSON.stringify([{ file: resolve('src/add.test.ts'), name: 'adds' }]));
else writeFileSync(args[args.indexOf('--outputFile') + 1], JSON.stringify({ numPassedTests: 1, success: true }));
if (${JSON.stringify(stage)} === (discovery ? 'discovery' : 'baseline')) { ${EXIT_ZERO_OVERFLOW} }
`);
    const cli = join(storage, "mutation.mjs");
    writeFileSync(cli, `
import { writeFileSync } from 'node:fs';
const rawReport = { files: { 'src/add.ts': { mutants: [{ id: '1', mutatorName: 'ArithmeticOperator', status: 'Killed', testsCompleted: 1, location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } }, testFiles: { 'src/add.test.ts': { tests: [{ id: 'test-1', name: 'adds' }] } } };
writeFileSync(process.argv[process.argv.indexOf('--out') + 1], JSON.stringify({ rawReport, effectiveReport: rawReport, findings: [] }));
${stage === "mutation" ? EXIT_ZERO_OVERFLOW : ""}
`);
    const artifact = runMutationWorkspaces(planMutationWorkspaces(repo), { storage, cliPath: cli });
    const workspaces = artifact.workspaces as Array<{ state: string; reason: string; receipts: CommandExecutionReceipt[] }>;
    expect(workspaces).toHaveLength(1);
    if (stage === "healthy") {
      expect(workspaces[0]!.state).toBe("complete");
      expect(artifact.workspaceCoverage).toMatchObject({ complete: true, reported: 1 });
      expect(workspaces[0]!.receipts).toHaveLength(3);
      expect(workspaces[0]!.receipts.every(commandReceiptSucceeded)).toBe(true);
      expect(artifact.summary).toMatchObject({ overall: { mutationScore: 100 } });
    } else {
      const receipt = workspaces[0]!.receipts[stage === "discovery" ? 0 : stage === "baseline" ? 1 : 2]!;
      assertCommandExecutionReceipt(receipt);
      verifyCommandExecutionReceiptArtifacts(receipt);
      expect(receipt.outcome).toEqual({ state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" });
      expect(commandReceiptSucceeded(receipt)).toBe(false);
      expect(workspaces[0]!.state).toBe(stage === "discovery" ? "discovery-failed" : stage === "baseline" ? "dry-run-failed" : "runner-invalid");
      expect(workspaces[0]!.reason).toContain("output-limit-exceeded");
      expect(artifact.workspaceCoverage).toMatchObject({ complete: false, reported: 0 });
      expect(artifact).not.toHaveProperty("summary");
      expect(artifact.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("ENOBUFS") });
      expect(workspaces[0]!.receipts).toHaveLength(stage === "discovery" ? 1 : stage === "baseline" ? 2 : 3);
    }
  });

  it("keeps an interrupted upstream score out of the actual audit and rendered client report", async () => {
    const repo = fixtureRepo({ "src/add.ts": "export const add = (a, b) => a + b;", "src/add.test.ts": REAL_SPEC });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const bin = join(repo, "node_modules/.bin/stryker");
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", EXIT_ZERO_OVERFLOW));
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out);
    assertCommandExecutionReceipt(artifact.executionReceipt);
    verifyCommandExecutionReceiptArtifacts(artifact.executionReceipt);
    expect(artifact.executionReceipt.outcome).toEqual({ state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" });
    expect(commandReceiptSucceeded(artifact.executionReceipt)).toBe(false);
    expect(artifact.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("output-limit-exceeded") });
    expect(artifact).not.toHaveProperty("summary");
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, captureDir: repo,
      exists: existsSync, readFindings: () => [], readArtifact: () => artifact,
      exec: async (_command, args) => args.includes("mutation-scan")
        ? { ok: true, output: out }
        : { ok: true, output: "loaded 2 source files (1 product source, 1 test)" },
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this receipt acceptance fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    expect(delivered.recorded.find(row => row.module === "M8")).toMatchObject({ status: "partial", reason: expect.stringContaining("output-limit-exceeded") });
    expect(delivered.testQuality).toBeUndefined();
    const meta: ReportMeta = { client: "Synthetic", subtitle: "Receipt acceptance", date: "2026-09-25", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Command receipts", scope: "Synthetic child", methodology: "M8", outOfScope: "Other modules" };
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta, undefined, undefined, delivered.testQuality);
    const htmlPath = join(repo, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("output-limit-exceeded");
    expect(html).toContain("ENOBUFS");
    expect(html).not.toContain('class="tq-score"');
  });

  it.each([
    { exit: 0, threshold: undefined, accepted: true },
    { exit: 1, threshold: 80, accepted: true },
    { exit: 1, threshold: undefined, accepted: false },
    { exit: 1, threshold: 0, accepted: false },
    { exit: 2, threshold: 80, accepted: false },
  ])("accepts upstream exit $exit with threshold $threshold only when the completed result explains it", async ({ exit, threshold, accepted }) => {
    const repo = fixtureRepo({ "src/add.ts": "export const add = (a, b) => a + b;", "src/add.test.ts": REAL_SPEC });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest", thresholds: { break: threshold } }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const bin = join(repo, "node_modules/.bin/stryker");
    writeFileSync(bin, readFileSync(bin, "utf8").replace('schemaVersion: "1"', 'config: cfg, schemaVersion: "1"').replace('status: "Killed"', 'status: "Survived", testsCompleted: 1').replace("process.exit(0);", `process.exit(${exit});`));
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out);
    expect(artifact.executionReceipt.outcome).toEqual({ state: "exited", exitCode: exit, signal: null });
    if (accepted) expect(artifact.summary.overall.mutationScore).toBe(0);
    else {
      expect(artifact).not.toHaveProperty("summary");
      expect(artifact.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining(`exit ${exit}`) });
    }
  });
});

describe("mutation-scan --detect-only (#470/#252, child process, no stryker on PATH)", () => {
  it("exits 0 with an empty findings array when a meaningful suite is present — never invoking Stryker", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    expect(JSON.parse(out)).toEqual([]);
  });

  it("emits the M8-00 zero-coverage finding when the harness's only spec is a placeholder (#252)", async () => {
    const repo = fixtureRepo({ "src/smoke.test.ts": `it("works", () => { expect(true).toBe(true); });\n` });
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding };
    expect(parsed.finding.id).toBe("M8-00");
    expect(parsed.finding.evidence).toContain("placeholder");
  });

  it("emits M8-00 when a harness is configured but zero test files exist (#252)", async () => {
    const repo = fixtureRepo({});
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding };
    expect(parsed.finding.id).toBe("M8-00");
    expect(parsed.finding.evidence).toContain("ZERO test files");
  });

  it("counts a test/ folder without a .test suffix (#3612)", async () => {
    const repo = fixtureRepo({ "test/add.js": REAL_SPEC });
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    expect(JSON.parse(out)).toEqual([]);
  });

  it("reports a gap, not M8-00, when a runner configuration is present and nothing was counted (#3612)", async () => {
    const repo = fixtureRepo({ "vitest.config.js": `export default { test: { include: ["checks/**/*.check.js"] } };\n`, "checks/add.check.js": REAL_SPEC });
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding?: Finding; moduleRecord: { status: string; note: string } };
    expect(parsed.finding).toBeUndefined();
    expect(parsed.moduleRecord.status).toBe("partial");
    expect(parsed.moduleRecord.note).toContain("Not assessed, not absent: vitest.config.js");
  });

  // Negative control, updated for #513: WITHOUT --detect-only the same repo now proceeds to the
  // mutation rung — no config, so it reaches the scaffold path and (lacking --install and any
  // Stryker packages) degrades to the machine-readable partial verdict instead of the old ENOENT
  // crash. --detect-only remains the corpus-drift protection: it alone yields the bare [] shape
  // and never enters the mutation rung.
  it("negative control: WITHOUT --detect-only the same repo enters the mutation rung and degrades loudly, not to []", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord?: { status: string; note: string } };
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/--install/);
  });
});

// #513: a suite-bearing target with no Stryker config gets the scaffold path, whose every degrade
// is a loud, machine-readable ladder statement — never a crash, never a silent skip.
describe("mutation-scan scaffold degradation ladder (#513, child process)", () => {
  // GitLab #3312: the reason this fixture's row used to give was "no recognized test runner".
  it("a node:test suite without Stryker: names the runner and asks for Stryker's core alone", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-m8-cli-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "node --test" } }));
    writeFileSync(join(repo, "sum.test.js"), `const test = require("node:test");\nconst assert = require("node:assert");\ntest("sums", () => { assert.equal([1, 2].length, 2); });\n`);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const note = (JSON.parse(out) as { moduleRecord?: { note: string } }).moduleRecord?.note;
    expect(note).toContain("the target has a node:test suite but no Stryker install (@stryker-mutator/core missing)");
    expect(note).toContain("--install");
  });

  it("no recognized test runner (ava-only harness): degrades naming the detection gap and the ladder", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-m8-cli-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "ava" }, devDependencies: { ava: "^6.0.0" } }));
    // Two test files so #252's single-placeholder threshold can't trip — this fixture is about the
    // scaffold rung, not suite absence.
    writeFileSync(join(repo, "app.test.js"), `const test = require("ava");\ntest("adds", (t) => { t.is(1 + 2, 3); });\n`);
    writeFileSync(join(repo, "cli.test.js"), `const test = require("ava");\ntest("rejects", (t) => { t.throws(() => { throw new Error("x"); }); });\n`);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord?: { status: string; note: string } };
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/no recognized test runner/);
    expect(parsed.moduleRecord?.note).toMatch(/degradation ladder/);
    expect(parsed.moduleRecord?.note).toMatch(/--stub-check/);
  });

  it("recognized runner but no Stryker packages and no --install: degrades naming the exact unlock command", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord?: { note: string } };
    expect(parsed.moduleRecord?.note).toMatch(/vitest suite but no Stryker install/);
    expect(parsed.moduleRecord?.note).toMatch(/@stryker-mutator\/core, @stryker-mutator\/vitest-runner/);
    expect(parsed.moduleRecord?.note).toMatch(/npm install --no-save/);
  });

  // #1284/#1268: `npm install` at a pnpm-workspace target resolved only root packages (verified
  // against real inbox-zero/rallly clones — see src/scan/external-corpus.ts's M8 baselines). The
  // unlock command this ladder rung names must match the target's OWN lockfile-implied package
  // manager, not always npm.
  it("names `pnpm add -D` (not npm) as the unlock command for a target with a pnpm-lock.yaml", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    writeFileSync(join(repo, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord?: { note: string } };
    expect(parsed.moduleRecord?.note).toMatch(/pnpm add -D @stryker-mutator\/core @stryker-mutator\/vitest-runner/);
    expect(parsed.moduleRecord?.note).not.toMatch(/npm install/);
  });

  // GitLab #2530: a workspace member holds no lockfile of its own; the workspace root that governs it does, and that
  // lockfile names the manager its install runs with. The checkout (`.git`) is the workspace root, named with
  // --checkout-root as run-audit names it.
  function workspaceMember(manager: "pnpm" | "yarn"): { root: string; member: string } {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-workspace-")));
    dirs.push(root);
    mkdirSync(join(root, ".git"));
    const member = join(root, "packages", "app");
    mkdirSync(join(member, "src"), { recursive: true });
    if (manager === "pnpm") {
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "ws", private: true }));
      writeFileSync(join(root, "pnpm-workspace.yaml"), "packages:\n  - packages/*\n");
      writeFileSync(join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    } else {
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "ws", private: true, workspaces: ["packages/*"] }));
      writeFileSync(join(root, "yarn.lock"), "# yarn lockfile v1\n");
    }
    writeFileSync(join(member, "package.json"), JSON.stringify({ name: "app", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    writeFileSync(join(member, "src", "add.ts"), "export const add = (a: number, b: number) => a + b;\n");
    writeFileSync(join(member, "src", "add.test.ts"), REAL_SPEC);
    return { root, member };
  }
  const MEMBER_COMMAND = { pnpm: "pnpm add -D @stryker-mutator/core @stryker-mutator/vitest-runner", yarn: "yarn add -D @stryker-mutator/core @stryker-mutator/vitest-runner" } as const;

  it.each(["pnpm", "yarn"] as const)("names the %s workspace's own command as the unlock command for a member of it (GitLab #2530)", async (manager) => {
    const { root, member } = workspaceMember(manager);
    const { status, out } = await runCli(member, ["--checkout-root", root]);
    expect(status).toBe(0);
    const note = (JSON.parse(out) as { moduleRecord: { note: string } }).moduleRecord.note;
    expect(note).toContain(MEMBER_COMMAND[manager]);
    expect(note).not.toContain("npm install");
  });

  // 451-R1-1: run-audit passes --checkout-root only when the operator names one, so a member is also audited without it.
  // Its workspace root then lies above the named target and its manager is not settled (a reviewed refusal, !438): M8
  // names no install command (main named npm's) and says why, naming --checkout-root, through to the M8 row and report.
  it.each(["pnpm", "yarn"] as const)("names --checkout-root, not an install command, for a %s member audited without it (GitLab #2530, 451-R1-1)", async (manager) => {
    const { root, member } = workspaceMember(manager);
    const { status, out } = await runCli(member, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { moduleRecord: { note: string } };
    const row = await m8RowAndReport(member, root, artifact);
    for (const text of [artifact.moduleRecord.note, row.reason, row.html]) {
      expect(text).toContain("--checkout-root");
      expect(text).toContain("the package manager of its install root is not settled");
      expect(text).not.toContain("npm install");
      expect(text).not.toContain("re-run with --install");
    }
  });

  // The install itself, with stand-ins for the three managers that each fail: M8's reason quotes the command that ran and
  // says which manager it was and why. With the sandbox (macOS) the install goes into Stryker's copy; without it, in place.
  it.each([
    { manager: "pnpm" as const, sandbox: "default" },
    { manager: "yarn" as const, sandbox: "default" },
    { manager: "pnpm" as const, sandbox: "unavailable" },
    { manager: "yarn" as const, sandbox: "unavailable" },
  ])("installs a $manager workspace member with $manager, and says so when that fails (GitLab #2530, sandbox $sandbox)", async ({ manager, sandbox }) => {
    const { root, member } = workspaceMember(manager);
    const standins = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-managers-")));
    dirs.push(standins);
    for (const name of ["npm", "pnpm", "yarn"]) {
      writeFileSync(join(standins, name), `#!/bin/sh\necho "stand-in ${name} refused: $*" >&2\nexit 1\n`);
      chmodSync(join(standins, name), 0o755);
    }
    const env: Record<string, string> = { PATH: `${standins}:${dirname(process.execPath)}:/usr/bin:/bin`, ...(sandbox === "unavailable" ? { HARVEY_CLIENT_SANDBOX: "unavailable" } : {}) };
    const { status, out } = await runCli(member, ["--install", "--checkout-root", root], env);
    expect(status).toBe(0);
    const note = (JSON.parse(out) as { moduleRecord: { note: string } }).moduleRecord.note;
    expect(note).toContain(MEMBER_COMMAND[manager]);
    expect(note).toContain(`its workspace's own package manager, here ${manager}`);
    expect(note).not.toContain("npm install");
  });

  // Without --checkout-root the workspace root lies above what the operator named, so its manager is not settled: with no
  // sandbox, M8 installs nothing in place (main ran npm there) and says why, naming --checkout-root.
  it("installs nothing in place for a member whose workspace root was not named, and says why (GitLab #2530)", async () => {
    const { member } = workspaceMember("pnpm");
    const standins = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-managers-")));
    dirs.push(standins);
    for (const name of ["npm", "pnpm", "yarn"]) {
      writeFileSync(join(standins, name), `#!/bin/sh\necho "stand-in ${name} refused: $*" >&2\nexit 1\n`);
      chmodSync(join(standins, name), 0o755);
    }
    const { status, out } = await runCli(member, ["--install"], { PATH: `${standins}:${dirname(process.execPath)}:/usr/bin:/bin`, HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(status).toBe(0);
    const note = (JSON.parse(out) as { moduleRecord: { note: string } }).moduleRecord.note;
    expect(note).toContain("could not be installed into the target with the package manager of its install root");
    expect(note).toContain("--checkout-root");
    expect(note).not.toContain("npm install");
  });
});

// #504 end-to-end through the CLI: a replayed Stryker report that covers less than the target
// config's mutate globs must come out carrying the partial moduleRecord — the guard that a
// deliberately-scoped run can never be recorded as M8's measurement.
describe("mutation-scan --report scope verification (#504, child process)", () => {
  const killed = { id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } };

  function scopedFixture(reportFiles: string[]): { repo: string; reportPath: string } {
    const repo = fixtureRepo({
      "src/add.test.ts": REAL_SPEC,
      "src/add.ts": "export const add = (a: number, b: number) => a + b;\n",
      "src/mul.ts": "export const mul = (a: number, b: number) => a * b;\n",
    });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/**/*.ts", "!**/*.test.ts"] }));
    const reportPath = join(repo, "scoped-mutation.json");
    writeFileSync(reportPath, JSON.stringify({ schemaVersion: "1", files: Object.fromEntries(reportFiles.map((f) => [f, { mutants: [killed] }])) }));
    return { repo, reportPath };
  }

  it("a report covering a subset of the configured mutate scope emits the partial moduleRecord alongside its summary", async () => {
    const { repo, reportPath } = scopedFixture(["src/add.ts"]);
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary: unknown; scope: { scoped: boolean; missing: string[] }; moduleRecord?: { status: string; note: string } };
    expect(parsed.summary).toBeTruthy();
    expect(parsed.scope.scoped).toBe(true);
    expect(parsed.scope.missing).toEqual(["src/mul.ts"]);
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/never ran \(#504\)/);
  });

  it("a report covering the full configured mutate scope carries no moduleRecord — a real full run still reads ran", async () => {
    const { repo, reportPath } = scopedFixture(["src/add.ts", "src/mul.ts"]);
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { scope: { scoped: boolean; verified: boolean }; moduleRecord?: unknown };
    expect(parsed.scope).toMatchObject({ scoped: false, verified: true });
    expect(parsed.moduleRecord).toBeUndefined();
  });

  // #1309: the branch #504's own tests skipped — an UNVERIFIABLE scope (no on-disk Stryker config,
  // and the replayed report's own `config` carries no readable `mutate` array either) is neither a
  // proven full run nor a proven subset. Before this fix `scope.scoped` was false here too, so NO
  // moduleRecord was attached at all and the ledger read a full `ran` over a scope nobody verified.
  it("an unverifiable mutate scope (no readable config anywhere) emits a partial moduleRecord too — never a silent full ran", async () => {
    const repo = fixtureRepo({
      "src/add.test.ts": REAL_SPEC,
      "src/add.ts": "export const add = (a: number, b: number) => a + b;\n",
    });
    // No stryker.config.json on disk, and the replayed report carries no `config` field at all —
    // verifyMutationScope has no mutate globs to read from anywhere.
    const reportPath = join(repo, "unverifiable-mutation.json");
    writeFileSync(reportPath, JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [killed] } } }));
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary: unknown; scope: { scoped: boolean; verified: boolean }; moduleRecord?: { status: string; note: string } };
    expect(parsed.summary).toBeTruthy(); // a real summary is still computed and shown...
    expect(parsed.scope).toMatchObject({ scoped: false, verified: false });
    // ...but the moduleRecord must be present and partial, so the ledger cannot read `ran` (#1309).
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/#1309/);
    expect(parsed.moduleRecord?.note).toMatch(/not statically readable/);
  });

  // #1076: report.config.mutate is the EFFECTIVE scope Stryker actually ran with, sitting in the
  // JSON already loaded — previously only an external JSON stryker.conf FILE was read, so a target
  // using e.g. stryker.conf.mjs (or, as here, no on-disk config file the CLI can find at all) read
  // "not statically readable" no matter what. No stryker.config.json exists in this fixture; the
  // report's own `config.mutate` is the only scope source available.
  it("reads report.config.mutate as the scope source when no on-disk Stryker config is found", async () => {
    const repo = fixtureRepo({
      "src/add.test.ts": REAL_SPEC,
      "src/add.ts": "export const add = (a: number, b: number) => a + b;\n",
      "src/mul.ts": "export const mul = (a: number, b: number) => a * b;\n",
    });
    const reportPath = join(repo, "report-with-config.json");
    writeFileSync(reportPath, JSON.stringify({
      schemaVersion: "1",
      files: { "src/add.ts": { mutants: [killed] } },
      config: { mutate: ["src/**/*.ts", "!**/*.test.ts"], testRunner: "vitest" },
    }));
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { scope: { scoped: boolean; verified: boolean; missing: string[] }; rawReport: { config?: unknown } };
    expect(parsed.scope).toMatchObject({ scoped: true, verified: true, missing: ["src/mul.ts"] });
    // #1076: the raw parsed report travels with the artifact so a future fixture capture can be
    // pulled straight from a real --out, instead of the raw Stryker JSON being discarded after parse.
    expect(parsed.rawReport.config).toEqual({ mutate: ["src/**/*.ts", "!**/*.test.ts"], testRunner: "vitest" });
  });

  it("keeps all six ATC-shaped product reports routes in configured scope; dropping one is partial (#2125)", async () => {
    const routes = [
      "bookings-by-source", "campaigns", "cancellations", "first-vs-last-touch", "leads-by-source", "source-funnel",
    ].map((name) => `apps/main/src/app/api/reports/${name}/route.ts`);
    const repo = fixtureRepo(Object.fromEntries(routes.map((path) => [path, "export const GET = () => new Response();\n"])));
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ mutate: ["apps/main/src/**/*.ts"] }));
    const full = join(repo, "six-routes-full.json");
    writeFileSync(full, JSON.stringify({ schemaVersion: "1", files: Object.fromEntries(routes.map((path) => [path, { mutants: [killed] }])) }));
    const fullRun = await runCli(repo, ["--report", full]);
    expect(fullRun.status).toBe(0);
    const fullScope = JSON.parse(fullRun.out).scope as { expectedFileCount: number; files: Array<{ path: string; reported: boolean }> };
    expect(fullScope).toMatchObject({ expectedFileCount: 6, verified: true, scoped: false });
    expect(fullScope.files).toHaveLength(6);
    expect(fullScope.files.every((file) => file.reported)).toBe(true);

    const dropped = join(repo, "six-routes-dropped.json");
    writeFileSync(dropped, JSON.stringify({ schemaVersion: "1", files: Object.fromEntries(routes.slice(0, -1).map((path) => [path, { mutants: [killed] }])) }));
    const droppedRun = await runCli(repo, ["--report", dropped]);
    expect(droppedRun.status).toBe(0);
    const parsed = JSON.parse(droppedRun.out) as { scope: { expectedFileCount: number; missingCount: number; missing: string[]; files: Array<{ path: string; reported: boolean; absenceReason?: string }> }; moduleRecord?: { status: string } };
    expect(parsed.scope).toMatchObject({ expectedFileCount: 6, missingCount: 1, missing: [routes[5]] });
    expect(parsed.scope.files.find((file) => file.path === routes[5])).toMatchObject({
      reported: false,
      staged: "unknown for imported report",
      absenceReason: "configured and inventory-included; staging is unknown for this imported report; absent from the Stryker JSON report",
    });
    expect(parsed.moduleRecord?.status).toBe("partial");
  });

  it("counts missing compiler-live overlay inputs in the actual imported mutation report", async () => {
    const repo = fixtureRepo({
      "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true }, files: ["outside.ts"] }),
      "outside.ts": "export { one } from './optional/overlay/live/one.js';\nexport { two } from './optional/overlay/live/two.js';\n",
      "optional/install.sh": [
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
        'OVERLAY_DIR="$SCRIPT_DIR/overlay"',
        'BACKUP_DIR="$ROOT_DIR/.optional-backup"',
        ...["one", "two", "three"].map((name) => `cp "$ROOT_DIR/live/${name}.ts" "$BACKUP_DIR/live/${name}.ts"`),
        ...["one", "two", "three"].map((name) => `cp "$OVERLAY_DIR/live/${name}.ts" "$ROOT_DIR/live/${name}.ts"`),
      ].join("\n"),
      ...Object.fromEntries(["one", "two", "three"].flatMap((name) => [
        [`live/${name}.ts`, `export const original${name} = true;\n`],
        [`optional/overlay/live/${name}.ts`, `export const ${name} = true;\n`],
      ])),
    });
    const reportPath = join(repo, "overlay-report.json");
    writeFileSync(reportPath, JSON.stringify({ schemaVersion: "1", config: { mutate: ["outside.ts", "optional/**/*.ts"] }, files: { "outside.ts": { mutants: [killed] } } }));
    const result = await runCli(repo, ["--report", reportPath]);
    expect(result.status).toBe(0);
    const parsed = JSON.parse(result.out) as {
      scope: { configuredFileCount: number; expectedFileCount: number; verified: boolean; missing: string[]; files: Array<{ path: string; inventory: string }> };
      moduleRecord?: { status: string };
    };
    expect(parsed.scope).toMatchObject({ configuredFileCount: 4, expectedFileCount: 3, verified: false });
    expect(parsed.scope.missing).toEqual(["optional/overlay/live/one.ts", "optional/overlay/live/two.ts"]);
    expect(parsed.scope.files.find((file) => file.path === "optional/overlay/live/three.ts")).toMatchObject({ inventory: "excluded" });
    expect(parsed.moduleRecord?.status).toBe("partial");
  });

  it("inherits root product boundaries when an app workspace is scanned directly (#2132)", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-workspace-inventory-"));
    dirs.push(root);
    const app = join(root, "apps/web");
    const write = (base: string, rel: string, text: string) => {
      mkdirSync(dirname(join(base, rel)), { recursive: true });
      writeFileSync(join(base, rel), text);
    };
    write(root, "package.json", JSON.stringify({ name: "root", private: true, packageManager: "pnpm@9.0.0", workspaces: ["apps/*"] }));
    write(root, "pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    write(root, ".npmrc", "store-dir=apps/web/package-cache\n");
    write(root, "tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps/web/compiled" } }));
    write(app, "package.json", JSON.stringify({ name: "web", private: true }));
    write(app, "stryker.config.json", JSON.stringify({ mutate: ["**/*.ts"] }));
    const authored = ["src/index.ts", "src/live.ts", "src/app/reports/dead.ts", "src/app/dist/dead.ts"];
    for (const path of authored) write(app, path, "export const authored = true;\n");
    const excluded = [".pnpm-store/v3/pkg/dead.ts", "package-cache/v3/pkg/dead.ts", "compiled/dead.ts"];
    for (const path of excluded) write(app, path, "export const generated = true;\n");
    const reportPath = join(root, "workspace-report.json");
    writeFileSync(reportPath, JSON.stringify({ schemaVersion: "1", files: Object.fromEntries(authored.map((path) => [path, { mutants: [killed] }])) }));

    const result = await runCli(app, ["--report", reportPath]);
    expect(result.status).toBe(0);
    const parsed = JSON.parse(result.out) as {
      scope: {
        configuredFileCount: number;
        expectedFileCount: number;
        missing?: string[];
        scoped: boolean;
        files: Array<{ path: string; inventory: string; inventoryReason?: string; reported: boolean }>;
      };
    };
    expect(parsed.scope).toMatchObject({ configuredFileCount: 7, expectedFileCount: 4, verified: true, scoped: false });
    expect(parsed.scope.missing).toBeUndefined();
    for (const path of excluded) {
      expect(parsed.scope.files.find((file) => file.path === path)).toMatchObject({
        inventory: "excluded",
        inventoryReason: expect.any(String),
        reported: false,
      });
    }
    expect(parsed.scope.files.filter((file) => file.reported).map((file) => file.path).sort()).toEqual([...authored].sort());
  });

  it("records flat and nested files as excluded when root output contains the whole app workspace (#2132)", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-whole-workspace-"));
    dirs.push(root);
    const app = join(root, "apps/web");
    const write = (base: string, rel: string, text: string) => {
      mkdirSync(dirname(join(base, rel)), { recursive: true });
      writeFileSync(join(base, rel), text);
    };
    write(root, "package.json", JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(root, "tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps" } }));
    write(app, "package.json", JSON.stringify({ name: "web", private: true }));
    write(app, "stryker.config.json", JSON.stringify({ mutate: ["**/*.ts"] }));
    const generated = ["generated.ts", "src/generated.ts"];
    for (const path of generated) write(app, path, "export const generated = true;\n");
    const reportPath = join(root, "whole-workspace-report.json");
    writeFileSync(reportPath, JSON.stringify({ schemaVersion: "1", files: Object.fromEntries(generated.map((path) => [path, { mutants: [killed] }])) }));

    const result = await runCli(app, ["--report", reportPath]);
    expect(result.status).toBe(0);
    const parsed = JSON.parse(result.out) as {
      scope: { configuredFileCount: number; expectedFileCount: number; verified: boolean; files: Array<{ path: string; inventory: string; inventoryReason?: string }> };
      moduleRecord?: { status: string };
    };
    expect(parsed.scope).toMatchObject({ configuredFileCount: 2, expectedFileCount: 0, verified: false });
    for (const path of generated) {
      expect(parsed.scope.files.find((file) => file.path === path)).toMatchObject({
        inventory: "excluded",
        inventoryReason: expect.stringContaining("tsconfig.json"),
      });
    }
    expect(parsed.moduleRecord?.status).toBe("partial");
  });
});

describe("mutation source aliases across discovery and disposable execution", () => {
  const subject = "export function one() { return 2; }\n";
  function aliasFixture(): string {
    const root = fixtureRepo({
      "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true }, files: ["outside.ts"] }),
      "outside.ts": "export { one } from './active-alias/one.js';\n",
      "alias.test.ts": "import { one } from './active-alias/one';\nit('works', () => { expect(one()).toBe(2); });\n",
      "optional/overlay/live/one.ts": subject,
      "optional/overlay/live/two.ts": "export const inactive = true;\n",
      "live/one.ts": "export const originalOne = true;\n",
      "live/two.ts": "export const originalTwo = true;\n",
      "optional/install.sh": [
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        'ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"',
        'OVERLAY_DIR="$SCRIPT_DIR/overlay"', 'BACKUP_DIR="$ROOT_DIR/.backup"',
        ...["one", "two"].map((name) => `cp "$ROOT_DIR/live/${name}.ts" "$BACKUP_DIR/live/${name}.ts"`),
        ...["one", "two"].map((name) => `cp "$OVERLAY_DIR/live/${name}.ts" "$ROOT_DIR/live/${name}.ts"`),
      ].join("\n"),
      "node_modules/pkg/index.js": "module.exports = 1;\n",
    });
    symlinkSync("optional/overlay/live", join(root, "active-alias"));
    return root;
  }

  it.each(["stub", "coverage", "ts7"])("keeps aliases and baseline/mutation writes inside the filtered %s copy", async (mode) => {
    sandboxOff();
    const repo = aliasFixture(), receiptsDir = mkdtempSync(join(tmpdir(), "harvey-alias-receipts-"));
    dirs.push(receiptsDir);
    const receipt = join(receiptsDir, "rows.jsonl");
    const record = `const fs = require('node:fs'), path = require('node:path');
fs.appendFileSync(${JSON.stringify(receipt)}, JSON.stringify({ cwd: process.cwd(), alias: fs.realpathSync('active-alias/one.ts'), inactive: fs.existsSync('active-alias/two.ts'), original: fs.readFileSync(${JSON.stringify(join(repo, "optional/overlay/live/one.ts"))}, 'utf8'), staged: fs.readFileSync('active-alias/one.ts', 'utf8'), dependency: fs.existsSync('node_modules/pkg/index.js') }) + '\\n');\n`;
    const reportPath = join(receiptsDir, "raw.json");
    writeFileSync(reportPath, `{ "schemaVersion": "1", "config": { "mutate": ["active-alias/one.ts"] }, "files": { "active-alias/one.ts": { "mutants": [] } } }`);
    let cliArgs: string[];
    if (mode === "stub") {
      const recorder = join(receiptsDir, "record.cjs");
      writeFileSync(recorder, record);
      cliArgs = ["--stub-check", "--test-cmd", `node ${recorder}`];
    } else {
      const binDir = join(repo, "node_modules/.bin");
      mkdirSync(binDir, { recursive: true });
      if (mode === "coverage") {
        const binary = join(binDir, "vitest");
        writeFileSync(binary, `#!/usr/bin/env node\n${record}const out = process.argv.find(a => a.includes('Directory=')).split('=')[1]; fs.mkdirSync(out, {recursive:true}); fs.writeFileSync(path.join(out, 'coverage-summary.json'), JSON.stringify({total:{lines:{total:1,covered:1,pct:100}}}));\n`);
        chmodSync(binary, 0o755);
        cliArgs = ["--report", reportPath];
      } else {
        writeFileSync(join(receiptsDir, "base.json"), JSON.stringify({ compilerOptions: { noEmit: true } }));
        writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: `${relative(repo, receiptsDir)}/base.json`, files: ["outside.ts"] }));
        mkdirSync(join(repo, "node_modules/typescript"));
        writeFileSync(join(repo, "node_modules/typescript/package.json"), JSON.stringify({ name: "typescript", version: "7.0.2" }));
        writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["active-alias/one.ts"], inPlace: true }));
        const binary = join(binDir, "stryker");
        writeFileSync(binary, `#!/usr/bin/env node\n${record}const cfg=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));fs.mkdirSync(path.dirname(cfg.jsonReporter.fileName),{recursive:true});fs.copyFileSync(${JSON.stringify(reportPath)},cfg.jsonReporter.fileName);\n`);
        chmodSync(binary, 0o755);
        cliArgs = [];
      }
    }
    const result = await runCli(repo, cliArgs);
    expect(result.status).toBe(0);
    const rows = readFileSync(receipt, "utf8").trim().split("\n").map((row) => JSON.parse(row) as { cwd: string; alias: string; inactive: boolean; original: string; staged: string; dependency: boolean });
    expect(rows.length).toBeGreaterThan(0);
    if (mode === "stub") expect(rows.some((row) => row.staged !== subject)).toBe(true);
    for (const row of rows) {
      expect(row.cwd).not.toBe(realpathSync(repo));
      expect(row.alias.startsWith(`${row.cwd}/`)).toBe(true);
      // 431-R2-1: Stryker's copy holds what Stryker reads in place, the overlay's other file included; the stub-check and
      // line-coverage copies keep the inventory's population.
      expect(row.inactive).toBe(mode === "ts7");
      expect(row.original).toBe(subject);
      expect(row.dependency).toBe(true);
      expect(existsSync(row.cwd)).toBe(false);
    }
    expect(readFileSync(join(repo, "optional/overlay/live/one.ts"), "utf8")).toBe(subject);
  });

  it("returns an explicit unassessed scope before counting tests through an external alias", async () => {
    const external = fixtureRepo({ "external.test.ts": REAL_SPEC });
    const repo = fixtureRepo({ "live.ts": "export const live = true;\n" });
    symlinkSync(external, join(repo, "external-tests"));
    const scopePath = join(repo, "scope.json");
    const result = await runCli(repo, ["--detect-only", "--scope-out", scopePath]);
    expect(result.status).toBe(0);
    expect(JSON.parse(result.out)).toMatchObject({ moduleRecord: { status: "partial" }, sourceScope: { status: "not-assessed", reason: expect.stringContaining("external-tests") } });
    expect(JSON.parse(readFileSync(scopePath, "utf8"))).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("outside") });
  });

  // GitLab #2354 (operator ruling 2026-11-28): a node_modules linked out of the target (a shared or cached install) is a
  // dependency folder, so M8 keeps its source scope; the same outside folder linked in as source stays held, by name.
  // The #2089 installed-runner test is the scoring run through such a node_modules.
  it.each([
    { link: "node_modules", outcome: "keeps its source scope", extendsFrom: "@acme/tsconfig/base.json", held: undefined },
    { link: "shared", outcome: "holds the source scope and names the link", extendsFrom: "./shared/@acme/tsconfig/base.json", held: "Source alias shared resolves outside the selected source tree; its external population is not assessed" },
  ])("a $link folder linked out of the target $outcome", async ({ link, extendsFrom, held }) => {
    const install = mkdtempSync(join(tmpdir(), "harvey-m8-linked-install-"));
    dirs.push(install);
    mkdirSync(join(install, "@acme", "tsconfig"), { recursive: true });
    writeFileSync(join(install, "@acme", "tsconfig", "base.json"), JSON.stringify({ compilerOptions: { strict: true } }));
    const repo = fixtureRepo({ "src/add.ts": "export const add = (a: number, b: number) => a + b;\n", "src/add.test.ts": REAL_SPEC });
    writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: extendsFrom, include: ["src"] }));
    symlinkSync(install, join(repo, link));
    const scopePath = join(mkdtempSync(join(tmpdir(), "harvey-m8-linked-scope-")), "scope.json");
    dirs.push(dirname(scopePath));
    const result = await runCli(repo, ["--detect-only", "--scope-out", scopePath]);
    expect(result.status).toBe(0);
    const output = JSON.parse(result.out) as { sourceScope?: { status: string; reason: string } };
    if (held) {
      expect(output).toMatchObject({ moduleRecord: { status: "partial" }, sourceScope: { status: "not-assessed", reason: held } });
    } else {
      expect(output.sourceScope).toBeUndefined();
      expect(JSON.parse(readFileSync(scopePath, "utf8"))).toMatchObject({ unitsExamined: 1 });
    }
  });

  // 431-R2-1: Stryker's copy holds the declared output folder too, so the workspace link is re-pointed into the copy and
  // nothing leads the run back to the original; the stub-check and line-coverage copies still leave it out and say so.
  it("keeps a workspace package in a declared output folder inside Stryker's copy (431-R2-1)", async () => {
    sandboxOff();
    const repo = fixtureRepo({
      "src/add.ts": "export function add(a: number, b: number) { return a + b; }\n", "src/add.test.ts": REAL_SPEC,
      "vite.config.ts": "export default { build: { outDir: 'excluded' } };\n",
      "excluded/index.ts": "export const excluded = true;\n",
    });
    mkdirSync(join(repo, "node_modules", ".bin"), { recursive: true });
    symlinkSync("../excluded", join(repo, "node_modules/workspace"));
    const receiptsDir = mkdtempSync(join(tmpdir(), "harvey-alias-receipts-"));
    dirs.push(receiptsDir);
    const receipt = join(receiptsDir, "row.json");
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"] }));
    const binary = join(repo, "node_modules/.bin/stryker");
    writeFileSync(binary, `#!/usr/bin/env node
const fs = require('node:fs'), path = require('node:path');
fs.writeFileSync(${JSON.stringify(receipt)}, JSON.stringify({ cwd: process.cwd(), workspace: fs.realpathSync('node_modules/workspace') }));
const cfg = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
fs.mkdirSync(path.dirname(cfg.jsonReporter.fileName), { recursive: true });
fs.writeFileSync(cfg.jsonReporter.fileName, ${MINIMAL_REPORT_JSON});
`);
    chmodSync(binary, 0o755);
    const result = await runCli(repo, []);
    expect(result.status).toBe(0);
    const row = JSON.parse(readFileSync(receipt, "utf8")) as { cwd: string; workspace: string };
    expect(row.cwd).not.toBe(realpathSync(repo));
    expect(row.workspace).toBe(join(row.cwd, "excluded"));
  });

  it.each(["stub", "coverage"])("discloses a missing first-party workspace mirror before the %s runner can escape", async (mode) => {
    const repo = fixtureRepo({
      "src/add.ts": "export function add(a: number, b: number) { return a + b; }\n", "src/add.test.ts": REAL_SPEC,
      "vite.config.ts": "export default { build: { outDir: 'excluded' } };\n",
      "excluded/index.ts": "export const excluded = true;\n",
    });
    mkdirSync(join(repo, "node_modules"));
    symlinkSync("../excluded", join(repo, "node_modules/workspace"));
    const reportPath = join(repo, "raw.json");
    writeFileSync(reportPath, `{ "schemaVersion": "1", "files": { "src/add.ts": { "mutants": [] } } }`);
    if (mode === "ts7") {
      const base = mkdtempSync(join(tmpdir(), "harvey-alias-base-")); dirs.push(base);
      writeFileSync(join(base, "base.json"), JSON.stringify({ compilerOptions: { noEmit: true } }));
      writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: `${relative(repo, base)}/base.json`, files: ["src/add.ts"] }));
      mkdirSync(join(repo, "node_modules/typescript"));
      writeFileSync(join(repo, "node_modules/typescript/package.json"), JSON.stringify({ name: "typescript", version: "7.0.2" }));
      writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"] }));
    }
    const result = await runCli(repo, mode === "stub" ? ["--stub-check", "--test-cmd", "true"] : mode === "ts7" ? [] : ["--report", reportPath]);
    expect(result.status).toBe(0);
    const parsed = JSON.parse(result.out);
    if (mode === "stub") expect(parsed).toMatchObject({ runs: [], moduleRecord: { status: "partial", note: expect.stringContaining("workspace") } });
    else if (mode === "ts7") expect(parsed).toMatchObject({ moduleRecord: { status: "partial", note: expect.stringContaining("workspace") } });
    else expect(parsed.lineCoverage).toMatchObject({ status: "partial", reason: expect.stringContaining("workspace") });
  });
});

// GitLab #4259: a folder link that stays inside the target made Stryker stop with EISDIR, and a copy made without the link,
// or with a copy in its place, scored a suite that had silently lost test files. Through the real command, vitest and Stryker.
// A fixture with this repository's own Stryker and vitest installed, so a run over it is a real one.
function realStrykerTree(files: Record<string, string>, links: Record<string, string>): string {
  const repo = fixtureRepo(files);
  mkdirSync(join(repo, "node_modules", "@stryker-mutator"), { recursive: true });
  mkdirSync(join(repo, "node_modules", ".bin"));
  for (const name of ["vitest", "typescript", "@stryker-mutator/core", "@stryker-mutator/vitest-runner"]) symlinkSync(realpathSync(join(REPO_ROOT, "node_modules", name)), join(repo, "node_modules", name), "dir");
  symlinkSync("../@stryker-mutator/core/bin/stryker.js", join(repo, "node_modules", ".bin", "stryker"));
  for (const [path, leadsTo] of Object.entries(links)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    symlinkSync(leadsTo, join(repo, path));
  }
  return repo;
}

describe("mutation-scan on a tree holding a folder link (GitLab #4259, child process)", () => {
  type Output = { workspaces?: { id: string; state: string; reason: string }[]; summary?: { overall: { mutationScore: number } }; moduleRecord?: { status: string; note: string }; finding?: unknown; findings?: { id: string }[] };
  const spec = (subject: string) => `import { it, expect } from 'vitest';\nimport { grade } from '${subject}';\nit('grades', () => { expect([grade(1), grade(3)]).toEqual(['low', 'high']); });\n`;
  const GRADE = "export const grade = (n) => (n > 2 ? 'high' : 'low');\n";
  const SINGLE = JSON.stringify({ name: "one", type: "module", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } });

  async function notAssessed(repo: string, links: string): Promise<void> {
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toContain(`Mutation scoring did not run: the mutation tool (Stryker) cannot stage a folder link, and the files it would copy hold ${links}.`);
    expect([parsed.summary, parsed.finding, parsed.findings]).toEqual([undefined, undefined, undefined]);
    const row = await m8RowAndReport(repo, repo, parsed as Record<string, unknown>);
    expect(row.status).toBe("partial");
    for (const text of [row.reason, row.html]) expect(text).toContain(`cannot stage a folder link, and the files it would copy hold ${links}.`);
  }

  it("names the link on a workspace tree, in the workspace's row", async () => {
    const repo = realStrykerTree({
      "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["apps/*"], devDependencies: { vitest: "^3.0.0" } }),
      "apps/web/package.json": JSON.stringify({ name: "web", type: "module", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "apps/web/vitest.config.mjs": "export default { test: {} };\n",
      "apps/web/src/a.js": GRADE,
      "apps/web/src/a.test.js": spec("./a.js"),
      "shared/n.md": "notes\n",
    }, { "docs/s": "../shared" });
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    const web = parsed.workspaces!.find((row) => row.id === "workspace:apps/web")!;
    expect(web.state, web.reason).toBe("folder-link");
    expect(web.reason).toContain("the files it would copy hold 1: docs/s.");
    expect(parsed.summary).toBeUndefined();
    const row = await m8RowAndReport(repo, repo, parsed as Record<string, unknown>);
    expect(row.reason).toContain("the files it would copy hold 1: docs/s.");
  }, 240_000);

  // 597-R1-1 (A and B) and 597-R1-2: each read as a completed score near 7, with findings against code the suite tests.
  it.each<{ shape: string; links: Record<string, string>; named: string; files: Record<string, string> }>([
    { shape: "a test imports through a link to the mutated source", links: { vendor: "src/core" }, named: "1: vendor", files: { "src/core/grade.js": GRADE, "test/a.test.js": spec("../vendor/grade.js") } },
    { shape: "the linked folder's file imports beside it", links: { "src/vendor": "../shared/lib" }, named: "1: src/vendor", files: { "shared/util.js": "export const limit = 2;\n", "shared/lib/grade.js": "import { limit } from '../util.js';\nexport const grade = (n) => (n > limit ? 'high' : 'low');\n", "test/a.test.js": spec("../src/vendor/grade.js") } },
    { shape: "a test imports the linked source by its real path", links: { "src/shared": "../shared" }, named: "1: src/shared", files: { "shared/grade.js": GRADE, "test/a.test.js": spec("../shared/grade.js") } },
  ])("gives no score and no finding where $shape", async ({ links, named, files }) => {
    await notAssessed(realStrykerTree({ "package.json": SINGLE, ...files }, links), named);
  }, 240_000);

  // 597-R2-1: with `inPlace` Stryker makes no sandbox copy, so the link does no harm and stays in Harvey's copy. The
  // suite's only way to the mutated source is through the link.
  it.each([true, false])("reads the client's inPlace setting before refusing a link: %s", async (inPlace) => {
    const config = { testRunner: "vitest", plugins: ["@stryker-mutator/vitest-runner"], mutate: ["src/core/grade.js"], inPlace };
    const repo = realStrykerTree({ "package.json": SINGLE, "src/core/grade.js": GRADE, "test/a.test.js": spec("../vendor/grade.js").replace("grade(1)", "grade(2)"), "stryker.config.json": JSON.stringify(config) }, { vendor: "src/core" });
    if (!inPlace) return notAssessed(repo, "1: vendor");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.note).toBeUndefined();
    expect(parsed.summary?.overall.mutationScore).toBe(100);
  }, 240_000);

  // A process that may open everything (root) is stopped by setpriv with the override capabilities dropped.
  const REFUSED = ((): string[] | undefined => {
    const closed = mkdtempSync(join(tmpdir(), "harvey-m8-closed-"));
    chmodSync(closed, 0o000);
    try {
      return [[], ["setpriv", "--bounding-set=-dac_override,-dac_read_search", "--inh-caps=-dac_override,-dac_read_search"]].find((launcher) => {
        const [command, ...args] = [...launcher, process.execPath, "-e", "require('node:fs').readdirSync(process.argv[1])", closed];
        return /EACCES/.test(spawnSync(command!, args, { encoding: "utf8" }).stderr ?? "");
      });
    } finally {
      chmodSync(closed, 0o700);
      rmSync(closed, { recursive: true });
    }
  })();

  // 597-S1-1, 597-S1-2: with `ignorePatterns` reaching into the link's path the link was copied folder by folder before
  // Stryker started, and that listing ended the run on EACCES (or ENOSPC) with no record.
  it.skipIf(REFUSED === undefined).each<{ shape: string; config: Record<string, string> }>([
    { shape: "with no Stryker configuration", config: {} },
    { shape: "with ignorePatterns reaching into the link's path", config: { "stryker.config.json": JSON.stringify({ testRunner: "vitest", mutate: ["src/a.js"], ignorePatterns: ["docs/*/skip.md"] }) } },
  ])("ends with a record that names the unreadable folder, $shape (skipped where setpriv cannot stop the process)", async ({ config }) => {
    const repo = realStrykerTree({ "package.json": SINGLE, "src/a.js": GRADE, "test/a.test.js": spec("../src/a.js"), "shared/skip.md": "x\n", "shared/priv/x.md": "x\n", ...config }, { "docs/s": "../shared" });
    const closed = join(repo, "shared", "priv");
    chmodSync(closed, 0o000);
    try {
      const out = join(tmpdir(), `harvey-m8-4259-${process.pid}-${Object.keys(config).length}.json`);
      dirs.push(out);
      const [command, ...args] = [...REFUSED!, process.execPath, "--import", "tsx", CLI, repo, "--out", out];
      const run = spawnSync(command!, args, { cwd: REPO_ROOT, encoding: "utf8" });
      expect(run.status, run.stderr).toBe(0);
      const parsed = JSON.parse(readFileSync(out, "utf8")) as Output & { findings?: { id: string; evidence: string }[] };
      expect(parsed.moduleRecord?.note).toContain("cannot stage a folder link, and the files it would copy hold 1: docs/s.");
      expect(parsed.findings?.map((finding) => finding.id)).toEqual(["M8-UNREAD-00"]);
      for (const path of ["docs/s/priv/", "shared/priv/"]) expect(parsed.findings![0]!.evidence).toContain(path);
    } finally {
      chmodSync(closed, 0o700);
    }
  }, 240_000);

  it("scores a tree with no folder link", async () => {
    const { status, out } = await runCli(realStrykerTree({ "package.json": SINGLE, "src/a.js": GRADE, "test/a.test.js": spec("../src/a.js") }, {}), []);
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).summary?.overall.mutationScore).toBeGreaterThan(50);
  }, 240_000);
});

// GitLab #4289, #4294: what the copy made for Stryker does not hold. Each of these ended with a score and false findings,
// or with an uncaught ENOENT and no record. Through the real command, vitest and Stryker.
describe("mutation-scan on a tree its copy for Stryker does not fully hold (GitLab #4289, #4294, child process)", () => {
  type Output = { summary?: { overall: { mutationScore: number } }; moduleRecord?: { status: string; note: string }; finding?: unknown; findings?: { id: string }[]; unreadablePaths?: string[] };
  const GRADE = "export const grade = (n) => (n > 2 ? 'high' : 'low');\n";
  const smoke = "import { it, expect } from 'vitest';\nimport { grade } from '../src/a.js';\nit('high', () => { expect(grade(5)).toBe('high'); });\n";
  const full = (also?: string) => `import { it, expect } from 'vitest';\nimport { grade } from '../src/a.js';\n${also ? `import { x } from '${also}';\n` : ""}it('grades', () => { expect([grade(1), grade(3)${also ? ", x" : ""}]).toEqual(['low', 'high'${also ? ", 1" : ""}]); });\n`;

  function tree(files: Record<string, string>): string {
    const repo = fixtureRepo({ "package.json": JSON.stringify({ name: "one", type: "module", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }), "src/a.js": GRADE, "test/smoke.test.js": smoke, ...files });
    mkdirSync(join(repo, "node_modules", "@stryker-mutator"), { recursive: true });
    mkdirSync(join(repo, "node_modules", ".bin"));
    for (const name of ["vitest", "typescript", "@stryker-mutator/core", "@stryker-mutator/vitest-runner"]) symlinkSync(realpathSync(join(REPO_ROOT, "node_modules", name)), join(repo, "node_modules", name), "dir");
    symlinkSync("../@stryker-mutator/core/bin/stryker.js", join(repo, "node_modules", ".bin", "stryker"));
    return repo;
  }
  const ignoring = (name: string) => JSON.stringify({ testRunner: "vitest", plugins: ["@stryker-mutator/vitest-runner"], mutate: ["src/a.js"], ignorePatterns: [name] });

  async function notScored(repo: string, reason: string): Promise<void> {
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toContain(reason);
    expect([parsed.summary, parsed.finding, parsed.findings]).toEqual([undefined, undefined, undefined]);
    const row = await m8RowAndReport(repo, repo, parsed as Record<string, unknown>);
    expect(row.status).toBe("partial");
    for (const text of [row.reason, row.html]) expect(text).toContain(reason);
  }

  it.each<{ shape: string; folder: string; config: Record<string, string> }>([
    { shape: "a node_modules folder", folder: "node_modules/dep", config: {} },
    { shape: "a folder the ignorePatterns name", folder: "helpers", config: { "stryker.config.json": ignoring("helpers") } },
  ])("gives no score and names a link into $shape", async ({ folder, config }) => {
    const repo = tree({ [`${folder}/index.js`]: "export const x = 1;\n", "test/a.test.js": full("../vendor/index.js"), ...config });
    symlinkSync(folder, join(repo, "vendor"));
    await notScored(repo, "would leave out 1 link(s) it lists, because what they name is not in that copy");
  }, 240_000);

  // No link at all: only the comparison with the test files the checkout loads can see this one.
  it("gives no score where Stryker dropped a test file the checkout loads", async () => {
    const repo = tree({ "helpers/index.js": "export const x = 1;\n", "test/a.test.js": full("../helpers/index.js"), "stryker.config.json": ignoring("helpers") });
    await notScored(repo, "names no test from 1 test file(s)");
  }, 240_000);

  it("scores a tree whose other test files hold only skipped and todo tests", async () => {
    const only = (body: string) => `import { it, describe } from 'vitest';\nimport '../src/a.js';\n${body}\n`;
    const { status, out } = await runCli(tree({ "test/a.test.js": full(), "test/s.test.js": only("it.skip('s', () => {});"), "test/t.test.js": only("it.todo('t');") }), []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.note).toBeUndefined();
    expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
  }, 240_000);

  /** A stand-in Stryker that writes `report`, and a stand-in `vitest list` that runs `body`, with `out` naming its list. */
  function standIns(repo: string, report: unknown, body: string, version = "3.2.7"): void {
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/a.js"] }));
    for (const path of ["node_modules/vitest", "node_modules/.bin/stryker"]) rmSync(join(repo, path));
    mkdirSync(join(repo, "node_modules", "vitest"));
    writeFileSync(join(repo, "node_modules", "vitest", "package.json"), JSON.stringify({ name: "vitest", version }));
    writeFileSync(join(repo, "node_modules", "vitest", "vitest.mjs"), `import fs from "node:fs";\nconst out = process.argv.find((arg) => arg.startsWith("--json="))?.slice(7);\n${body}\n`);
    writeFileSync(join(repo, "node_modules", ".bin", "stryker"), `#!/usr/bin/env node
const fs = require("node:fs"), path = require("node:path");
const file = path.resolve(JSON.parse(fs.readFileSync(process.argv[3], "utf8")).jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, ${JSON.stringify(JSON.stringify(report))});
`);
    chmodSync(join(repo, "node_modules", ".bin", "stryker"), 0o755);
  }

  // A listing that gives nothing to compare with is said in the record, and the run still ends with one.
  it.each<{ shape: string; body: string; why: string }>([
    { shape: "writes no list", body: "", why: "Vitest wrote no list" },
    { shape: "writes text that is not JSON", body: "fs.writeFileSync(out, 'no');", why: "the list Vitest wrote is not valid JSON" },
    { shape: "writes JSON that is not a list", body: "fs.writeFileSync(out, '{}');", why: "what Vitest wrote is not a list" },
    { shape: "lists nothing", body: "fs.writeFileSync(out, '[]');", why: "`vitest list` named none of the test files Stryker reports" },
  ])("records that no test files were compared where Vitest $shape", async ({ body, why }) => {
    const repo = tree({ "test/a.test.js": full() });
    const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
    const report = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "test/a.test.js": { tests: [{ id: "t1", name: "grades" }] } }, files: { "src/a.js": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }] } } };
    standIns(repo, report, body);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toContain(why);
  }, 240_000);

  // Linux keeps any byte but `/` and NUL in a name; APFS takes only UTF-8, so this fixture is made on Linux.
  it.skipIf(process.platform !== "linux").each<{ shape: string; path: string; named: string }>([
    { shape: "a file", path: "docs/n\xff", named: "docs/n%FF" },
    { shape: "a source file", path: "src/n\xff.js", named: "src/n%FF.js" },
    { shape: "a folder", path: "src/d\xff/y.js", named: "src/d%FF/" },
  ])("ends with a record that names $shape whose name is not UTF-8", async ({ path, named }) => {
    const repo = tree({ "test/a.test.js": full(), "docs/keep.md": "x\n" });
    const bytes = Buffer.concat([Buffer.from(`${repo}/`), Buffer.from(path, "latin1")]);
    const slash = bytes.lastIndexOf("/");
    mkdirSync(bytes.subarray(0, slash), { recursive: true });
    writeFileSync(bytes, "export const y = 2;\n");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.unreadablePaths).toEqual([named]);
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toContain("A name that is not valid UTF-8 text is shown with each byte that does not decode as %XX");
    expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
    const row = await m8RowAndReport(repo, repo, parsed as Record<string, unknown>);
    for (const text of [row.reason, row.html]) expect(text).toContain(named);
  }, 240_000);

  // 633-R1-5: two names that differ only in the byte that does not decode read as one text, and so does a readable
  // sibling holding a real U+FFFD.
  it.skipIf(process.platform !== "linux").each<{ shape: string; latin1: string[]; readable: string[]; named: string[] }>([
    { shape: "two names that differ only in the bad byte", latin1: ["src/n\xe8.js", "src/n\xe9.js"], readable: [], named: ["src/n%E8.js", "src/n%E9.js"] },
    { shape: "one beside a sibling holding a real U+FFFD", latin1: ["src/n\xff.js"], readable: ["src/n\ufffd.js"], named: ["src/n%FF.js"] },
  ])("names and counts $shape", async ({ latin1, readable, named }) => {
    const repo = tree({ "test/a.test.js": full(), ...Object.fromEntries(readable.map((path) => [path, "export const z = 1;\n"])) });
    for (const path of latin1) writeFileSync(Buffer.concat([Buffer.from(`${repo}/`), Buffer.from(path, "latin1")]), "export const y = 2;\n");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.unreadablePaths).toEqual(named);
    expect(parsed.moduleRecord?.note).toContain(`${named.length} file${named.length === 1 ? "" : "s"} the audit could not read`);
    for (const name of named) expect(parsed.moduleRecord?.note).toContain(name);
    expect(parsed.moduleRecord?.note).toContain(`left out ${named.length} file(s), folder(s) or link(s)`);
  }, 240_000);

  /** Every path of `repo` but node_modules, with what each file holds. */
  function holds(repo: string): Record<string, string> {
    const under = (folder: string): [string, string][] => readEntriesLstatSafe(folder).flatMap((entry): [string, string][] => {
      if (entry.name === "node_modules" || entry.name === "m8-out.json") return [];
      return [[relative(repo, entry.path), entry.isFile ? readFileSync(entry.path, "utf8") : ""], ...(entry.isDirectory ? under(entry.path) : [])];
    });
    return Object.fromEntries(under(repo).sort(([a], [b]) => a.localeCompare(b)));
  }
  // Writes both where it is run from and beside itself, which is what a route or type generator does on load.
  const GENERATOR = `import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
export default { plugins: [{ name: 'gen', configResolved() { writeFileSync('generated.d.ts', 'x'); writeFileSync(fileURLToPath(new URL('./beside.d.ts', import.meta.url)), 'x'); } }] };
`;
  const writingTest = (from: string) => `import { mkdirSync, writeFileSync } from 'node:fs';
import { it, expect } from 'vitest';
import { grade } from '${from}';
mkdirSync('test/output', { recursive: true });
writeFileSync('test/output/o.txt', 'x');
it('grades', () => { expect([grade(1), grade(3)]).toEqual(['low', 'high']); });
`;

  async function scoredAndUnchanged(repo: string, target: string): Promise<Output> {
    const before = holds(repo);
    const { status, out } = await runCli(target, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(holds(repo)).toEqual(before);
    expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
    return parsed;
  }

  // 633-S1-1, 633-R1-1: the listing loads the client's configuration and test files, which may write.
  it("leaves the checkout as it was where a test file and a config plugin write on load", async () => {
    const repo = tree({ "test/a.test.js": writingTest("../src/a.js"), "vitest.config.mjs": GENERATOR });
    const parsed = await scoredAndUnchanged(repo, repo);
    expect(parsed.moduleRecord?.note).toBeUndefined();
  }, 240_000);

  it("leaves a workspace root as it was where its suite writes on load, on the root-scoped route", async () => {
    const repo = tree({ "package.json": JSON.stringify({ name: "ws", private: true, type: "module", workspaces: ["apps/*"], scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }), "apps/web/package.json": JSON.stringify({ name: "web", type: "module" }), "apps/web/src/a.js": GRADE, "test/a.test.js": writingTest("../apps/web/src/a.js"), "vitest.config.mjs": GENERATOR });
    rmSync(join(repo, "test", "smoke.test.js"));
    rmSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, ".git"));
    const parsed = await scoredAndUnchanged(repo, join(repo, "apps", "web"));
    expect(parsed.moduleRecord?.note ?? "").not.toContain("could not compare");
  }, 240_000);

  // 633-R1-3: Vite resolves an import to its real path, so a source spelled through a link is related to no test.
  it("gives no score where Stryker dropped a test file of a target reached through a link", async () => {
    const repo = tree({ "helpers/index.js": "export const x = 1;\n", "test/a.test.js": full("../helpers/index.js"), "stryker.config.json": ignoring("helpers") });
    const linked = join(repo, "..", `${basename(repo)}-link`);
    symlinkSync(repo, linked);
    dirs.push(linked);
    await notScored(linked, "names no test from 1 test file(s)");
  }, 240_000);

  // 633-R1-2: the client's workspace file is what its suite loads, and Vitest looks for it beside the configuration.
  it("scores a tree whose vitest.workspace file leaves a spec out", async () => {
    const repo = tree({ "test/a.test.js": full(), "e2e/login.spec.js": "import '../src/a.js';\nimport { it } from 'vitest';\nit('logs in', () => {});\n", "vitest.workspace.js": "export default [{ test: { name: 'unit', include: ['test/**/*.test.js'] } }];\n" });
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.note).toBeUndefined();
    expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
  }, 240_000);

  const CONFIGURED = { testRunner: "vitest", plugins: ["@stryker-mutator/vitest-runner"], mutate: ["src/a.js"] };
  it.each<{ shape: string; files: Record<string, string>; why: string }>([
    { shape: "ignorePatterns names its folder", files: { "integration/slow.test.js": smoke, "stryker.config.json": ignoring("integration") }, why: "The client's own configuration leaves out integration/slow.test.js: Stryker's `ignorePatterns` option" },
    { shape: "testFiles does not name it", files: { "stryker.config.json": JSON.stringify({ ...CONFIGURED, testFiles: ["test/a.test.js"] }) }, why: "The client's own configuration leaves out test/smoke.test.js: Stryker's `testFiles` option" },
    { shape: "the Vitest configuration excludes it in a Stryker worker", files: { "test/slow.test.js": smoke, "vitest.config.mjs": "export default { test: { exclude: ['node_modules/**', ...(process.env.STRYKER_MUTATOR_WORKER ? ['test/slow.test.js'] : [])] } };\n" }, why: "The client's own configuration leaves out test/slow.test.js: the Vitest configuration does not list it when `STRYKER_MUTATOR_WORKER` is set" },
  ])("withholds the score and says the client's configuration left a test file out where $shape", async ({ files, why }) => {
    const repo = tree({ "test/a.test.js": full(), ...files });
    await notScored(repo, why);
  }, 240_000);

  // 633-R2-1: a tsconfig chain that leaves the target is rewritten in the listing's copy as in Stryker's. Stryker works on
  // such a tree where `tsconfigFile` names no file (Harvey's own TypeScript 7 bypass sets it so).
  const TYPED = "export const grade = (n: number): string => (n > 2 ? 'high' : 'low');\n";
  it.each<{ shape: string; dropped: boolean }>([
    { shape: "Stryker drops a test file", dropped: true },
    { shape: "nothing is dropped", dropped: false },
  ])("compares a target whose tsconfig extends a file above it, where $shape", async ({ dropped }) => {
    const typed = (also?: string) => full(also).replace("../src/a.js", "../src/a");
    const repo = tree({ "src/a.ts": TYPED, "helpers/index.ts": "export const x: number = 1;\n", "test/a.test.ts": typed(dropped ? "../helpers/index" : undefined), "test/smoke.test.ts": smoke.replace("../src/a.js", "../src/a"), "stryker.config.json": JSON.stringify({ ...CONFIGURED, mutate: ["src/a.ts"], tsconfigFile: "no-such.json", ...(dropped ? { ignorePatterns: ["helpers"] } : {}) }) });
    for (const path of ["src/a.js", "test/smoke.test.js"]) rmSync(join(repo, path));
    const above = join(repo, "..", `${basename(repo)}-base.json`);
    dirs.push(above);
    writeFileSync(above, JSON.stringify({ compilerOptions: { strict: true } }));
    writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: `../${basename(above)}` }));
    if (dropped) return notScored(repo, "names no test from 1 test file(s)");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.note).toBeUndefined();
    expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
  }, 240_000);

  // 633-R2-1: Vitest 4 is not installed here, so its refusal of `test.workspace` is the stand-in's.
  it.each<{ shape: string; listed: string[] }>([
    { shape: "Stryker drops a test file", listed: ["test/a.test.js", "test/b.test.js"] },
    { shape: "nothing is dropped", listed: ["test/a.test.js"] },
  ])("names no workspace file to Vitest 4, where $shape", async ({ listed }) => {
    const repo = tree({ "test/a.test.js": full(), "vitest.workspace.js": "export default ['.'];\n" });
    const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
    const report = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "test/a.test.js": { tests: [{ id: "t1", name: "grades" }] } }, files: { "src/a.js": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }] } } };
    standIns(repo, report, `const wrapper = await import(process.argv[process.argv.indexOf("--config") + 1]);
if ((await wrapper.default({})).test.workspace) { process.stderr.write("Error: test.workspace is not supported\\n"); process.exit(1); }
fs.writeFileSync(out, JSON.stringify(${JSON.stringify(listed)}.map((file) => ({ file: process.cwd() + "/" + file }))));`, "4.1.0");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    if (listed.length > 1) expect(parsed.moduleRecord?.note).toContain("names no test from 1 test file(s)");
    else expect(parsed.moduleRecord?.note).toBeUndefined();
    expect(parsed.summary === undefined).toBe(listed.length > 1);
  }, 240_000);

  // 633-R2-2: the system's message of a full disk holds this machine's paths, and the score is Stryker's already.
  it("keeps the score and reads partial where the copy for the listing cannot be written", async () => {
    const repo = tree({ "test/a.test.js": full() });
    const hooks = mkdtempSync(join(tmpdir(), "harvey-m8-full-disk-"));
    dirs.push(hooks);
    writeFileSync(join(hooks, "full.cjs"), `const fs = require("node:fs");
const copy = fs.copyFileSync;
fs.copyFileSync = (from, to, ...rest) => {
  if (String(to).includes("harvey-test-list-")) throw Object.assign(new Error("ENOSPC: no space left on device, copyfile '" + from + "' -> '" + to + "'"), { code: "ENOSPC" });
  return copy(from, to, ...rest);
};
require("node:module").syncBuiltinESMExports();
`);
    const { status, out } = await runCli(repo, [], { NODE_OPTIONS: `--require ${join(hooks, "full.cjs")}` });
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toContain("Harvey could not prepare a copy of the checkout to list its test files in (ENOSPC)");
    expect(parsed.moduleRecord?.note).not.toContain(basename(repo));
    expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
  }, 240_000);

  // 633-S2-1: a test file that throws at load from an installed package. Vitest prints that frame as parent steps from the
  // copy down to where the package really is.
  it.each<{ shape: string; linked: boolean; message: string; said: string }>([
    { shape: "a package of the checkout", linked: false, message: "'b: setup needed'", said: "Error: b: setup needed" },
    { shape: "a package linked from outside it", linked: true, message: "'b: setup needed'", said: "Error: b: setup needed" },
    { shape: "a message that holds the package's own path", linked: true, message: "'b: cannot read ' + import.meta.url", said: "its output is not quoted" },
  ])("quotes no path above the checkout where the listing fails in $shape", async ({ linked, message, said }) => {
    const repo = tree({ "test/a.test.js": full(), "test/b.test.js": "import { it } from 'vitest';\nimport '../src/a.js';\nimport 'thrower';\nit('b', () => {});\n" });
    // Outside every folder Harvey rewrites, the temporary ones included.
    const store = mkdtempSync(join("/var/tmp", "harvey-m8-package-store-"));
    dirs.push(store);
    const installed = join(repo, "node_modules", "thrower");
    const held = linked ? join(store, "thrower") : installed;
    mkdirSync(held);
    writeFileSync(join(held, "package.json"), JSON.stringify({ name: "thrower", type: "module", main: "i.js" }));
    writeFileSync(join(held, "i.js"), `throw new Error(${message});\n`);
    if (linked) symlinkSync(held, installed);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const note = (JSON.parse(out) as Output).moduleRecord?.note ?? "";
    expect(note).toContain(said);
    expect(note).not.toMatch(/\.\.\//);
    for (const folder of [basename(repo), basename(store)]) expect(note).not.toContain(folder);
  }, 240_000);

  // 633-S1-2: a path the client's code wrote into the list, outside the checkout, is counted and never printed.
  it("counts a listed test file outside the checkout without naming it, and keeps the score", async () => {
    const repo = tree({ "test/a.test.js": full() });
    const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
    const report = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "test/a.test.js": { tests: [{ id: "t1", name: "grades" }] } }, files: { "src/a.js": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }] } } };
    standIns(repo, report, "fs.writeFileSync(out, JSON.stringify([{ file: process.cwd() + '/test/a.test.js' }, { file: '/etc/hostname' }, { file: process.cwd() + '/../secret-folder/x.test.js' }]));");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.moduleRecord?.note).toContain("2 test file(s) Vitest lists lie outside the checkout and were not compared");
    expect(out).not.toMatch(/etc\/hostname|secret-folder/);
    expect(parsed.summary?.overall.mutationScore).toBe(100);
  }, 240_000);
});

// GitLab #4290: the confirming dry run works in the client's checkout, and what the client's Stryker configuration says
// must not make it, or the run in Harvey's copy, write there. Real Stryker and vitest throughout.
describe("mutation-scan leaves a checkout as it was whatever its Stryker configuration says (GitLab #4290, child process)", () => {
  // On macOS a dry run that fails inside the client-code sandbox is not confirmed, so the run under test needs it off.
  beforeEach(sandboxOff);
  type Output = { finding?: { id: string }; summary?: { overall: { mutationScore: number } }; moduleRecord?: { status: string; note: string; leadsRow?: boolean } };
  const BASE = { testRunner: "vitest", plugins: ["@stryker-mutator/vitest-runner"], mutate: ["src/grade.js"] };
  const spec = (low: string, extra = "") => `import { it, expect } from 'vitest';\nimport { grade } from '../src/grade.js';\n${extra}it('grades', () => { expect([grade(1), grade(3)]).toEqual([${low}, 'high']); });\n`;

  // A repository of its own, as a client checkout is, with this repository's Stryker and vitest installed.
  function checkout(config: Record<string, unknown>, test: string, files: Record<string, string> = {}): string {
    const repo = realStrykerTree({
      "package.json": JSON.stringify({ name: "one", type: "module", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "src/grade.js": "export const grade = (n) => (n > 2 ? 'high' : 'low');\n",
      "test/grade.test.js": test,
      "stryker.config.json": JSON.stringify({ ...BASE, ...config }),
      ...files,
    }, {});
    expect(spawnSync("git", ["init", "-q", repo]).status).toBe(0);
    return repo;
  }

  // Every path outside node_modules and .git with its bytes, modification time and inode: a file rewritten and put back
  // keeps its bytes and changes the other two.
  function treeState(root: string, folder = ""): string[] {
    return readNamesSafe(join(root, folder)).flatMap((name) => {
      const path = folder ? `${folder}/${name}` : name;
      if (name === "node_modules" || name === ".git") return [];
      const entry = lstatSync(join(root, path));
      const row = `${path} ${entry.mtimeMs} ${entry.ino} ${entry.isFile() ? readFileSync(join(root, path), "base64") : ""}`;
      return entry.isDirectory() ? [row, ...treeState(root, path)] : [row];
    }).sort();
  }

  // The artifact is written outside the checkout, so the comparison holds everything the run left there.
  async function scan(repo: string): Promise<Output> {
    const capture = mkdtempSync(join(tmpdir(), "harvey-m8-4290-"));
    dirs.push(capture);
    const before = [treeState(repo), lstatSync(repo).mtimeMs];
    const { status, out } = await runCliArgv([repo], join(capture, "m8.json"));
    expect([treeState(repo), lstatSync(repo).mtimeMs]).toEqual(before);
    expect(status).toBe(0);
    return JSON.parse(out) as Output;
  }

  it("writes M8-03 for a failing suite and leaves the tree identical, inPlace false", async () => {
    const repo = checkout({ inPlace: false }, spec("'wrong'"));
    const parsed = await scan(repo);
    expect(parsed.finding?.id).toBe("M8-03");
    expect(parsed.moduleRecord?.status).toBe("partial");
  }, 240_000);

  // 623-R1-1: run in place, these suites read every file; a sandbox run leaves the file out and fails as Harvey's copy
  // does, so no second run can say the suite fails. The first row fails for its own reason and gets the same record.
  it.each<{ shape: string; config: Record<string, unknown>; test: string; files: Record<string, string> }>([
    { shape: "a suite that fails its own assertion", config: {}, test: spec("'wrong'"), files: {} },
    { shape: "a test that reads an ignorePatterns file", config: { ignorePatterns: ["fixtures"] }, test: spec("readFileSync('fixtures/low.txt', 'utf8')", "import { readFileSync } from 'node:fs';\n"), files: { "fixtures/low.txt": "low" } },
    { shape: "a test that reads a .svelte-kit file", config: {}, test: spec("readFileSync('.svelte-kit/low.txt', 'utf8')", "import { readFileSync } from 'node:fs';\n"), files: { ".svelte-kit/low.txt": "low" } },
  ])("records the failure as not confirmed, with no M8-03, where inPlace is set: $shape", async ({ config, test, files }) => {
    const repo = checkout({ inPlace: true, ...config }, test, files);
    const parsed = await scan(repo);
    expect(parsed.finding).toBeUndefined();
    expect(parsed.moduleRecord).toMatchObject({ status: "partial", leadsRow: true });
    const said = "Harvey could not confirm the failure without writing into the checkout";
    expect(parsed.moduleRecord?.note).toContain(said);
    const capture = mkdtempSync(join(tmpdir(), "harvey-m8-4290-report-"));
    dirs.push(capture);
    const row = await m8RowAndReport(repo, capture, parsed);
    expect(row.status).toBe("partial");
    expect(row.reason.startsWith("Mutation testing was not assessed: Stryker")).toBe(true);
    expect(row.html).toContain(said);
  }, 240_000);

  // Stryker writes `stryker.log` in its working directory, and its event-recorder reporter empties its folder when it
  // starts: relative to the checkout in the rerun, and an absolute one from Harvey's copy too.
  it.each<{ shape: string; low: string; baseDir: (repo: string) => string }>([
    { shape: "a failing suite with a relative folder", low: "'wrong'", baseDir: () => "src" },
    { shape: "a passing suite with an absolute folder", low: "'low'", baseDir: (repo) => join(repo, "src") },
  ])("neither logs into the checkout nor empties the event recorder's folder: $shape", async ({ low, baseDir }) => {
    const repo = checkout({}, spec(low));
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ ...BASE, fileLogLevel: "info", reporters: ["event-recorder"], eventReporter: { baseDir: baseDir(repo) } }));
    const parsed = await scan(repo);
    if (low === "'low'") expect(parsed.summary?.overall.mutationScore).toBeGreaterThan(50);
    else expect(parsed.finding?.id).toBe("M8-03");
  }, 240_000);
});

// GitLab #3313, #3315, #3317, #3323: the node_modules links of the target in the copies the stub check and Stryker run in.
describe("node_modules links in M8's copies (GitLab #3313, child process)", () => {
  const SEATBELT = clientSandbox().kind === "seatbelt";
  const SOURCES = { "src/add.ts": "export function add(a: number, b: number): number {\n  return a + b;\n}\n", "src/add.test.ts": REAL_SPEC };
  type Output = { runs: { receipt: { state: string; exitCode: number | null; stderrTail?: string } }[]; findings: unknown[]; baselineFailed: boolean; moduleRecord?: { status: string; note: string }; nodeModulesLinksNotMirrored?: string[]; lineCoverage?: { status: string } };

  function link(repo: string, path: string, leadsTo: string): void {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    symlinkSync(leadsTo, join(repo, path));
  }

  function outsideFolder(): string {
    const folder = mkdtempSync(join(tmpdir(), "harvey-m8-outside-"));
    dirs.push(folder);
    mkdirSync(join(folder, "inner"));
    writeFileSync(join(folder, "payroll-names.txt"), "x");
    return folder;
  }

  // A stand-in Stryker that puts what `probe` evaluates to in the report's projectRoot, which reaches the artifact.
  function strykerIn(repo: string, modules: string, probe: string): void {
    mkdirSync(join(repo, modules, ".bin"), { recursive: true });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"] }));
    const binary = join(repo, modules, ".bin", "stryker");
    writeFileSync(binary, `#!/usr/bin/env node
const fs = require("node:fs"), path = require("node:path");
const lists = (folder) => { try { return fs.readdirSync(folder).sort().join(","); } catch (error) { return error.code; } };
const report = JSON.parse(${MINIMAL_REPORT_JSON});
report.projectRoot = "SEEN " + JSON.stringify(${probe});
const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
fs.mkdirSync(path.dirname(cfg.jsonReporter.fileName), { recursive: true });
fs.writeFileSync(cfg.jsonReporter.fileName, JSON.stringify(report));
`);
    chmodSync(binary, 0o755);
  }
  const seen = (out: string): unknown => JSON.parse((JSON.parse(out) as { rawReport: { projectRoot: string } }).rawReport.projectRoot.replace("SEEN ", ""));

  it("mirrors a root-linked member's own node_modules in Stryker's copy, writing nothing into the target", async () => {
    const repo = fixtureRepo({ ...SOURCES, "packages/foo/index.js": "module.exports = require('dep');\n", "packages/foo/node_modules/dep/index.js": "module.exports = 'foo-dep';\n" });
    link(repo, "node_modules/foo", "../packages/foo");
    strykerIn(repo, "node_modules", `[require(path.resolve("node_modules/foo")), fs.realpathSync("node_modules/foo") === path.join(fs.realpathSync("."), "packages/foo"), fs.lstatSync("packages/foo/node_modules").isDirectory()]`);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    expect(seen(out)).toEqual(["foo-dep", true, true]);
    expect(readNamesSafe(join(repo, "packages", "foo", "node_modules"))).toEqual(["dep"]);
  });

  it("mirrors a root node_modules that is a link to a folder in Stryker's copy", async () => {
    const repo = fixtureRepo({ ...SOURCES, "installed/root-dep/index.js": "module.exports = 'root-dep';\n" });
    link(repo, "node_modules", "installed");
    strykerIn(repo, "installed", `[lists("node_modules"), fs.lstatSync("node_modules").isDirectory()]`);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    expect(seen(out)).toEqual([".bin,root-dep", true]);
  });

  it("stops Stryker's run on a member's link to source its copy leaves out, naming the link", async () => {
    const repo = fixtureRepo({ ...SOURCES, ".stryker-tmp/old/index.js": "", "packages/foo/index.js": "" });
    link(repo, "packages/foo/node_modules/old", "../../../.stryker-tmp/old");
    strykerIn(repo, "node_modules", "[]");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("packages/foo/node_modules/old") });
  });

  // 260-R1-1: a link in a folder Stryker's copy never receives is reachable from no test there.
  it.each([
    { folder: ".next/standalone", ignorePatterns: [] },
    { folder: "demo", ignorePatterns: ["demo"] },
  ])("measures a target with a workspace link inside $folder, which Stryker's copy leaves out", async ({ folder, ignorePatterns }) => {
    const repo = fixtureRepo({ ...SOURCES, [`${folder}/packages/shared/index.js`]: "" });
    link(repo, `${folder}/node_modules/shared`, "../packages/shared");
    strykerIn(repo, "node_modules", `lists(${JSON.stringify(folder.split("/")[0])})`);
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"], ignorePatterns }));
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).moduleRecord?.note ?? "").not.toContain("Cannot stage");
    expect(seen(out)).toBe("ENOENT");
  });

  // 260-R1-2: the sibling's own node_modules, met first, must not give it a place in the copy.
  it("stops Stryker's run on a member's link to a left-out sibling that has a node_modules of its own, naming the link", async () => {
    const repo = fixtureRepo({ ...SOURCES, "packages/ui/index.js": "module.exports = 'ui';\n", "packages/ui/node_modules/dep/index.js": "", "packages/web/index.js": "" });
    link(repo, "packages/web/node_modules/ui", "../../ui");
    strykerIn(repo, "node_modules", `lists("packages/ui")`);
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"], ignorePatterns: ["packages/ui"] }));
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("packages/web/node_modules/ui") });
  });

  // GitLab #3386: a rewritten tsconfig goes into the copy only where the copy holds its folder, never through node_modules.
  it("writes rewritten tsconfigs into Stryker's copy only, and names each one it leaves as it is", async () => {
    const outside = outsideFolder();
    const kept = JSON.stringify({ extends: "../../../shared.json" });
    writeFileSync(join(outside, "tsconfig.json"), kept);
    const repo = fixtureRepo({ ...SOURCES, "demo/tsconfig.json": JSON.stringify({ extends: "../../shared.json" }), "packages/member/tsconfig.json": kept });
    link(repo, "node_modules/base", outside);
    link(repo, "node_modules/member", "../packages/member");
    const named = ["node_modules/base", "node_modules/member", "demo"].map((folder) => `${folder}/tsconfig.json`);
    writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: [...named.map((path) => `./${path}`), "../shared.json"] }));
    strykerIn(repo, "node_modules", `JSON.parse(fs.readFileSync("tsconfig.json", "utf8")).extends`);
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"], ignorePatterns: ["demo"] }));
    const { status, out } = await runCli(repo, []);
    expect(readFileSync(join(outside, "tsconfig.json"), "utf8")).toBe(kept);
    expect(status).toBe(0);
    expect(seen(out)).toEqual([...named.map((path) => `./${path}`), join(dirname(repo), "shared.json")]);
    expect((JSON.parse(out) as { tsconfigsNotRewritten?: string[] }).tsconfigsNotRewritten).toEqual([...named].sort());
  });

  // GitLab #3386: the same on a disk that ignores letter case.
  it.runIf(existsSync(join(REPO_ROOT, "SRC")))("leaves an installed package's tsconfig as it is when the chain spells node_modules in capitals", async () => {
    const kept = JSON.stringify({ extends: "../../../shared.json" });
    const repo = fixtureRepo({ ...SOURCES, "node_modules/installed/tsconfig.json": kept, "tsconfig.json": JSON.stringify({ extends: "./NODE_MODULES/installed/tsconfig.json" }) });
    strykerIn(repo, "node_modules", "[]");
    const { status, out } = await runCli(repo, []);
    expect(readFileSync(join(repo, "node_modules", "installed", "tsconfig.json"), "utf8")).toBe(kept);
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).moduleRecord?.note).toContain("NODE_MODULES/installed/tsconfig.json");
  });

  // GitLab #3386: a report entry outside the target's sources is refused before a comparison starts.
  it("compares only the report entries that are the target's own sources, whatever their order", async () => {
    const outside = outsideFolder();
    const kept = "module.exports = 1 + 1;\n";
    writeFileSync(join(outside, "tool.js"), kept);
    // The comparison's copy leaves declared build output out, so an entry there has no file to change.
    const repo = fixtureRepo({ ...SOURCES, "notes.txt": "1 + 1\n", "vite.config.ts": "export default { build: { outDir: 'excluded' } };\n", "excluded/index.js": kept, "shared/real.ts": "export const both = 1 + 1;\n" });
    link(repo, "src/linked.ts", "../shared/real.ts");
    link(repo, "node_modules/base", outside);
    strykerIn(repo, "node_modules", `(() => {
      const mutant = (line, column, end) => ({ mutants: [{ id: "1", mutatorName: "ArithmeticOperator", replacement: "REPLACED", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location: { start: { line, column }, end: { line, column: end } } }] });
      report.config = { testRunner: "vitest" };
      report.testFiles = { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } };
      report.files = { "node_modules/base/tool.js": mutant(1, 18, 23), "src/add.ts": mutant(2, 10, 15), "notes.txt": mutant(1, 1, 6), "excluded/index.js": mutant(1, 18, 23), "src/linked.ts": mutant(1, 21, 26), "./node_modules/../node_modules/base/tool.js": mutant(1, 18, 23) };
    })()`);
    const vitest = join(repo, "node_modules", ".bin", "vitest");
    writeFileSync(vitest, `#!/usr/bin/env node
const fs = require("node:fs");
const output = process.argv.find((a) => a.startsWith("--outputFile="));
if (output) fs.writeFileSync(output.slice("--outputFile=".length), JSON.stringify({ numPassedTests: 0, numFailedTests: 0, testResults: [{ message: "RAN " + fs.readFileSync("src/add.ts", "utf8").split("\\n")[1].trim() + fs.readFileSync("src/linked.ts", "utf8").trim() }] }));
process.exit(1);
`);
    chmodSync(vitest, 0o755);
    const { status, out } = await runCli(repo, []);
    expect(readFileSync(join(outside, "tool.js"), "utf8")).toBe(kept);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as Output & { runnerValidity: { issues: { file: string; effectiveStatus: string; suiteErrors: string[]; reason: string; nativeComparison?: unknown }[] } };
    const notOwn = "It was not compared under native Vitest: the file Stryker's report names is not one of the target's own source files.";
    const notHeld = "It was not compared under native Vitest: the copy the comparison runs in holds no file there that Harvey may change.";
    // 260-R2-1: a source committed as a link to another file of the repository is compared, through the file it leads to.
    const compared = (ran: string): string => `Native vitest exited 1 after 0 completed tests: ${ran}`;
    expect(artifact.runnerValidity.issues.map((issue) => [issue.file, issue.effectiveStatus, issue.nativeComparison !== undefined, issue.reason.split("at least one completed test. ")[1]])).toEqual([
      ["node_modules/base/tool.js", "RuntimeError", false, notOwn],
      ["src/add.ts", "RuntimeError", true, compared("RAN return REPLACED;export const both = 1 + 1;")],
      ["notes.txt", "RuntimeError", false, notOwn],
      ["excluded/index.js", "RuntimeError", false, notHeld],
      ["src/linked.ts", "RuntimeError", true, compared("RAN return a + b;export const both = REPLACED;")],
      ["./node_modules/../node_modules/base/tool.js", "RuntimeError", false, notOwn],
    ]);
    for (const reason of [notOwn, notHeld]) expect(artifact.moduleRecord?.note).toContain(reason);
  });

  // GitLab #3400: a root link to source the comparison's copy leaves out stops its preparation; the reason is carried.
  it("carries the reason the comparison's copy could not be prepared, never that vitest exited", async () => {
    sandboxOff();
    const repo = fixtureRepo({ ...SOURCES, "packages/ui/vite.config.ts": "export default { build: { outDir: 'dist' } };\n", "packages/ui/dist/index.js": "", "packages/ui/package.json": "{}", "node_modules/.keep": "" });
    const survivor = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } }, files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location: { start: { line: 2, column: 10 }, end: { line: 2, column: 15 } } }] } } };
    strykerIn(repo, "node_modules", `(require("node:fs").symlinkSync("../packages/ui/dist", ${JSON.stringify(join(repo, "node_modules", "ui"))}), Object.assign(report, ${JSON.stringify(survivor)}), null)`);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as Output & { runnerValidity: { issues: { reason: string; nativeComparison?: unknown }[] } };
    const says = "It was not compared under native Vitest: the copy the comparison runs in could not be prepared: Cannot stage workspace package aliases";
    expect(artifact.runnerValidity.issues.map((issue) => issue.reason)).toEqual([expect.stringContaining(says)]);
    expect(artifact.runnerValidity.issues[0]!.nativeComparison).toBeUndefined();
    expect(artifact.moduleRecord?.note).toContain(says);
    expect(artifact.moduleRecord?.note).not.toContain("exited before completing a test");
  });

  // 260-R2-1: only a report given with --report is a replayed one.
  it.each([
    { how: "a run with another test runner", args: () => [], says: "It was not compared under native Vitest: that comparison is made for a Vitest suite only, and Stryker's report does not name Vitest as its test runner." },
    { how: "a replayed report", args: (report: string) => ["--report", report], says: "No native comparison was bound to this replayed report." },
  ])("says why a survivor with no completed test has no native comparison: $how", async ({ args, says }) => {
    const repo = fixtureRepo(SOURCES);
    const survivor = { schemaVersion: "1", config: { testRunner: "jest" }, files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, location: { start: { line: 2, column: 10 }, end: { line: 2, column: 15 } } }] } } };
    strykerIn(repo, "node_modules", `Object.assign(report, ${JSON.stringify(survivor)}) && null`);
    const report = join(repo, "raw.json");
    writeFileSync(report, JSON.stringify(survivor));
    const { status, out } = await runCli(repo, args(report));
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).moduleRecord?.note).toContain(`at least one completed test. ${says}`);
  });

  it.runIf(SEATBELT)("names a member's link that leads outside the target in Stryker's artifact and does not mirror it", async () => {
    const outside = outsideFolder();
    const repo = fixtureRepo({ ...SOURCES, "packages/foo/index.js": "" });
    link(repo, "packages/foo/node_modules", outside);
    link(repo, "packages/zoo/node_modules", "../foo/node_modules/inner/..");
    writeFileSync(join(repo, "packages/zoo/index.js"), "");
    strykerIn(repo, "node_modules", `[lists("packages/foo/node_modules"), lists("packages/zoo/node_modules")]`);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    expect(seen(out)).toEqual(["ENOENT", "ENOENT"]);
    expect((JSON.parse(out) as Output).nodeModulesLinksNotMirrored).toEqual(["packages/foo/node_modules", "packages/zoo/node_modules"]);
    expect(out).not.toContain("payroll-names");
  });

  // With no sandbox to refuse it, the write through a root link to a member reached the client's own folder.
  it("keeps what the line-coverage run writes beside a member's packages out of the target", async () => {
    sandboxOff();
    const repo = fixtureRepo({ ...SOURCES, "packages/foo/index.js": "", "packages/foo/node_modules/dep/index.js": "", "packages/gone/index.js": "", "vite.config.ts": "export default { build: { outDir: 'excluded' } };\n", "excluded/index.ts": "export const excluded = true;\n" });
    link(repo, "node_modules/foo", "../packages/foo");
    // GitLab #3316 is open: a member's link to source the copy leaves out does not stop this run.
    link(repo, "packages/gone/node_modules/out", "../../../excluded");
    mkdirSync(join(repo, "node_modules", ".bin"));
    const vitest = join(repo, "node_modules", ".bin", "vitest");
    writeFileSync(vitest, `#!/usr/bin/env node
const fs = require("node:fs");
fs.writeFileSync("node_modules/foo/node_modules/.runner-cache", fs.readdirSync("node_modules/foo/node_modules").join(","));
const dir = process.argv.find((a) => a.includes("Directory=")).split("=")[1];
fs.writeFileSync(dir + "/coverage-summary.json", JSON.stringify({ total: { lines: { total: 10, covered: 8, skipped: 0, pct: 80 } } }));
`);
    chmodSync(vitest, 0o755);
    const report = join(repo, "raw.json");
    writeFileSync(report, `{ "schemaVersion": "1", "files": { "src/add.ts": { "mutants": [] } } }`);
    const { status, out } = await runCli(repo, ["--report", report]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as Output).lineCoverage).toEqual({ status: "ran" });
    expect(readNamesSafe(join(repo, "packages", "foo", "node_modules"))).toEqual(["dep"]);
  });

  it("catches a deletion the test reaches through a package that links back to the root", async () => {
    const repo = fixtureRepo({ ...SOURCES, "packages/testkit/index.js": "module.exports = require('node:fs').readFileSync(require.resolve('mylib/src/add.ts'), 'utf8');\n", "suite.cjs": "if (!require('testkit').includes('return a + b')) { console.error('add is broken'); process.exit(1); }\n" });
    link(repo, "node_modules/testkit", "../packages/testkit");
    link(repo, "packages/testkit/node_modules/mylib", "../../..");
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output;
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs.map((run) => run.receipt)).toEqual([expect.objectContaining({ exitCode: 1, stderrTail: "add is broken" })]);
    expect(parsed.findings).toEqual([]);
  });

  // GitLab #2510: the suite starts a process that shares no pipe with it and exits; each of the two runs leaves one.
  it("ends what each stub-check run leaves running, and says so in the record", async () => {
    const repo = fixtureRepo({ ...SOURCES, "suite.cjs": "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore' }); c.once('spawn', () => process.exit(0));\n" });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as Output & { clientSandbox: { note: string } };
    expect(parsed.runs).toHaveLength(1);
    expect(parsed.clientSandbox.note).toContain(". Harvey ended 2 processes the stub check's test runs left running. A process that moved to a process group of its own is not found or ended");
  });

  it.runIf(SEATBELT)("measures a target named by a link, sandboxed: the stub check, Stryker and line coverage", async () => {
    const repo = fixtureRepo({ ...SOURCES, "node_modules/root-dep/index.js": "module.exports = 'root-dep';\n", "suite.cjs": "require('root-dep');\n" });
    strykerIn(repo, "node_modules", `require(path.resolve("node_modules/root-dep"))`);
    const vitest = join(repo, "node_modules", ".bin", "vitest");
    writeFileSync(vitest, `#!/usr/bin/env node
require(require("node:path").resolve("node_modules/root-dep"));
const dir = process.argv.find((a) => a.includes("Directory=")).split("=")[1];
require("node:fs").writeFileSync(dir + "/coverage-summary.json", JSON.stringify({ total: { lines: { total: 10, covered: 8, skipped: 0, pct: 80 } } }));
`);
    chmodSync(vitest, 0o755);
    const named = `${repo}-link`;
    symlinkSync(repo, named);
    dirs.push(named);
    const stub = JSON.parse((await runCli(named, ["--stub-check", "--test-cmd", "node suite.cjs"])).out) as Output;
    expect(stub.moduleRecord?.note).toBeUndefined();
    expect(stub.runs).toHaveLength(1);
    const { out } = await runCli(named, []);
    expect(seen(out)).toBe("root-dep");
    expect((JSON.parse(out) as Output).lineCoverage).toEqual({ status: "ran" });
  });

  // The CLI in one process that is killed when it has not finished: a link pair that loops holds it past any signal handler.
  function runKilledLate(repo: string): { finished: boolean; out: string } {
    const result = join(repo, "m8-out.json");
    const child = spawnSync(process.execPath, ["--import", "tsx", CLI, repo, "--stub-check", "--test-cmd", "node suite.cjs", "--out", result], { cwd: REPO_ROOT, stdio: "ignore", timeout: 20_000, killSignal: "SIGKILL" });
    return { finished: child.status === 0, out: existsSync(result) ? readFileSync(result, "utf8") : "" };
  }

  // GitLab #3324: before, the stub check never ended and wrote no artifact.
  it.each([["the root's", "node_modules"], ["a member's", "packages/foo/node_modules"]])("finishes on a link pair in %s node_modules", (_whose, folder) => {
    const repo = fixtureRepo({ ...SOURCES, "x/y/index.js": "", "x/k/index.js": "module.exports = 1;\n", "packages/foo/index.js": "", "suite.cjs": `require("./${folder}/k");\n` });
    plantLinkPair(join(repo, folder), join(repo, "x"));
    const { finished, out } = runKilledLate(repo);
    expect(finished).toBe(true);
    expect(JSON.parse(out) as Output).toMatchObject({ baselineFailed: false, runs: [expect.anything()] });
  });

  // GitLab #3317: the path-length limit this needs is macOS's (1024 bytes); Linux resolves the same chain.
  it.runIf(SEATBELT)("refuses a root node_modules link whose real path does not resolve, showing none of its names", () => {
    const outside = outsideFolder();
    const repo = fixtureRepo({ ...SOURCES, "vendor/node_modules/real/index.js": "", "suite.cjs": "console.error('SEEN ' + require('node:fs').readdirSync('node_modules'));\nprocess.exit(1);\n" });
    withOverlongPath(join(repo, "vendor", "node_modules"), outside, (via) => {
      link(repo, "node_modules", `vendor/node_modules/${via}`);
      expect(readNamesSafe(join(repo, "node_modules"))).toContain("payroll-names.txt");
      const { out } = runKilledLate(repo);
      expect(out).toContain("whose real path the operating system does not resolve");
      expect(out).not.toContain("payroll-names");
    });
  });

  // GitLab #3317: `<link>/..` in the root's place, judged by its text as inside the target.
  it.runIf(SEATBELT).each(["--stub-check", "Stryker"])("refuses a root node_modules the system follows out of the target, showing none of its names (%s)", async (mode) => {
    const outside = outsideFolder();
    const repo = fixtureRepo({ ...SOURCES, "suite.cjs": "console.error('SEEN ' + require('node:fs').readdirSync('node_modules'));\nprocess.exit(1);\n" });
    link(repo, "vendor/node_modules/hop", join(outside, "inner"));
    link(repo, "node_modules", "vendor/node_modules/hop/..");
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"] }));
    const { status, out } = await runCli(repo, mode === "Stryker" ? [] : ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    expect(out).toContain("is a link to a folder outside the target");
    expect(out).not.toContain("payroll-names");
  });
});

// #600: --stub-check used to write the stub directly into the target and restore it via
// try/finally on the same file — a finally that can't run once the process is killed. A real
// engagement's 2-minute stub-check timeout left a client's reporting.ts stubbed in the operator's
// checkout. The fix mutates a disposable copy instead, so the target is never opened for writing
// in the first place: "untouched" holds no matter when or how the process dies, which these
// tests prove for both the normal-completion path and a SIGTERM sent mid-mutation.
describe("mutation-scan --stub-check crash safety (#600)", () => {
  const SUBJECT = `export function add(a: number, b: number): number {\n  return a + b;\n}\n`;
  const COVERING_TEST = `import { it, expect } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\n`;

  it("stages transitive authored inputs and omits exact compiler artifacts in the actual test-runner copy (#2132)", async () => {
    sandboxOff();
    const paths = ["outside.ts", "src/authored.ts", "src/outside.js", "src/src/authored.js", "src/nested/outside.js"];
    const repo = fixtureRepo({
      "tsconfig.json": JSON.stringify({
        compilerOptions: { target: "ES2022", module: "ESNext", rootDir: ".", outDir: "src" },
        files: ["outside.ts"],
      }),
      "outside.ts": "import { authored } from './src/authored.js';\nexport function run() { return authored(); }\n",
      "outside.test.ts": "import { run } from './outside';\nit('runs', () => { expect(run()).toBe(2); });\n",
      "src/authored.ts": "export function authored() { return 2; }\n",
      "src/outside.js": "export function generated() { return 0; }\n",
      "src/src/authored.js": "export function generated() { return 0; }\n",
      "src/nested/outside.js": "export function handwritten() { return 3; }\n",
    });
    const receiptsDir = mkdtempSync(join(tmpdir(), "harvey-m8-exact-stage-"));
    dirs.push(receiptsDir);
    const recorder = join(receiptsDir, "record.cjs");
    const receipt = join(receiptsDir, "receipts.jsonl");
    writeFileSync(recorder, `const fs = require('node:fs'); fs.appendFileSync(process.env.STAGE_RECEIPT, JSON.stringify({ cwd: process.cwd(), present: ${JSON.stringify(paths)}.filter(path => fs.existsSync(path)) }) + '\\n');\n`);

    // GitLab #2350: the suite sees no parent variable the operator did not pass through.
    const result = await runCli(repo, ["--stub-check", "--test-cmd", `node ${recorder}`], { STAGE_RECEIPT: receipt, HARVEY_CLIENT_ENV_PASSTHROUGH: "STAGE_RECEIPT" });
    expect(result.status).toBe(0);
    expect(JSON.parse(result.out).runs.length).toBeGreaterThan(0);
    const rows = readFileSync(receipt, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { cwd: string; present: string[] });
    expect(rows.length).toBeGreaterThan(1);
    for (const row of rows) {
      expect(row.cwd).not.toBe(repo);
      expect(row.present).toEqual(["outside.ts", "src/authored.ts", "src/nested/outside.js"]);
      expect(existsSync(row.cwd)).toBe(false);
    }
    for (const path of paths) expect(existsSync(join(repo, path))).toBe(true);
  });

  it("a normal (non-killed) run leaves the target checkout byte-identical, having actually run the stub against a copy", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    // "true" always exits 0 — the covering "suite" trivially "survives" the stub, proving the
    // stub-write-and-test cycle executed for real (not skipped) without depending on npm/vitest
    // actually being installed in the fixture.
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "true"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { runs: unknown[]; findings: unknown[] };
    expect(parsed.runs).toHaveLength(1);
    expect(parsed.findings).toHaveLength(1);
    expect(readFileSync(join(repo, "src/add.ts"), "utf8")).toBe(SUBJECT);
  });

  // GitLab #3311: a CommonJS project, tested by node:test from a __tests__ folder.
  it("stubs a CommonJS subject's exports and runs the test that requires it", async () => {
    const repo = fixtureRepo({
      "server/engine.js": "function run(a) { return a + 1; }\nmodule.exports = { run };\nmodule.exports.halt = () => 0;\n",
      "server/__tests__/engine.test.js": "const { test } = require('node:test');\nconst assert = require('node:assert');\nconst engine = require('../engine');\ntest('runs', () => assert.strictEqual(engine.run(1), 2));\n",
    });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node --test"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineFailed: boolean; runs: { exportName: string; verdict: string; coveringTests: string[] }[] };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs.map((run) => [run.exportName, run.verdict, run.coveringTests])).toEqual([
      ["run", "caught", ["server/__tests__/engine.test.js"]],
      ["halt", "survived", ["server/__tests__/engine.test.js"]],
    ]);
  });

  // GitLab #3451: a covered file with no export the check reads is named, and no line claims it was checked.
  it.each([
    { name: "beside no other file", extra: {} as Record<string, string>, load: "", runs: 0, says: "M8 stub-check is PARTIAL: 1 source file(s)" },
    { name: "beside a file whose deletion is caught", extra: { "src/ok.js": "exports.ok = () => 1;\n" }, load: "assert.strictEqual(require('../ok').ok(), 1);\n", runs: 1, says: "so this is not full deletion coverage" },
  ])("names a covered file it could not read, $name (GitLab#3451)", ({ extra, load, runs, says }) => {
    const repo = fixtureRepo({ ...extra, "src/api.js": "class Api { run() {} }\nmodule.exports = new Api();\n", "src/__tests__/api.test.js": `const { test } = require('node:test');\nconst assert = require('node:assert');\ntest('loads', () => {\nassert.ok(require('../api'));\n${load}});\n` });
    const result = join(repo, "m8-out.json");
    const child = spawnSync(process.execPath, ["--import", "tsx", CLI, repo, "--stub-check", "--test-cmd", "node --test", "--out", result], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(child.status, child.stderr).toBe(0);
    const parsed = JSON.parse(readFileSync(result, "utf8")) as { runs: unknown[]; unchecked: unknown[]; moduleRecord?: { status: string; note: string } };
    expect(parsed.runs).toHaveLength(runs);
    expect(parsed.unchecked).toEqual([{ file: "src/api.js", stubbed: 0 }]);
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toContain("1 with no function stubbed (src/api.js)");
    expect(child.stderr).toContain(says);
    expect(child.stderr).not.toContain("no covered source files found");
    expect(child.stderr).not.toContain("this reads as full deletion coverage");
  });

  it("ends a stubbed run that does not finish, with its whole process tree, and reports it as not assessed (GitLab#3459)", () => {
    // Once `next` returns nothing the loop no longer ends by itself; it gives up after 45 s so a failing row leaves nothing running.
    const repo = fixtureRepo({
      "src/queue.js": "const items = [1, 2, 3];\nexports.next = () => (items.length ? items.shift() : null);\n",
      "src/__tests__/drain-until-empty.test.js": "const { test } = require('node:test');\nconst assert = require('node:assert');\nconst { next } = require('../queue');\ntest('drains', () => { let sum = 0; const end = Date.now() + 45000; for (let v = next(); v !== null && Date.now() < end; v = next()) sum += v || 0; assert.strictEqual(sum, 6); });\n",
    });
    const result = join(repo, "m8-out.json");
    const child = spawnSync(process.execPath, ["--import", "tsx", CLI, repo, "--stub-check", "--test-cmd", "node --test", "--suite-timeout-s", "10", "--out", result], { cwd: REPO_ROOT, encoding: "utf8", timeout: 55_000 });
    expect(child.status, child.stderr).toBe(0);
    const parsed = JSON.parse(readFileSync(result, "utf8")) as { runs: { verdict: string; receipt: { state: string } }[]; findings: unknown[]; moduleRecord?: { note: string } };
    expect(parsed.runs.map((run) => [run.verdict, run.receipt.state])).toEqual([["interrupted", "timed-out"]]);
    expect(parsed.findings).toEqual([]);
    expect(parsed.moduleRecord?.note).toContain("1 of 1 stubbed run(s) did not complete");
    expect(spawnSync("ps", ["-axo", "command="], { encoding: "utf8" }).stdout.split("\n").filter((line) => line.includes("drain-until-empty") && line.includes("node"))).toEqual([]);
  }, 60_000);

  it("records a suite the operating system refuses to start as not run, and runs the next one (GitLab#3459)", () => {
    // Enough covering tests, with names long enough, that their paths exceed what one launch can carry on macOS and Linux.
    const tests = Object.fromEntries(Array.from({ length: 12_000 }, (_, i) => [`src/__tests__/${"n".repeat(200)}-${i}.test.js`, "require('../many');\n"]));
    const repo = fixtureRepo({ ...tests, "src/many.js": "exports.many = () => 1;\n", "src/one.js": "exports.one = () => 1;\n", "src/__tests__/one.test.js": "require('../one');\n" });
    const result = join(repo, "m8-out.json");
    const child = spawnSync(process.execPath, ["--import", "tsx", CLI, repo, "--stub-check", "--test-cmd", "true", "--out", result], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(child.status, child.stderr).toBe(0);
    const parsed = JSON.parse(readFileSync(result, "utf8")) as { runs: { file: string; verdict: string; receipt: { state: string; errorCode?: string } }[]; moduleRecord?: { note: string } };
    expect(parsed.runs.map((run) => [run.file, run.verdict, run.receipt.state, run.receipt.errorCode])).toEqual([["src/many.js", "interrupted", "spawn-failed", "E2BIG"], ["src/one.js", "survived", "exited", undefined]]);
    expect(parsed.moduleRecord?.note).toContain("1 of 2 stubbed run(s) did not complete");
  }, 120_000);

  it("writes no credential from the test command into its record or its log (GitLab#3459)", () => {
    const key = ["made", "up", "key", "4417"].join("");
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    const result = join(repo, "m8-out.json");
    const child = spawnSync(process.execPath, ["--import", "tsx", CLI, repo, "--stub-check", "--test-cmd", `env API_KEY=${key} false`, "--out", result], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(child.status, child.stderr).toBe(0);
    const written = readFileSync(result, "utf8");
    expect(written).toContain("UNMUTATED");
    expect(written).not.toContain(key);
    expect(child.stderr).not.toContain(key);
  });

  // GitLab #3316: a member's link into a sibling's build output, which the copy leaves out.
  it.each([
    { where: "no covering test can reach it", test: "src/add.test.js", load: "const { add } = require('./add')", verdict: "survived", findings: 1 },
    { where: "a covering test can reach it", test: "packages/web/add.test.js", load: "require('@repo/ui'); const { add } = require('../../src/add')", verdict: "unresolved", findings: 0 },
  ])("runs the stub check past a member's link to left-out source when $where", async ({ test, load, verdict, findings }) => {
    const repo = fixtureRepo({
      "src/add.js": "exports.add = (a, b) => a + b;\n",
      "packages/ui/package.json": JSON.stringify({ name: "@repo/ui" }),
      "packages/ui/vite.config.ts": "export default { build: { outDir: 'dist' } };\n",
      "packages/ui/dist/index.js": "module.exports = 1;\n",
      "packages/web/package.json": JSON.stringify({ name: "@repo/web" }),
      [test]: `${load};\nconst test = require('node:test');\nconst assert = require('node:assert');\ntest('is there', () => assert.ok(add));\n`,
    });
    mkdirSync(join(repo, "packages", "web", "node_modules", "@repo"), { recursive: true });
    symlinkSync("../../../ui/dist", join(repo, "packages", "web", "node_modules", "@repo", "ui"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineFailed: boolean; runs: { verdict: string }[]; findings: unknown[]; moduleRecord?: { status: string; note: string } };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs.map((run) => run.verdict)).toEqual([verdict]);
    expect(parsed.findings).toHaveLength(findings);
    if (verdict === "unresolved") {
      expect(parsed.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("packages/web/node_modules/%40repo/ui") });
      const delivered = await m8RowAndReport(repo, repo, JSON.parse(out) as Record<string, unknown>);
      expect(delivered).toMatchObject({ status: "partial", reason: expect.stringContaining("reported as unresolved") });
      expect(delivered.html).toContain("reported as unresolved");
    } else expect(parsed.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("The suite was judged unable to reach them by reading") });
  });

  // GitLab #3316: two loads the imports' names do not show. The test asserts the sum the left-out build computes.
  it.each([
    { how: "a root link under a name that is not the package's", load: "require('web-alias')", flags: "", alias: true },
    { how: "a preload written into the test command", load: "globalThis.sum", flags: " --require=./packages/web/index.js", alias: false },
  ])("publishes no M8-01 when a left-out link is reached through $how", async ({ load, flags, alias }) => {
    const repo = fixtureRepo({
      "src/add.js": "exports.add = (a, b) => a + b;\n",
      "packages/ui/package.json": JSON.stringify({ name: "@repo/ui" }),
      "packages/ui/vite.config.ts": "export default { build: { outDir: 'dist' } };\n",
      "packages/ui/dist/index.js": "exports.add = (a, b) => a + b;\n",
      "packages/web/package.json": JSON.stringify({ name: "@repo/web" }),
      "packages/web/index.js": "globalThis.sum = require('@repo/ui').add(1, 2);\nmodule.exports = globalThis.sum;\n",
      "src/add.test.js": `const { add } = require('./add');\nconst test = require('node:test');\nconst assert = require('node:assert');\ntest('adds', () => assert.strictEqual(${load}, 3));\n`,
    });
    mkdirSync(join(repo, "packages", "web", "node_modules", "@repo"), { recursive: true });
    symlinkSync("../../../ui/dist", join(repo, "packages", "web", "node_modules", "@repo", "ui"));
    if (alias) {
      mkdirSync(join(repo, "node_modules"));
      symlinkSync("../packages/web", join(repo, "node_modules", "web-alias"));
    }
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", `node${flags}`]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineFailed: boolean; runs: { verdict: string }[]; findings: unknown[]; moduleRecord?: { status: string; note: string } };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs.map((run) => run.verdict)).toEqual(["unresolved"]);
    expect(parsed.findings).toEqual([]);
    expect(parsed.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("reported as unresolved") });
  });

  // #1067: `false` always exits non-zero — a suite that cannot run at all. Every stubbed run then
  // "fails", which stubSurvivalFindings reads as "the test caught the deletion", so the CLI used
  // to print the strongest possible test-quality result (0 survivals) having measured nothing.
  it("records a partial instead of a perfect score when the suite fails its own unmutated baseline", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "false"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { runs: unknown[]; findings: unknown[]; baselineFailed: boolean; moduleRecord?: { status: string; note: string } };
    expect(parsed.baselineFailed).toBe(true);
    expect(parsed.runs).toEqual([]);
    expect(parsed.findings).toEqual([]);
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/UNMUTATED baseline/);
  });

  // GitLab #3307: a nested package the root manifest does not declare as a workspace keeps its own node_modules. With
  // only the root's mirrored into the copy, its suite failed the unmutated run on a missing module and nothing was measured.
  it("runs a nested package's suite against that package's own installed dependencies", async () => {
    const repo = fixtureRepo({
      "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST,
      "server/node_modules/nested-dep/index.js": "module.exports = 1;\n",
      "server/suite.cjs": "require('nested-dep');\nrequire('node:test')('loads its dependency', () => {});\n",
    });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node --test server/suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { runs: unknown[]; baselineFailed: boolean; baselineReceipt: { stderrTail?: string } };
    expect(parsed.baselineReceipt.stderrTail).toBeUndefined();
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs).toHaveLength(1);
  });

  // GitLab #3307: node:test and npm report a failing suite on stdout, which the stub check discarded, so the artifact
  // read "exit 1, no output" and the cause could not be told from it.
  it("keeps the last stdout lines of a suite that fails its unmutated baseline without writing to stderr", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "suite.cjs": "console.log('SUITE-SAID missing module');\nprocess.exit(1);\n" });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineFailed: boolean; baselineReceipt: { stdoutTail?: string }; moduleRecord?: { note: string } };
    expect(parsed.baselineFailed).toBe(true);
    expect(parsed.baselineReceipt.stdoutTail).toBe("SUITE-SAID missing module");
    expect(parsed.moduleRecord?.note).toContain("SUITE-SAID missing module");
    expect(parsed.moduleRecord?.note).not.toContain("no output");
  });

  // 239-R1-1, 239-S1-3: an npm-style workspace whose root links a member that has its own node_modules. The first
  // version of the every-folder mirror tried to write the member's mirror through a link into the target and exited 1.
  it("measures a workspace whose root-linked member has its own node_modules, writing nothing into it", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "packages/foo/index.js": "module.exports = 1;\n", "packages/foo/node_modules/dep/index.js": "module.exports = 1;\n" });
    mkdirSync(join(repo, "node_modules"));
    symlinkSync("../packages/foo", join(repo, "node_modules", "foo"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "true"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { runs: unknown[]; baselineFailed: boolean };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs).toHaveLength(1);
    expect(readNamesSafe(join(repo, "packages", "foo", "node_modules"))).toEqual(["dep"]);
  });

  // 239-R1-3: the every-folder walk mirrors only real folders, so a root node_modules that is a link lost its packages.
  it("still mirrors a root node_modules that is a link to a folder", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "installed/root-dep/index.js": "module.exports = 1;\n", "suite.cjs": "require('root-dep');\n" });
    symlinkSync("installed", join(repo, "node_modules"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { baselineFailed: boolean }).baselineFailed).toBe(false);
  });

  // 239-R2-2: the member form of the linked node_modules. Judged against the root, the member's node_modules is not
  // linked from the original, so the walk has to mirror the link or the member's suite loses its packages.
  it("mirrors a workspace member's node_modules that is a link to a folder", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "shared/member-dep/index.js": "module.exports = 1;\n", "packages/foo/suite.cjs": "require('member-dep');\n" });
    mkdirSync(join(repo, "node_modules"));
    symlinkSync("../packages/foo", join(repo, "node_modules", "foo"));
    symlinkSync("../../shared", join(repo, "packages", "foo", "node_modules"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node packages/foo/suite.cjs"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { baselineFailed: boolean }).baselineFailed).toBe(false);
  });

  // 239-R2-3: an unreadable member node_modules ended the stub check with EACCES and no artifact.
  it("completes and names a member node_modules it may not list", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "packages/locked/node_modules/dep/index.js": "module.exports = 1;\n" });
    const locked = join(repo, "packages", "locked", "node_modules");
    chmodSync(locked, 0o000);
    try {
      const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "true"]);
      expect(status).toBe(0);
      expect((JSON.parse(out) as { runs: unknown[] }).runs).toHaveLength(1);
      expect(out).toContain("packages/locked/node_modules");
    } finally {
      chmodSync(locked, 0o700);
    }
  });

  // 239-S3-1: a member link that leads outside the target must not put that folder's names where the suite can list
  // them. The suite here prints whatever it finds at the mirror's place; the artifact names the link instead. Only the
  // sandbox withholds it: with no sandbox the link is mirrored by design (239-R4-1, the next test).
  it.runIf(clientSandbox().kind === "seatbelt")("does not mirror a member's node_modules link that leads outside the target, and names it", async () => {
    const outsideDir = mkdtempSync(join(tmpdir(), "harvey-m8-outside-"));
    dirs.push(outsideDir);
    writeFileSync(join(outsideDir, "payroll-names.txt"), "x");
    const suite = `let seen; try { seen = require("node:fs").readdirSync("packages/foo/node_modules").join(","); } catch (e) { seen = e.code; }\nconsole.error("SEEN " + seen);\nprocess.exit(1);\n`;
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "packages/foo/index.js": "module.exports = 1;\n", "suite.cjs": suite });
    symlinkSync(outsideDir, join(repo, "packages", "foo", "node_modules"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineReceipt: { stderrTail?: string }; nodeModulesLinksNotMirrored?: string[] };
    expect(parsed.baselineReceipt.stderrTail).toBe("SEEN ENOENT");
    expect(out).not.toContain("payroll-names");
    expect(parsed.nodeModulesLinksNotMirrored).toEqual(["packages/foo/node_modules"]);
  });

  // 239-R4-1: with the sandbox off there is no read boundary to keep, so a member link outside the target is mirrored
  // and the suite finds its packages, as on main.
  it("mirrors a member's node_modules link that leads outside the target when the suite is not sandboxed", async () => {
    sandboxOff();
    const outsideDir = mkdtempSync(join(tmpdir(), "harvey-m8-outside-"));
    dirs.push(outsideDir);
    mkdirSync(join(outsideDir, "outside-dep"));
    writeFileSync(join(outsideDir, "outside-dep", "index.js"), "module.exports = 1;\n");
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "packages/foo/suite.cjs": "require('outside-dep');\n" });
    symlinkSync(outsideDir, join(repo, "packages", "foo", "node_modules"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node packages/foo/suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineFailed: boolean; nodeModulesLinksNotMirrored?: string[] };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.nodeModulesLinksNotMirrored).toBeUndefined();
  });

  // 239-R4-1: a target inside a larger workspace, whose member links to that workspace's node_modules, which the
  // sandbox opens to the suite.
  it("mirrors a member link to the node_modules of a folder above the target, sandboxed", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "harvey-m8-workspace-"));
    dirs.push(workspace);
    mkdirSync(join(workspace, "node_modules", "hoisted-dep"), { recursive: true });
    writeFileSync(join(workspace, "node_modules", "hoisted-dep", "index.js"), "module.exports = 1;\n");
    const repo = join(workspace, "app");
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "packages", "foo"), { recursive: true });
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" } }));
    writeFileSync(join(repo, "src", "add.ts"), SUBJECT);
    writeFileSync(join(repo, "src", "add.test.ts"), COVERING_TEST);
    writeFileSync(join(repo, "packages", "foo", "suite.cjs"), "require('hoisted-dep');\n");
    symlinkSync("../../../node_modules", join(repo, "packages", "foo", "node_modules"));
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node packages/foo/suite.cjs"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { baselineFailed: boolean }).baselineFailed).toBe(false);
  });

  // 239-R3-1: an unreadable scope folder in a member's node_modules must not cost the member its other packages.
  it("keeps a member's packages when one scope folder beside them may not be listed", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "packages/foo/node_modules/dep/index.js": "module.exports = 1;\n", "packages/foo/node_modules/@locked/pkg/index.js": "", "packages/foo/suite.cjs": "require('dep');\n" });
    mkdirSync(join(repo, "node_modules"));
    symlinkSync("../packages/foo", join(repo, "node_modules", "foo"));
    const locked = join(repo, "packages", "foo", "node_modules", "@locked");
    chmodSync(locked, 0o000);
    try {
      const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node packages/foo/suite.cjs"]);
      expect(status).toBe(0);
      expect((JSON.parse(out) as { baselineFailed: boolean }).baselineFailed).toBe(false);
      expect(out).toContain("packages/foo/node_modules/@locked");
    } finally {
      chmodSync(locked, 0o700);
    }
  });

  // 239-R2-4: a last line longer than the read-back window, ending in a line break, left nothing to quote and the note
  // read "no output" for a suite that printed.
  it("says the suite printed when its last stdout line is too long to quote", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "suite.cjs": "console.log('x'.repeat(1_200_000));\nprocess.exit(1);\n" });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineReceipt: { stdoutTail?: string }; moduleRecord?: { note: string } };
    expect(parsed.baselineReceipt.stdoutTail).toMatch(/wrote to stdout/);
    expect(parsed.moduleRecord?.note).not.toContain("no output");
  });

  // 239-S1-2, 239-R1-6: one shared stdout file, truncated between runs, left each later run writing after a hole of
  // NUL bytes. The baseline prints more than the old 8 KB window and passes; the stubbed run prints one line and fails.
  it("gives each run its own stdout, so a later run's tail is exactly what that run printed", async () => {
    const suite = `const stubbed = !require("node:fs").readFileSync("src/add.ts", "utf8").includes("return a + b");\nif (!stubbed) { console.log("x".repeat(9000)); process.exit(0); }\nconsole.log("REAL FAILURE");\nprocess.exit(1);\n`;
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST, "suite.cjs": suite });
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", "node suite.cjs"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { baselineFailed: boolean; runs: { receipt: { stdoutTail?: string } }[] };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.runs.map((run) => run.receipt.stdoutTail)).toEqual(["REAL FAILURE"]);
    expect(out).not.toContain("\\u0000");
  });

  it("a run killed (SIGTERM) mid-mutation leaves the target checkout byte-identical", async () => {
    sandboxOff();
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    const control = mkdtempSync(join(tmpdir(), "harvey-mutation-ready-"));
    dirs.push(control);
    const runner = join(control, "runner.cjs");
    const baselinePath = join(control, "baseline.json");
    const readyPath = join(control, "ready.json");
    writeFileSync(runner, `const fs = require('node:fs');
const source = fs.readFileSync('src/add.ts', 'utf8');
if (source === ${JSON.stringify(SUBJECT)}) {
  fs.writeFileSync(${JSON.stringify(baselinePath)}, JSON.stringify({cwd:process.cwd(),source}));
} else {
  if (!source.includes('return undefined;')) process.exit(17);
  fs.writeFileSync(${JSON.stringify(readyPath)}, JSON.stringify({pid:process.pid,cwd:process.cwd(),source}));
  setInterval(() => {}, 1000);
}
`);
    const child = spawn(process.execPath, ["--import", resolve(REPO_ROOT, "node_modules/tsx/dist/loader.mjs"), CLI, repo, "--stub-check", "--test-cmd", `${process.execPath} ${runner}`], {
      cwd: REPO_ROOT, stdio: ["ignore", "ignore", "pipe"], detached: true,
      env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin` },
    });
    let stderr = "";
    child.stderr.on("data", chunk => { stderr += String(chunk); });
    const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done, reject) => {
      child.once("error", reject);
      child.once("exit", (code, signal) => done({ code, signal }));
    });
    const alive = (pid: number): boolean => {
      try { process.kill(pid, 0); return true; }
      catch (error) { if ((error as NodeJS.ErrnoException).code === "ESRCH") return false; throw error; }
    };
    const killOwnedGroup = () => {
      if (!child.pid) return;
      try { process.kill(-child.pid, "SIGKILL"); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
    };
    try {
      const deadline = Date.now() + 10_000;
      while (!existsSync(readyPath) && Date.now() < deadline && child.exitCode === null && child.signalCode === null) await new Promise(done => setTimeout(done, 10));
      expect(existsSync(readyPath), `Mutation never became ready: ${stderr}`).toBe(true);
      const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as { cwd: string; source: string };
      const ready = JSON.parse(readFileSync(readyPath, "utf8")) as { pid: number; cwd: string; source: string };
      expect(baseline.source).toBe(SUBJECT);
      expect(ready.source).toContain("return undefined;");
      expect(ready.cwd).toBe(baseline.cwd);
      expect(realpathSync(ready.cwd)).not.toBe(realpathSync(repo));
      expect(alive(child.pid!)).toBe(true);
      expect(alive(ready.pid)).toBe(true);
      expect(readFileSync(join(repo, "src/add.ts"), "utf8")).toBe(SUBJECT);
      expect(process.kill(-child.pid!, "SIGTERM")).toBe(true);
      expect(await exited).toEqual({ code: null, signal: "SIGTERM" });
      const reapedBy = Date.now() + 5_000;
      while (alive(ready.pid) && Date.now() < reapedBy) await new Promise(done => setTimeout(done, 10));
      expect(alive(ready.pid)).toBe(false);
      expect(alive(child.pid!)).toBe(false);
      expect(readFileSync(join(repo, "src/add.ts"), "utf8")).toBe(SUBJECT);
      rmSync(ready.cwd, { recursive: true, force: true });
    } finally {
      killOwnedGroup();
      await exited;
    }
  });
});

// #1357: a stubbed test child killed by a signal after producing plausible output never finished
// its run, so it proves nothing about deletion coverage. The runner used to return `true` only on
// exit 0 and `false` for everything else, so a SIGKILL mid-run read as "the suite failed" → "the
// deletion was caught" → `allRunsFailed: true`, the strongest test-quality result, with exit 0.
describe("mutation-scan --stub-check interrupted children are not caught deletions (#1357)", () => {
  beforeEach(sandboxOff);
  const SUBJECT = `export function add(a: number, b: number): number {\n  return a + b;\n}\nexport function sub(a: number, b: number): number {\n  return a - b;\n}\n`;
  const COVERING_TEST = `import { it, expect } from "vitest";\nimport { add, sub } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\nit("subs", () => { expect(sub(3, 2)).toBe(1); });\n`;
  // Writes a plausible vitest transcript with a SYNCHRONOUS fd write (a pipe write via
  // process.stderr is async on darwin and would be lost to the SIGKILL), then kills itself.
  const TRANSCRIPT = " RUN  v3.2.6 /fixture\n ✓ src/add.test.ts (2 tests) 4ms\n Test Files  1 passed (1)\n";
  const selfKill = `fs.writeSync(2, ${JSON.stringify(TRANSCRIPT)}); process.kill(process.pid, "SIGKILL"); setInterval(() => {}, 1000);`;
  // Decides by reading the staged source: unmutated → baseline passes; `add` stubbed → the child
  // dies by signal mid-run; `sub` stubbed → a completed red run (exit 1, the deletion was caught).
  function runner(repo: string, body: string): string {
    const control = mkdtempSync(join(tmpdir(), "harvey-m8-interrupt-"));
    dirs.push(control);
    const path = join(control, "runner.cjs");
    writeFileSync(path, `const fs = require("node:fs");\nconst source = fs.readFileSync("src/add.ts", "utf8");\nconst stubbed = (name) => new RegExp("function " + name + "\\\\([^)]*\\\\)[^{]*\\\\{\\\\s*return undefined;").test(source);\n${body}\n`);
    return path;
  }
  const m8Meta: ReportMeta = { client: "Synthetic", subtitle: "Interrupted stub child", date: "2026-10-15", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Stub-check receipts", scope: "Synthetic child", methodology: "M8", outOfScope: "Other modules" };

  it("a stubbed child SIGKILLed after plausible output is reported interrupted — not caught, not full deletion coverage — and the record reaches the rendered M8 disclosure", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    const script = runner(repo, `if (stubbed("add")) { ${selfKill} }\nif (stubbed("sub")) process.exit(1);\nprocess.exit(0);`);
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", `${process.execPath} ${script}`]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as {
      runs: { exportName: string; verdict: string; suitePassed: boolean; receipt: { state: string; exitCode: number | null; signal: string | null; stderrTail?: string } }[];
      findings: unknown[]; baselineFailed: boolean; baselineReceipt: { state: string; exitCode: number | null }; allRunsFailed: boolean; interruptedRuns: number; moduleRecord?: { status: string; note: string };
    };
    expect(parsed.baselineFailed).toBe(false);
    expect(parsed.baselineReceipt).toMatchObject({ state: "exited", exitCode: 0 });
    expect(parsed.runs.map((r) => [r.exportName, r.verdict, r.suitePassed])).toEqual([["add", "interrupted", false], ["sub", "caught", false]]);
    // The native receipt survives into the artifact, transcript tail included.
    expect(parsed.runs[0]!.receipt).toMatchObject({ state: "signaled", exitCode: null, signal: "SIGKILL", stderrTail: expect.stringContaining("src/add.test.ts (2 tests)") });
    expect(parsed.runs[1]!.receipt).toMatchObject({ state: "exited", exitCode: 1, signal: null });
    expect(parsed.findings).toEqual([]);
    // Zero survivals is NOT full coverage when one of the runs never finished.
    expect(parsed.allRunsFailed).toBe(false);
    expect(parsed.interruptedRuns).toBe(1);
    expect(parsed.moduleRecord).toMatchObject({ status: "partial" });
    const note = parsed.moduleRecord!.note;
    expect(note).toMatch(/1 of 2 stubbed run\(s\) did not complete/);
    expect(note).toMatch(/`add` \(src\/add\.ts:1: state signaled, exit null, signal SIGKILL, stderr: .*src\/add\.test\.ts \(2 tests\)/);
    expect(note).toMatch(/NOT as caught/);
    expect(note).toMatch(/1 failed their covering tests \(deletion caught\) and 0 still passed/);
    expect(note).toMatch(/\[MEASURED from the test child's native exit receipt/);
    expect(note).toMatch(/falsifier: re-run `pnpm mutation-scan <target> --stub-check --test-cmd "/);
    expect(readFileSync(join(repo, "src/add.ts"), "utf8")).toBe(SUBJECT);

    // The ordinary audit path reads this artifact: the M8 row is partial WITH the record's reason,
    // nothing is fabricated as test quality, and the rendered §3b slot carries the disclosure.
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, captureDir: repo,
      exists: existsSync, readFindings: () => [], readArtifact: () => parsed as unknown as Record<string, unknown>,
      exec: async (_command, args) => args.includes("mutation-scan")
        ? { ok: true, output: out }
        : { ok: true, output: "loaded 2 source files (1 product source, 1 test)" },
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this interrupted-child fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    expect(delivered.recorded.find(row => row.module === "M8")).toMatchObject({ status: "partial", reason: expect.stringContaining("did not complete") });
    expect(delivered.testQuality).toBeUndefined();
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, m8Meta, undefined, undefined, delivered.testQuality);
    const htmlPath = join(repo, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("1 of 2 stubbed run(s) did not complete");
    expect(html).toContain("signal SIGKILL");
    expect(html).toContain("NOT as caught");
    expect(html).not.toContain('class="tq-score"');
  });

  // #1357 review: the stderr tail is target output headed for the client deliverable. A test that
  // prints a credential must not carry it into the receipt, the CLI artifact or the rendered M8 note.
  it("a secret printed on the stubbed child's stderr is redacted from the receipt, the artifact and the rendered M8 note, while the diagnostic survives", async () => {
    const token = "gh" + "p_" + "Z9".repeat(12);
    const labelled = "hunter2" + "Hunter2";
    const leak = `FAIL src/add.test.ts > adds\nAuthorization: Bearer ${token}\napi_key=${labelled}\n`;
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    const script = runner(repo, `if (stubbed("add")) { fs.writeSync(2, ${JSON.stringify(leak)}); process.kill(process.pid, "SIGKILL"); setInterval(() => {}, 1000); }\nif (stubbed("sub")) process.exit(1);\nprocess.exit(0);`);
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", `${process.execPath} ${script}`]);
    expect(status).toBe(0);
    expect(out).not.toContain(token);
    expect(out).not.toContain(labelled);
    const parsed = JSON.parse(out) as { runs: { exportName: string; receipt: { stderrTail?: string } }[]; moduleRecord?: { status: string; note: string } };
    expect(parsed.runs[0]!.receipt.stderrTail).toBe("FAIL src/add.test.ts > adds | Authorization: Bearer [REDACTED] | api_key=[REDACTED]");
    expect(parsed.moduleRecord?.note).toContain("stderr: FAIL src/add.test.ts > adds | Authorization: Bearer [REDACTED]");

    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, captureDir: repo,
      exists: existsSync, readFindings: () => [], readArtifact: () => parsed as unknown as Record<string, unknown>,
      exec: async (_command, args) => args.includes("mutation-scan")
        ? { ok: true, output: out }
        : { ok: true, output: "loaded 2 source files (1 product source, 1 test)" },
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this redaction fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, m8Meta, undefined, undefined, delivered.testQuality);
    const htmlPath = join(repo, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("FAIL src/add.test.ts &gt; adds");
    expect(html).toContain("[REDACTED]");
    expect(html).not.toContain(token);
    expect(html).not.toContain(labelled);
  });

  it("a baseline child SIGKILLed after plausible output voids the measurement as INTERRUPTED, never as a suite that FAILED", async () => {
    const repo = fixtureRepo({ "src/add.ts": SUBJECT, "src/add.test.ts": COVERING_TEST });
    const script = runner(repo, selfKill);
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", `${process.execPath} ${script}`]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { runs: unknown[]; findings: unknown[]; baselineFailed: boolean; baselineReceipt: { state: string; signal: string | null; stderrTail?: string }; moduleRecord?: { status: string; note: string } };
    expect(parsed.baselineFailed).toBe(true);
    expect(parsed.baselineReceipt).toMatchObject({ state: "signaled", signal: "SIGKILL", stderrTail: expect.stringContaining("Test Files  1 passed (1)") });
    expect(parsed.runs).toEqual([]);
    expect(parsed.findings).toEqual([]);
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/UNMUTATED baseline under `.*` was INTERRUPTED \(state signaled, exit null, signal SIGKILL/);
    expect(parsed.moduleRecord?.note).toMatch(/neither passed nor failed/);
    expect(parsed.moduleRecord?.note).not.toMatch(/FAILED/);
    expect(readFileSync(join(repo, "src/add.ts"), "utf8")).toBe(SUBJECT);
  });
});

// #765: the stub-check runner used to build a SHELL string — `execSync(`${testCmd} ${tests.join(" ")}`)`
// — from covering-test paths walked out of the untrusted target. A filename may legally contain shell
// metacharacters, so a hostile repo shipping a test file named e.g. `evil;touch <marker>.test.ts`
// achieved arbitrary command execution on the auditor. The fix runs the suite via execFileSync with an
// argv array (no shell), each test path a literal argument. This fixture ships exactly that filename and
// proves the injected `touch` never fires while the real runner still receives the path verbatim.
describe("mutation-scan --stub-check no shell injection from target test-file paths (#765)", () => {
  beforeEach(sandboxOff);
  const SUBJECT = `export function add(a: number, b: number): number {\n  return a + b;\n}\n`;

  it("a covering-test path containing shell metacharacters is passed as a literal argv element, never shell-executed", async () => {
    const marker = join(mkdtempSync(join(tmpdir(), "harvey-inject-marker-")), "INJECTED");
    dirs.push(dirname(marker));
    const record = join(mkdtempSync(join(tmpdir(), "harvey-inject-record-")), "argv.txt");
    dirs.push(dirname(record));

    // Records each argv element it receives (proving literal-arg pass-through) and exits 0 so the
    // stub "survives" — i.e. the real runner definitely ran and its verdict was read.
    const recorder = join(mkdtempSync(join(tmpdir(), "harvey-inject-recorder-")), "record.mjs");
    dirs.push(dirname(recorder));
    writeFileSync(recorder, `import { appendFileSync } from "node:fs";\nfor (const a of process.argv.slice(2)) appendFileSync(process.env.RECORD, a + "\\n");\nprocess.exit(0);\n`);

    const repo = mkdtempSync(join(tmpdir(), "harvey-m8-inject-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, "src", "add.ts"), SUBJECT);
    // A covering test (imports ./add) whose FILENAME is a command injection. If the path ever reaches a
    // shell, `touch <marker>.test.ts` runs; as a literal argv element it is an (unopenable) file path.
    const evilName = `evil;touch $MARKER.test.ts`;
    writeFileSync(join(repo, "src", evilName), `import { it, expect } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\n`);

    // GitLab #2350: passed through so a shell that expanded the filename would still see $MARKER.
    const { status, out } = await runCli(repo, ["--stub-check", "--test-cmd", `node ${recorder}`], { MARKER: marker, RECORD: record, HARVEY_CLIENT_ENV_PASSTHROUGH: "MARKER,RECORD" });
    expect(status).toBe(0);

    // The injected command must NOT have run.
    expect(existsSync(`${marker}.test.ts`)).toBe(false);
    // The real runner ran and read the survival verdict.
    const parsed = JSON.parse(out) as { runs: unknown[]; findings: unknown[] };
    expect(parsed.runs).toHaveLength(1);
    expect(parsed.findings).toHaveLength(1);
    // The metacharacter-laden path arrived as ONE literal argument, not tokenized by a shell.
    const recorded = readFileSync(record, "utf8").split("\n").filter(Boolean);
    expect(recorded).toContain(`src/${evilName}`);
  });
});

// #623: a per-app invocation on a workspace monorepo whose test config lives at the ROOT (vitest
// workspace + a root test:* script, no per-app runner) used to report "no automated test suite" —
// a false zero-coverage verdict on an app the root suite covers. The CLI must instead emit the
// M8-04 measurement-gap finding. Exercised through --detect-only (no Stryker needed), the exact
// path corpus-drift and the orchestrator take.
describe("mutation-scan monorepo root-workspace suite (#623, child process)", () => {
  function monorepo(): { root: string; app: string } {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-monorepo-"));
    dirs.push(root);
    mkdirSync(join(root, ".git"), { recursive: true }); // repo-root boundary for the ancestor walk
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { "test:cross-tenant": "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
    );
    writeFileSync(join(root, "vitest.workspace.ts"), `export default ["apps/*"];\n`);
    const app = join(root, "apps", "main");
    mkdirSync(app, { recursive: true });
    // The app package declares NO test script and NO runner dependency of its own.
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "@app/main", dependencies: {} }));
    writeFileSync(join(app, "index.ts"), `export const main = () => 1;\n`);
    return { root, app };
  }

  it("emits the M8-04 measurement-gap finding for an app whose tests live at the monorepo root — NOT M8-00", async () => {
    const { app } = monorepo();
    const { status, out } = await runCli(app, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { status: string; note: string } };
    expect(parsed.finding.id).toBe("M8-04");
    expect(parsed.finding.evidence).toMatch(/workspace-root test suite/);
    expect(parsed.moduleRecord.status).toBe("partial");
    expect(parsed.moduleRecord.note).toMatch(/#623/);
  });

  it("negative control: a standalone app with no test suite and no workspace root still gets M8-00", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-m8-standalone-"));
    dirs.push(repo);
    mkdirSync(join(repo, ".git"), { recursive: true });
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "solo", dependencies: {} }));
    writeFileSync(join(repo, "index.ts"), `export const x = () => 1;\n`);
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding };
    expect(parsed.finding.id).toBe("M8-00");
  });
});

// #932: the inverse of #623 — a monorepo ROOT invoked directly whose own package.json has no test
// script/runner dep, while its WORKSPACE CHILDREN carry the actual suites (documenso, measured
// 2026-07-24: root has neither, packages/lib declares `"test": "vitest run"`, 128 tracked spec
// files — the false M8-00 zero-coverage High this regression guards against).
describe("mutation-scan monorepo root invoked directly, tests live in workspaces (#932, child process)", () => {
  function monorepoRoot(): string {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-monorepo-root-"));
    dirs.push(root);
    mkdirSync(join(root, ".git"), { recursive: true });
    // The ROOT package declares NO test script and NO runner dependency of its own.
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["packages/*"] }));
    const lib = join(root, "packages", "lib");
    mkdirSync(lib, { recursive: true });
    writeFileSync(join(lib, "package.json"), JSON.stringify({ name: "@app/lib", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    writeFileSync(join(lib, "index.test.ts"), REAL_SPEC);
    return root;
  }

  it("emits the M8-04 measurement-gap finding for a root whose workspaces carry the test scripts — NOT the false M8-00", async () => {
    const root = monorepoRoot();
    const { status, out } = await runCli(root, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { status: string; note: string } };
    expect(parsed.finding.id).toBe("M8-04");
    expect(parsed.finding.evidence).toContain("packages/lib");
    expect(parsed.moduleRecord.status).toBe("partial");
    expect(parsed.moduleRecord.note).toMatch(/#932/);
  });
});

// #655: closes the #623 measurement gap — WITHOUT --detect-only, the CLI must actually ATTEMPT a
// root-scoped Stryker run instead of jumping straight to the gap disclosure. Neither fixture below
// has a Stryker install anywhere (this suite runs with no stryker on PATH, like #470's), so both
// exercise a distinct degrade rung of that attempt — proving it is really invoked, not skipped —
// while a live Stryker run itself stays out of scope for a unit/CLI test (see #655's task note).
describe("mutation-scan monorepo root-scoped run attempt (#655, child process)", () => {
  it.each([false, true])("preserves the original root-scoped receipt and rejects interrupted reports (overflow: %s, #2215)", async overflow => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-root-receipt-")); dirs.push(root);
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { test: "vitest run" }, devDependencies: { vitest: "3.0.0" } }));
    writeFileSync(join(root, "vitest.workspace.ts"), 'export default ["apps/*"];');
    for (const name of ["core", "vitest-runner"]) mkdirSync(join(root, "node_modules", "@stryker-mutator", name), { recursive: true });
    const app = join(root, "apps", "main"); mkdirSync(join(app, "src"), { recursive: true });
    writeFileSync(join(app, "package.json"), '{"name":"app"}');
    writeFileSync(join(app, "src", "index.ts"), "export const value = 1;");
    writeFakeStrykerBinaryHonoringConfig(root);
    const bin = join(root, "node_modules", ".bin", "stryker");
    writeFileSync(bin, readFileSync(bin, "utf8").replace('"src/add.ts"', '"apps/main/src/index.ts"'));
    if (overflow) writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", EXIT_ZERO_OVERFLOW));
    const { status, out } = await runCli(app, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out);
    assertCommandExecutionReceipt(parsed.executionReceipt);
    // GitLab #2448 (431-R1-1): Stryker runs from a disposable copy of the root inside its work folder.
    expect(parsed.executionReceipt.command.cwd).toMatch(/\/root-scoped\/source$/);
    if (overflow) {
      expect(parsed.executionReceipt.outcome).toEqual({ state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" });
      expect(parsed).not.toHaveProperty("summary");
      expect(parsed.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("output-limit-exceeded") });
      return;
    }
    expect(parsed.executionReceipt.outcome.exitCode).toBe(0);
    expect(Object.keys(parsed.rawReport.files)).toEqual(["apps/main/src/index.ts"]);
    expect(Object.keys(parsed.appScopedReport.files)).toEqual(["src/index.ts"]);
    expect(parsed.executionReceipt.artifacts).toHaveLength(1);
  });

  it("degrades naming 'no recognized source directory' when the app has none of the scaffold's known dirs to scope to", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-monorepo-nosrc-"));
    dirs.push(root);
    mkdirSync(join(root, ".git"), { recursive: true });
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { "test:cross-tenant": "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
    );
    writeFileSync(join(root, "vitest.workspace.ts"), `export default ["apps/*"];\n`);
    const app = join(root, "apps", "main");
    mkdirSync(app, { recursive: true });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "@app/main", dependencies: {} }));
    writeFileSync(join(app, "index.ts"), `export const main = () => 1;\n`); // no src/lib/app/etc dir to scope to

    const { status, out } = await runCli(app, []); // no --detect-only: the attempt must fire
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { status: string; note: string } };
    expect(parsed.finding.id).toBe("M8-04");
    expect(parsed.moduleRecord.status).toBe("partial");
    expect(parsed.moduleRecord.note).toMatch(/Attempted a root-scoped run \(#655\)/);
    expect(parsed.moduleRecord.note).toMatch(/no recognized source directory/);
  });

  it("degrades naming the missing Stryker packages + --install when the app HAS a scopable source dir", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-monorepo-withsrc-"));
    dirs.push(root);
    mkdirSync(join(root, ".git"), { recursive: true });
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { "test:cross-tenant": "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
    );
    writeFileSync(join(root, "vitest.workspace.ts"), `export default ["apps/*"];\n`);
    const app = join(root, "apps", "main");
    mkdirSync(join(app, "src"), { recursive: true });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "@app/main", dependencies: {} }));
    writeFileSync(join(app, "src", "index.ts"), `export const main = () => 1;\n`);

    const { status, out } = await runCli(app, []); // no --detect-only, no --install
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { status: string; note: string } };
    expect(parsed.finding.id).toBe("M8-04");
    expect(parsed.moduleRecord.note).toMatch(/Attempted a root-scoped run \(#655\)/);
    expect(parsed.moduleRecord.note).toMatch(/no Stryker install there/);
    expect(parsed.moduleRecord.note).toMatch(/@stryker-mutator\/core/);
    expect(parsed.moduleRecord.note).toMatch(/--install/);
  });

  // GitLab #2532: a target with no suite of its own (here, a client unpacked under another repository) has a workspace root
  // with a suite above it. The root-scoped run stages, installs into and runs that root, so it is not attempted unless the
  // target is inside the root's own checkout and the root's workspaces list it. On main fc358c215 each of these attempted
  // the run and degraded on the missing Stryker install instead.
  it.each([
    ["does not list the target", { workspaces: ["packages/*"] }, "repo", "does not list the target among its workspaces"],
    ["lists it, but the target holds a .git of its own", { workspaces: ["targets/*"] }, "both", "is outside the target's own checkout (the target holds a .git of its own)"],
    ["lists it, but no .git is above it", { workspaces: ["targets/*"] }, "none", "is in no checkout Harvey found above the target"],
  ])("does not attempt a root-scoped run on a workspace root that %s (GitLab #2532)", async (_shape, manifest, gitAt, why) => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2532-")));
    dirs.push(base);
    const root = join(base, "zq-unrelated-repo-2532");
    const target = join(root, "targets", "client");
    mkdirSync(join(target, "src"), { recursive: true });
    if (gitAt !== "none") mkdirSync(join(root, ".git"));
    if (gitAt === "both") mkdirSync(join(target, ".git"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "zq-unrelated-2532", private: true, ...manifest, scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client", dependencies: {} }));
    writeFileSync(join(target, "src", "index.ts"), "export const main = () => 1;\n");
    const { status, out } = await runCli(target, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord: { status: string; note: string }; executionReceipt?: unknown };
    expect(parsed.moduleRecord.status).toBe("partial");
    const refusal = parsed.moduleRecord.note.split("Root-scoped run (#655): ")[1] ?? "";
    expect(refusal).toContain(`the root-scoped run was not attempted, so mutation testing was not assessed: the workspace root with a test suite ../.. from the target ${why}`);
    expect(refusal).not.toContain("zq-unrelated");
    expect(parsed.moduleRecord.note).not.toMatch(/Attempted a root-scoped run/);
    expect(parsed.executionReceipt).toBeUndefined();
  });

  // 455-R1-1: the checkout is the folder the operator named with --checkout-root when it holds the root (a monorepo
  // delivered with no .git, audited one member at a time), and a vitest workspace list that names the target lists it.
  // Rows (a) and (b) failed on head d38de6d2e (refused); the controls keep the refusals #2532 asks for. Each outcome is
  // followed to the M8 row of the assembled document.
  type RootShape = { git: boolean; workspaces?: string[]; vitestWorkspace?: string; checkoutRoot?: "root" | "apps" };
  it.each<[string, RootShape, string]>([
    ["(a) has no .git, but the folder named with --checkout-root holds it", { git: false, workspaces: ["apps/*"], checkoutRoot: "root" }, "attempted"],
    ["(a, control) has no .git and no --checkout-root names one", { git: false, workspaces: ["apps/*"] }, "is in no checkout Harvey found above the target (no .git at or above it, and no --checkout-root naming one)"],
    ["(b) lists the target only in vitest.workspace.ts", { git: true, vitestWorkspace: "export default [\"apps/*\"];\n" }, "attempted"],
    ["(b, control) lists projects in vitest.workspace.ts only as inline objects", { git: true, vitestWorkspace: "export default [{ test: { include: [\"apps/**/*.test.ts\"] } }];\n" }, "may not list the target: one of its vitest workspace or projects entries is not a plain path Harvey reads without running the config"],
    ["(control) lies above the folder named with --checkout-root", { git: true, workspaces: ["apps/*"], checkoutRoot: "apps" }, "lies above the folder named with --checkout-root"],
  ])("decides a root-scoped run on a workspace root that %s (455-R1-1)", async (_shape, shape, expected) => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-455-")));
    dirs.push(base);
    const root = join(base, "zq-client-455");
    const target = join(root, "apps", "web");
    mkdirSync(join(target, "src"), { recursive: true });
    if (shape.git) mkdirSync(join(root, ".git"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "zq-root-455", private: true, ...(shape.workspaces ? { workspaces: shape.workspaces } : {}), scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    if (shape.vitestWorkspace) writeFileSync(join(root, "vitest.workspace.ts"), shape.vitestWorkspace);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "web", dependencies: {} }));
    writeFileSync(join(target, "src", "index.ts"), "export const main = () => 1;\n");
    const named = shape.checkoutRoot === "root" ? root : shape.checkoutRoot === "apps" ? join(root, "apps") : undefined;
    const { status, out } = await runCli(target, named ? ["--checkout-root", named] : []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord: { status: string; note: string } };
    const row = await m8RowAndReport(target, base, parsed);
    if (expected === "attempted") {
      expect(parsed.moduleRecord.note).toContain("Attempted a root-scoped run (#655) but could not complete it");
      expect(parsed.moduleRecord.note).not.toContain("the root-scoped run was not attempted");
      expect(row.reason).toContain("Attempted a root-scoped run (#655) but could not complete it");
    } else {
      const refusal = `the root-scoped run was not attempted, so mutation testing was not assessed: the workspace root with a test suite ../.. from the target ${expected}`;
      expect(parsed.moduleRecord.note).toContain(refusal);
      expect(row.reason).toContain(refusal);
      expect(row.html).toContain("the root-scoped run was not attempted");
    }
  });

  it("--detect-only takes precedence over #655 — never attempts the root-scoped run, unchanged #623 disclosure", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m8-monorepo-detectonly-"));
    dirs.push(root);
    mkdirSync(join(root, ".git"), { recursive: true });
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { "test:cross-tenant": "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
    );
    writeFileSync(join(root, "vitest.workspace.ts"), `export default ["apps/*"];\n`);
    const app = join(root, "apps", "main");
    mkdirSync(join(app, "src"), { recursive: true });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "@app/main", dependencies: {} }));
    writeFileSync(join(app, "src", "index.ts"), `export const main = () => 1;\n`);

    const { status, out } = await runCli(app, ["--detect-only"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { status: string; note: string } };
    expect(parsed.finding.id).toBe("M8-04");
    expect(parsed.moduleRecord.note).not.toMatch(/Attempted a root-scoped run/);
  });
});

describe("mutation invocation comparison (#2139)", () => {
  beforeEach(sandboxOff);
  it("discloses status variation and refuses changed-source comparison while retaining both real attempts", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/add.ts"] }));
    const evidence = mkdtempSync(join(tmpdir(), "harvey-m8-comparison-")); dirs.push(evidence);
    const firstPath = join(evidence, "first.json"), secondPath = join(evidence, "second.json"), changedPath = join(evidence, "changed.json");
    writeFakeStrykerBinaryHonoringConfig(repo);
    const bin = join(repo, "node_modules", ".bin", "stryker");
    const script = readFileSync(bin, "utf8").replace('const cfg =', `const counter = ${JSON.stringify(join(evidence, "counter"))}; const repeat = fs.existsSync(counter); fs.writeFileSync(counter, "ran");\nconst cfg =`).replace('status: "Killed"', 'status: repeat ? "Survived" : "Killed", testsCompleted: 2');
    writeFileSync(bin, script);
    expect((await runCli(repo, ["--out", firstPath])).status).toBe(0);
    const first = JSON.parse(readFileSync(firstPath, "utf8"));
    expect(first.mutationStability.status).toBe("not-assessed");
    expect((await runCli(repo, ["--out", secondPath, "--compare-run", firstPath])).status).toBe(0);
    const second = JSON.parse(readFileSync(secondPath, "utf8"));
    expect(second.mutationStability).toMatchObject({ status: "unstable", comparedMutants: 1, changes: [{ previous: "Killed", current: "Survived" }] });
    expect(second.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("Mutation status is unstable") });
    expect(second.executionReceipt.invocationId).not.toBe(first.executionReceipt.invocationId);
    writeFileSync(join(repo, "src", "add.ts"), "export const add = (a: number, b: number) => a - b;");
    expect((await runCli(repo, ["--out", changedPath, "--compare-run", firstPath])).status).toBe(0);
    const changed = JSON.parse(readFileSync(changedPath, "utf8"));
    expect(changed.mutationStability).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("sourceSha256 mismatch") });
    expect(changed.moduleRecord.status).toBe("partial");
    assertCommandExecutionReceipt(changed.executionReceipt);
  });
});

// GitLab #2350: Stryker from the target's node_modules runs the client's suite, so it must not see the operator's
// environment. The stand-in records what it can see into a file outside the target (a write inside fails the run).
describe("mutation-scan's Stryker child sees no parent credential (GitLab #2350, child process)", () => {
  beforeEach(sandboxOff);
  it("hides a parent credential from the target's Stryker and keeps the target-declared test values", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "TZ=Pacific/Honolulu vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const markers = mkdtempSync(join(tmpdir(), "harvey-m8-env-")); dirs.push(markers);
    const marker = join(markers, "stryker-env");
    const stryker = join(repo, "node_modules", ".bin", "stryker");
    writeFileSync(stryker, readFileSync(stryker, "utf8").replace("process.exit(0);", `fs.writeFileSync(${JSON.stringify(marker)}, \`token=\${process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ?? "hidden"} tz=\${process.env.TZ}\`);\nprocess.exit(0);`));
    const { status } = await runCli(repo, [], { HARVEY_FAKE_ENGAGEMENT_TOKEN: "harvey-fake-engagement-token-2350" });
    expect(status).toBe(0);
    expect(readFileSync(marker, "utf8")).toBe("token=hidden tz=Pacific/Honolulu");
  });
});

// GitLab #2367: a credential Harvey holds that has no recognisable shape, which the operator passed to the client's suite,
// is printed by a failing test in Stryker's dry run. Only its value finds it. The stand-in Stryker reads it from the
// environment the CLI gave it, as a client test interpolating it would. The audit process here holds none of the values,
// so what reaches the row and the report is what the mutation child wrote. Made-up values. GitLab #2448 (431-R1-2): a dry
// run that fails inside the sandbox yields no M8-03, so these follow the M8-03 path with the sandbox off.
describe("mutation-scan keeps a held credential of no recognisable shape out of M8 (GitLab #2367, child process)", () => {
  beforeEach(sandboxOff);
  const SHAPES: Record<string, string> = {
    "32-character hex": "9f3c1a7e5b2d4f60a8c3e1b7d5f2a490",
    "40-character base64": "Qm9ndXNGYWtlQmFzZTY0VG9rZW5Gb3JIYXJ2ZXk=",
    UUID: "3f6b2c1e-9a4d-4e8b-b7c2-5d1f0a9e8c37",
    "20-character mixed case": "KxPqRtWvYzAbCdEfGhJk",
    "26-letter lowercase": "qwertyuiopasdfghjklzxcvbnm",
  };
  const PREFIX = "charges the card: expected '";

  // `message` names each held variable as {NAME}; the stand-in replaces it with the variable's value. `harveyOnly` is set
  // for the mutation CLI and not passed to the client's suite.
  async function m8Through(held: Record<string, string>, message: string, harveyOnly: Record<string, string> = {}): Promise<Record<string, string>> {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "stryker"), `#!/usr/bin/env node
const message = ${JSON.stringify(message)}.replace(/\\{(\\w+)\\}/g, (_, name) => process.env[name] ?? "UNSET");
process.stderr.write("12:07:12 (1) ERROR DryRunExecutor One or more tests failed in the initial test run:\\n\\tcharges the card\\n\\t\\t" + message + "\\n12:07:12 (1) ERROR Stryker There were failed tests in the initial test run.\\n");
process.exit(1);
`);
    chmodSync(join(binDir, "stryker"), 0o755);
    const outPath = join(repo, "m8-out.json");
    const run = await new Promise<{ status: number; stderr: string }>((resolveRun, reject) => {
      const child = spawn(process.execPath, ["--import", "tsx", CLI, repo, "--out", outPath], {
        cwd: REPO_ROOT,
        env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`, ...held, ...harveyOnly, HARVEY_CLIENT_ENV_PASSTHROUGH: Object.keys(held).join(",") },
      });
      let stderr = "";
      child.stdout.resume();
      child.stderr.on("data", chunk => { stderr += String(chunk); });
      child.on("error", reject);
      child.on("close", status => resolveRun({ status: status ?? 1, stderr }));
    });
    expect(run.status).toBe(0);
    const artifact = JSON.parse(readFileSync(outPath, "utf8")) as { finding: Finding; moduleRecord: { status: string; note: string } };
    expect(artifact.finding.id).toBe("M8-03");
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, captureDir: repo,
      exists: existsSync, readFindings: () => [], readArtifact: () => artifact,
      exec: async (_command, args) => args.includes("mutation-scan")
        ? { ok: true, output: JSON.stringify(artifact) }
        : { ok: true, output: "loaded 2 source files (1 product source, 1 test)" },
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this redaction fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    const row = delivered.recorded.find(entry => entry.module === "M8")!;
    // The child's receipt (Stryker exited 1 with no report) decides the row's reason; the M8-03 finding is delivered.
    expect(row.status).toBe("partial");
    expect(delivered.findings.find(finding => finding.id === "M8-03")?.evidence).toContain("First failure: charges the card: ");
    const meta: ReportMeta = { client: "Synthetic", subtitle: "Held credential", date: "2026-11-30", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Redaction", scope: "Synthetic child", methodology: "M8", outOfScope: "Other modules" };
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta);
    const htmlPath = join(repo, "report.html");
    await renderReport(document, { htmlPath });
    return {
      "M8-03 finding": JSON.stringify(artifact.finding),
      "module note": artifact.moduleRecord.note,
      stderr: run.stderr,
      "M8 row": JSON.stringify(row),
      "delivered findings": JSON.stringify(delivered.findings),
      document: JSON.stringify(document),
      SARIF: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
      "report.html": readFileSync(htmlPath, "utf8"),
    };
  }

  function expectHidden(texts: Record<string, string>, forbidden: readonly string[]): void {
    expect(texts["module note"]).toContain("charges the card: ");
    expect(texts["module note"]).toContain("[REDACTED]");
    expect(texts["module note"]).not.toContain("UNSET");
    expect(texts.stderr).toContain("[REDACTED]");
    for (const where of ["M8-03 finding", "document", "SARIF", "report.html"]) expect(texts[where]).toContain("charges the card: ");
    for (const [where, text] of Object.entries(texts)) for (const value of forbidden) expect({ where, leaked: text.includes(value) }).toEqual({ where, leaked: false });
  }

  it.each(Object.entries(SHAPES))("a %s value", async (_shape, value) => {
    expectHidden(await m8Through({ STRIPE_API_TOKEN: value }, `expected '{STRIPE_API_TOKEN}' to be undefined`), [value]);
  });

  // The diagnostic's cut at 4,096 characters falls ten characters into the value: cut first, neither half is the value.
  it("a value the diagnostic's cut would split", async () => {
    const value = SHAPES["26-letter lowercase"]!;
    const filler = "x".repeat(4_096 - 10 - PREFIX.length);
    expectHidden(await m8Through({ STRIPE_API_TOKEN: value }, `expected '${filler}{STRIPE_API_TOKEN}' to be undefined`), [value, value.slice(0, 10)]);
  });

  // Nine values held at once take the redactor's automaton (more than eight); each order of the message is read.
  it.each([["in the order held"], ["in reverse"]])("every one of nine held values in one run, %s", async (order) => {
    const values = [...Object.values(SHAPES), "Zq7Wm2Xk9Lp4Rt6Yv8Nb", "7c2e9b4a1f6d3e8c5a0b9d2f4e6a8c1b", "mnbvcxzlkjhgfdsapoiuytrewq", "0b7e2c9a-5f1d-4c3e-8a6b-2e9d7f1c4a58"];
    const held = Object.fromEntries(values.map((value, i) => [`HARVEY_FIXTURE_${i}_SECRET`, value]));
    const names = Object.keys(held).map(name => `{${name}}`);
    expectHidden(await m8Through(held, `got ${(order === "in reverse" ? names.reverse() : names).join(" and ")}`), values);
  });

  // GitLab #2411 (#2367.1 b, d, e): a declared credential (run-audit names its variable in HARVEY_REDACTION_NAMES) that
  // holds a part the pattern rules hide, a made-up token with an AWS key inside. Hidden after the rules, the key part was
  // hidden first and `Zk4nBy6cQx7v` reached the M8-03 finding, the module note, the document and report.html.
  it("a declared value holding an AWS key, hidden whole", async () => {
    const value = "Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP";
    const texts = await m8Through({ ZQ9_FIXTURE_DECLARED: value }, "expected '{ZQ9_FIXTURE_DECLARED}' to be undefined", { HARVEY_REDACTION_NAMES: "ZQ9_FIXTURE_DECLARED" });
    expect(texts["module note"]).toContain("charges the card: expected '[REDACTED]' to be undefined");
    expectHidden(texts, ["Zk4nBy6cQx7v", "AKIAABCDEFGHIJKLMNOP"]);
  });

  // GitLab #2411: a held value that is a credential's anchor (DB_PASSWORD=password). Hidden before the pattern rules read
  // the text, it took the anchor away and the made-up secret after it reached the M8-03 finding and the report. The CLI's
  // own stderr, its echo of Stryker's output, is still hidden by value only (GitLab #2408), so it is not read here.
  it("the secret after a held anchor word", async () => {
    const texts = await m8Through({ DB_PASSWORD: "password" }, "login failed with {DB_PASSWORD}=Pr0dS3cretVal");
    expect(texts["module note"]).toContain("charges the card: login failed with [REDACTED]=[REDACTED]");
    for (const [where, text] of Object.entries(texts)) if (where !== "stderr") expect({ where, leaked: text.includes("Pr0dS3cretVal") }).toEqual({ where, leaked: false });
  });
});

// #820: the json reporter's output path is read back from the Stryker config that actually ran
// (falling back to a glob search of cwd) instead of an unconditional hardcoded
// reports/mutation/mutation.json — these fake stryker binaries write their report wherever the
// test says, standing in for a target-declared jsonReporter path and for a Stryker major version
// that moved its own documented default.
describe("mutation-scan report-path auto-discovery (#820, child process)", () => {
  it("reads the report back from the path in the config that ACTUALLY ran, not the target's declared one (#820 + #1285)", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    // The target declares an in-tree report path. #1285 overrides it off-tree, so this is exactly
    // the case #820's "read the path back out of whichever config ran" mechanism has to carry.
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", jsonReporter: { fileName: "out/custom-mutation-report.json" } }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary?: { overall: { totalMutants: number } } };
    expect(parsed.summary?.overall.totalMutants).toBe(1);
    // The target's own declared path was never written — the override reached Stryker.
    expect(existsSync(join(repo, "out", "custom-mutation-report.json"))).toBe(false);
  });

  it("does not ingest a neighboring report when the invoked reporter path is missing", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    // A Stryker version that writes its json report somewhere other than the configured fileName —
    // still inside the scratch dir it was pointed at, which is where #1285 makes the glob look.
    writeFakeStrykerBinaryHonoringConfig(repo, "elsewhere/mutation.json");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary?: unknown; moduleRecord: { status: string; note: string } };
    expect(parsed.summary).toBeUndefined();
    expect(parsed.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("mutation report not found") });
  });
});

describe("mutation reporter capture provenance (#2137)", () => {
  beforeEach(sandboxOff);
  const FIXED_TIMESTAMP = new Date(1_700_000_000_000);

  function pinWholeSecondTimestamp(path: string): { size: number; mtimeMs: number } {
    utimesSync(path, FIXED_TIMESTAMP, FIXED_TIMESTAMP);
    const { size, mtimeMs } = statSafe(path)!;
    expect(mtimeMs).toBe(FIXED_TIMESTAMP.getTime());
    return { size, mtimeMs };
  }

  async function execute(target: string, output: string, options: { args?: string[]; env?: Record<string, string>; omitOutput?: boolean } = {}) {
    return await new Promise<{ status: number; stderr: string }>((resolveRun, reject) => {
      const child = spawn(process.execPath, ["--import", "tsx", CLI, target, ...(options.omitOutput ? [] : ["--out", output]), ...(options.args ?? [])], { cwd: REPO_ROOT, env: { ...process.env, ...options.env } });
      let stderr = "";
      child.stdout.resume();
      child.stderr.on("data", chunk => { stderr += String(chunk); });
      child.on("error", reject);
      child.on("close", status => resolveRun({ status: status ?? 1, stderr }));
    });
  }

  function prepared(mode: "healthy" | "missing" | "foreign" | "stale" | "source-change" | "config-stamp-preserved" | "directory-report") {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", reporters: ["html"], htmlReporter: { fileName: "reports/mutation/index.html" } }));
    mkdirSync(join(repo, "reports/mutation"), { recursive: true });
    writeFileSync(join(repo, "reports/mutation/index.html"), "previous-report");
    writeFileSync(join(repo, "foreign.json"), `{ "schemaVersion": "1", "files": {} }`);
    writeFakeStrykerBinaryHonoringConfig(repo);
    const bin = join(repo, "node_modules/.bin/stryker");
    const effect = mode === "missing" ? 'fs.unlinkSync(outPath);'
      : mode === "foreign" ? 'fs.unlinkSync(outPath); fs.symlinkSync(path.join(process.cwd(), "foreign.json"), outPath);'
      : mode === "stale" ? 'fs.utimesSync(outPath, new Date(0), new Date(0));'
      // GitLab #2448 (431-R1-1): Stryker now runs from a copy, so a producer that changes the target names it.
      : mode === "source-change" ? `fs.appendFileSync(path.join(${JSON.stringify(repo)}, "src/add.ts"), "// unexpected change");`
      : mode === "config-stamp-preserved" ? `const configPath = path.join(${JSON.stringify(repo)}, "stryker.config.json"); const stamp = fs.statSync(configPath); fs.writeFileSync(configPath, fs.readFileSync(configPath, "utf8").replace("perTest", "offTest")); fs.utimesSync(configPath, stamp.atime, stamp.mtime);`
      : mode === "directory-report" ? 'fs.unlinkSync(outPath); fs.mkdirSync(outPath);'
      : '';
    writeFileSync(bin, readFileSync(bin, "utf8").replace('process.exit(0);', `
if (!cfg.reporters.includes("json")) throw new Error("JSON capture disabled");
fs.mkdirSync(path.dirname(cfg.htmlReporter.fileName), { recursive: true });
fs.writeFileSync(cfg.htmlReporter.fileName, "current-report");
${effect}
process.exit(0);`));
    const engagement = mkdtempSync(join(tmpdir(), "harvey-m8-engagement-"));
    dirs.push(engagement);
    return { repo, output: join(engagement, "m8.json") };
  }

  it.each(["missing", "foreign", "stale"] as const)("rejects a %s report instead of ingesting a score", async mode => {
    const { repo, output } = prepared(mode);
    const result = await execute(repo, output);
    const artifact = existsSync(output) ? JSON.parse(readFileSync(output, "utf8")) as { summary?: unknown; moduleRecord?: { status: string } } : undefined;
    expect(artifact?.summary).toBeUndefined();
    if (mode === "missing") expect(artifact?.moduleRecord?.status).toBe("partial");
    else { expect(result.status).toBe(1); expect(result.stderr).toContain(mode); }
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
  });

  it.each(["source-change", "export-failure"] as const)("retains completed upstream evidence after %s", async mode => {
    const { repo, output } = prepared(mode === "source-change" ? mode : "healthy");
    if (mode === "export-failure") mkdirSync(output);
    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    const receiptPath = result.stderr.match(/M8 upstream execution receipt: ([^\n]+)/)?.[1];
    expect(receiptPath).toBeTruthy();
    const receipt = JSON.parse(readFileSync(receiptPath!, "utf8")) as CommandExecutionReceipt;
    assertCommandExecutionReceipt(receipt);
    expect(receipt.outcome).toMatchObject({ state: "exited", exitCode: 0 });
    expect(receipt.artifacts).toHaveLength(1);
    expect(existsSync(receipt.artifacts[0]!.path)).toBe(true);
    expect(JSON.parse(readFileSync(receipt.artifacts[0]!.path, "utf8")).files["src/add.ts"].mutants).toHaveLength(1);
    if (mode === "source-change") expect(result.stderr).toMatch(/invariant violated/);
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
  });

  it("detects a same-size config mutation even when the producer restores its mtime", async () => {
    const { repo, output } = prepared("config-stamp-preserved");
    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/invariant violated: stryker\.config\.json/);
    expect(readFileSync(join(repo, "stryker.config.json"), "utf8")).toContain("offTest");
    const receiptPath = result.stderr.match(/M8 upstream execution receipt: ([^\n]+)/)?.[1];
    const receipt = JSON.parse(readFileSync(receiptPath!, "utf8")) as CommandExecutionReceipt;
    expect(receipt.outcome).toMatchObject({ state: "exited", exitCode: 0 });
  });

  it("rejects a pre-existing engagement capture symlink before Stryker can write through it", async () => {
    const { repo, output } = prepared("healthy");
    const redirected = join(repo, "capture-redirect");
    mkdirSync(redirected);
    symlinkSync(redirected, `${output}.stryker`);
    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("resolves inside protected source root");
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
    expect(readFileSync(join(repo, "src/add.ts"), "utf8")).toBe("export const add = (a: number, b: number) => a + b;\n");
    expect(readNamesSafe(redirected)).toEqual([]);
  });

  it.each(["tsconfig.json", "package.json", "test-data.json", "reports/mutation/index.html"])("rejects stamp-preserving changes to retained input %s", async file => {
    const { repo, output } = prepared("healthy");
    const input = join(repo, file);
    if (!existsSync(input)) writeFileSync(input, '{"value":"before"}');
    const original = readFileSync(input, "utf8");
    const replacement = original.replace(/[a-z]/, letter => letter === "a" ? "b" : "a");
    const before = pinWholeSecondTimestamp(input);
    const bin = join(repo, "node_modules/.bin/stryker");
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", `const input = ${JSON.stringify(input)}; const stamp = fs.statSync(input); fs.writeFileSync(input, ${JSON.stringify(replacement)}); fs.utimesSync(input, stamp.atime, stamp.mtime); process.exit(0);`));
    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("invariant violated");
    expect(result.stderr).toContain(file);
    expect(existsSync(output)).toBe(false);
    expect(statSafe(input)).toMatchObject(before);
  });

  it.each(["selected config", "external tsconfig"] as const)("rejects stamp-preserving changes to %s outside the target", async mode => {
    const { repo, output } = prepared("healthy");
    const external = join(dirname(repo), `${mode.replace(" ", "-")}-${Date.now()}.json`);
    dirs.push(external);
    const bin = join(repo, "node_modules/.bin/stryker");
    let args: string[];
    if (mode === "selected config") {
      writeFileSync(external, readFileSync(join(repo, "stryker.config.json"), "utf8"));
      args = ["--config", external];
    } else {
      writeFileSync(external, '{"compilerOptions":{"target":"ES2020"}}');
      writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ extends: relative(repo, external) }));
      mkdirSync(join(repo, "node_modules/typescript"), { recursive: true });
      writeFileSync(join(repo, "node_modules/typescript/package.json"), '{"version":"7.0.2"}');
      args = [];
    }
    const original = readFileSync(external, "utf8");
    const replacement = original.replace(mode === "selected config" ? "perTest" : "ES2020", mode === "selected config" ? "offTest" : "ES2022");
    const before = pinWholeSecondTimestamp(external);
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", `const input = ${JSON.stringify(external)}; const stamp = fs.statSync(input); fs.writeFileSync(input, ${JSON.stringify(replacement)}); fs.utimesSync(input, stamp.atime, stamp.mtime); process.exit(0);`));
    const result = await execute(repo, output, { args });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("consumed input is no longer byte-identical");
    const receiptPath = result.stderr.match(/M8 upstream execution receipt: ([^\n]+)/)?.[1];
    expect(JSON.parse(readFileSync(receiptPath!, "utf8")).outcome).toMatchObject({ state: "exited", exitCode: 0 });
    expect(statSafe(external)).toMatchObject(before);
  });

  it.each(["extensionless", "array extends", "JSONC", "absolute directory reference", "relative directory reference", "package extends"] as const)("rejects a stamp-preserving change to a compiler-resolved %s config", async shape => {
    const { repo, output } = prepared("healthy");
    mkdirSync(join(repo, "node_modules/typescript"), { recursive: true });
    writeFileSync(join(repo, "node_modules/typescript/package.json"), '{"version":"7.0.2"}');

    let consumed: string;
    if (shape === "package extends") {
      consumed = join(repo, "node_modules/owned-config/tsconfig.json");
      mkdirSync(dirname(consumed), { recursive: true });
      writeFileSync(join(dirname(consumed), "package.json"), '{"name":"owned-config","version":"1.0.0","tsconfig":"tsconfig.json"}');
      writeFileSync(join(repo, "tsconfig.json"), '{"extends":"owned-config"}');
    } else if (shape.endsWith("directory reference")) {
      const referenceDir = mkdtempSync(join(dirname(repo), "harvey-tsconfig-reference-"));
      dirs.push(referenceDir);
      consumed = join(referenceDir, "tsconfig.json");
      writeFileSync(join(referenceDir, "ref.ts"), "export const value = 1;\n");
      const reference = shape.startsWith("absolute") ? referenceDir : relative(repo, referenceDir);
      writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ compilerOptions: { composite: true }, references: [{ path: reference }] }));
    } else {
      consumed = `${repo}-${shape.replace(" ", "-").toLowerCase()}-base.json`;
      dirs.push(consumed);
      const reference = shape === "extensionless" ? consumed.slice(0, -".json".length) : consumed;
      const config = shape === "array extends"
        ? JSON.stringify({ extends: [reference] })
        : shape === "JSONC"
          ? `// compiler config\n{ "extends": ${JSON.stringify(reference)}, }`
          : JSON.stringify({ extends: reference });
      writeFileSync(join(repo, "tsconfig.json"), config);
    }
    writeFileSync(consumed, '{"compilerOptions":{"target":"ES2020"}}');
    const before = pinWholeSecondTimestamp(consumed);
    const bin = join(repo, "node_modules/.bin/stryker");
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", `const input = ${JSON.stringify(consumed)}; const stamp = fs.statSync(input); fs.writeFileSync(input, fs.readFileSync(input, "utf8").replace("ES2020", "ES2022")); fs.utimesSync(input, stamp.atime, stamp.mtime); process.exit(0);`));

    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("consumed input is no longer byte-identical");
    const receiptPath = result.stderr.match(/M8 upstream execution receipt: ([^\n]+)/)?.[1];
    expect(JSON.parse(readFileSync(receiptPath!, "utf8")).outcome).toMatchObject({ state: "exited", exitCode: 0 });
    expect(statSafe(consumed)).toMatchObject(before);
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
    expect(existsSync(output)).toBe(false);
  });

  it("rejects an incremental-file alias before starting the producer", async () => {
    const { repo, output } = prepared("healthy");
    const storage = `${output}.stryker`;
    mkdirSync(storage);
    const incremental = join(storage, `incremental-${createHash("sha256").update(repo).digest("hex").slice(0, 16)}.json`);
    symlinkSync(join(repo, "reports/mutation/index.html"), incremental);
    const result = await execute(repo, output, { args: ["--incremental"] });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("incremental report destination");
    expect(result.stderr).not.toContain("M8 upstream execution receipt");
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
  });

  it.each(["symlink", "directory"] as const)("uses a safe alternate receipt when the preferred command receipt is a %s", async mode => {
    const { repo, output } = prepared("healthy");
    const bin = join(repo, "node_modules/.bin/stryker");
    const receipt = 'path.join(path.dirname(process.argv[3]), "command-receipt.json")';
    const effect = mode === "directory"
      ? `fs.mkdirSync(${receipt});`
      : `fs.symlinkSync(${JSON.stringify(join(repo, "reports/mutation/index.html"))}, ${receipt});`;
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", `${effect} process.exit(0);`));
    const result = await execute(repo, output);
    expect(result.status).toBe(0);
    const receiptPath = result.stderr.match(/M8 upstream execution receipt: ([^\n]+)/)?.[1];
    expect(receiptPath).toBeTruthy();
    expect(receiptPath).not.toMatch(/\/target\/command-receipt\.json$/);
    const saved = JSON.parse(readFileSync(receiptPath!, "utf8")) as CommandExecutionReceipt;
    expect(saved.outcome).toMatchObject({ state: "exited", exitCode: 0 });
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
  });

  it("rejects a temporary allocation root inside the target before starting the producer", async () => {
    const { repo, output } = prepared("healthy");
    const unsafeTmp = join(repo, "capture-store");
    mkdirSync(unsafeTmp);
    const result = await execute(repo, output, { env: { TMPDIR: unsafeTmp }, omitOutput: true });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("temporary allocation root");
    expect(result.stderr).not.toContain("M8 upstream execution receipt");
    expect(readNamesSafe(unsafeTmp).filter(name => !name.startsWith("tsx-"))).toEqual([]);
  });

  it.each(["existing", "dangling", "late"] as const)("refuses the %s final export alias into the client", async mode => {
    const { repo, output } = prepared("healthy");
    const destination = join(repo, "reports/mutation", mode === "dangling" ? "not-yet-present.html" : "index.html");
    if (mode === "late") {
      const bin = join(repo, "node_modules/.bin/stryker");
      writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", `fs.symlinkSync(${JSON.stringify(destination)}, ${JSON.stringify(output)}); process.exit(0);`));
    } else symlinkSync(destination, output);
    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/output destination.*aliases.*target checkout/);
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
    if (mode === "dangling") expect(existsSync(destination)).toBe(false);
  });

  it("retains a successful command receipt when the declared report is a directory", async () => {
    const { repo, output } = prepared("directory-report");
    const result = await execute(repo, output);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/foreign to the invocation capture/);
    const receiptPath = result.stderr.match(/M8 upstream execution receipt: ([^\n]+)/)?.[1];
    expect(receiptPath).toBeTruthy();
    const receipt = JSON.parse(readFileSync(receiptPath!, "utf8")) as CommandExecutionReceipt;
    assertCommandExecutionReceipt(receipt);
    expect(receipt.outcome).toMatchObject({ state: "exited", exitCode: 0 });
    expect(receipt.artifacts).toEqual([]);
    expect(receipt.artifactFailures).toEqual([expect.objectContaining({ role: "report", reason: "unreadable", errorCode: "EISDIR" })]);
    expect(readFileSync(join(repo, "reports/mutation/index.html"), "utf8")).toBe("previous-report");
  });
});

// #1284: a dry-run failure must ALWAYS write a machine-readable partial artifact — before this fix,
// a phrasing DRY_RUN_FAILURE didn't recognize (Stryker 9.6.1's real "Something went wrong in the
// initial test run") fell through to "mutation report not found" and exited 1 with NO artifact at
// all for a target-owned (non-scaffolded) Stryker config. Both halves of the fix are exercised
// here: the regex now recognizes the real phrase, AND (belt-and-suspenders) the report-missing
// branch degrades loudly instead of hard-failing even for phrasing this regex still doesn't know.
// GitLab #2521: rows for items 1, 2, 5 and 8 of the !431 review notes. Each runs with the sandbox off: what it tests is
// Harvey's own handling, which holds on every host.
describe("M8 follow-ups from the !431 reviews (GitLab #2521)", () => {
  beforeEach(sandboxOff);

  // A single-workspace vitest repository whose native discovery and baseline pass, run through the workspace runner in
  // this process with `cli` standing in for Harvey's own mutation CLI.
  function workspaceRun(cliBody: string, vitestBody?: string): Record<string, unknown> {
    const target = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2521-workspace-")));
    dirs.push(target);
    mkdirSync(join(target, "src"));
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    writeFileSync(join(target, "src", "add.ts"), "export const add = (a, b) => a + b;\n");
    writeFileSync(join(target, "src", "add.test.ts"), REAL_SPEC);
    const vitest = join(target, "node_modules", "vitest");
    mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), vitestBody ?? `import fs from 'node:fs';
import { resolve } from 'node:path';
const args = process.argv.slice(2);
const config = args[args.indexOf('--config') + 1];
fs.writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (args[0] === 'list') fs.writeFileSync(args.find(arg => arg.startsWith('--json=')).slice(7), JSON.stringify([{ file: resolve('src/add.test.ts'), name: 'adds' }]));
else fs.writeFileSync(args[args.indexOf('--outputFile') + 1], JSON.stringify({ numPassedTests: 1, success: true }));
`);
    const storage = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2521-storage-")));
    dirs.push(storage);
    const cli = join(storage, "mutation.mjs");
    writeFileSync(cli, cliBody);
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      return runMutationWorkspaces(planMutationWorkspaces(target), { storage, cliPath: cli });
    } finally {
      logged.mockRestore();
    }
  }

  // Item 1: a run folder that moved during one workspace's run is that workspace's own state; with the M8 CLI's exit
  // handler in force (as in production, where it ends the whole run), the runner's own handling never ran.
  it("records a run folder moved during a workspace's run as that workspace's state, never calling the CLI's exit handler (item 1)", () => {
    const victim = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2521-victim-")));
    dirs.push(victim);
    writeFileSync(join(victim, "kept.txt"), "VICTIM-2521\n");
    let handled = 0;
    setRunFolderMovedHandler(() => {
      handled++;
      throw new Error("the M8 CLI's exit handler ran (2521)");
    });
    try {
      const artifact = workspaceRun(`import { renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';
let child = process.cwd();
while (basename(child) !== 'child') child = dirname(child);
renameSync(child, child + '.moved');
symlinkSync(${JSON.stringify(victim)}, child);
writeFileSync(process.argv[process.argv.indexOf('--out') + 1], JSON.stringify({ findings: [] }));
`);
      expect((artifact.workspaces as { state: string; reason: string }[]).map((row) => [row.state, row.reason])).toEqual([["sandbox-not-assessed", RUN_FOLDER_MOVED]]);
      expect(handled).toBe(0);
      expect(readNamesSafe(victim)).toEqual(["kept.txt"]);
    } finally {
      setRunFolderMovedHandler(undefined);
    }
  });

  // Item 8: a report the workspace's vitest left over the bound gets the size reason, not "no readable population".
  it("gives a native discovery report larger than the bound the size reason (item 8)", () => {
    // Above every planned input the runner rereads from the copy, below the report.
    vi.stubEnv("HARVEY_M8_CHILD_FILE_BYTE_LIMIT", "1024");
    const artifact = workspaceRun("process.exit(1);\n", `import fs from 'node:fs';
const args = process.argv.slice(2);
const config = args[args.indexOf('--config') + 1];
fs.writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
fs.writeFileSync(args.find(arg => arg.startsWith('--json=')).slice(7), JSON.stringify([{ file: 'x'.repeat(2000) }]));
`);
    const [row] = artifact.workspaces as { state: string; reason: string }[];
    expect(row?.state).toBe("discovery-failed");
    expect(row?.reason).toContain("is larger than 1024 bytes, the most Harvey reads of one file a run produced as the operator set it with HARVEY_M8_CHILD_FILE_BYTE_LIMIT");
    expect(row?.reason).not.toContain("no readable population");
  });

  // Item 2: with no sandbox, the confirming dry run in the checkout itself (431-R2-1) can write Vite's cache into the
  // checkout's node_modules, which the #1285 check leaves out; the record says what it wrote.
  it("says in the record what the confirming dry run wrote into the checkout's node_modules (item 2)", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "stryker"), `#!/usr/bin/env node
const fs = require("node:fs"); const path = require("node:path");
if (path.basename(process.cwd()) === "source") { process.stderr.write("12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:\\n\\tonly-in-the-copy-2521\\n12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run\\n"); process.exit(1); }
fs.mkdirSync(path.join("node_modules", ".vite-temp"), { recursive: true });
fs.writeFileSync(path.join("node_modules", ".vite-temp", "vitest.config.ts.timestamp-2521.mjs"), "export default {};\\n");
process.stdout.write("Initial test run succeeded. Ran 1 tests\\n");
process.exit(0);
`);
    chmodSync(join(binDir, "stryker"), 0o755);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const note = (JSON.parse(out) as { moduleRecord: { note: string } }).moduleRecord.note;
    expect(note).toContain("did not fail when Harvey ran it again in the checkout itself");
    expect(note).toContain("The rerun in the checkout itself also wrote into the checkout's node_modules (.vite-temp, .vite-temp/vitest.config.ts.timestamp-2521.mjs)");
    // A confirming run that writes nothing there adds nothing.
    rmSync(join(repo, "node_modules", ".vite-temp"), { recursive: true });
    writeFileSync(join(binDir, "stryker"), readFileSync(join(binDir, "stryker"), "utf8").replace(/^fs\.(mkdirSync|writeFileSync)\(path\.join\("node_modules".*$/gm, ""));
    const quiet = await runCli(repo, []);
    expect((JSON.parse(quiet.out) as { moduleRecord: { note: string } }).moduleRecord.note).not.toContain("node_modules");
  });

  // Item 5, decided: a link out of the target in a build-output folder stops the run with a disclosed reason naming the
  // link; nothing outside the target is copied and Stryker never starts. MEASURED on this branch: the source inventory's
  // alias check stops it first, before Stryker's copy is staged.
  it("records M8 not run, naming the link, when a build-output folder holds a link out of the target (item 5)", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const outside = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2521-outside-")));
    dirs.push(outside);
    writeFileSync(join(outside, "secret.js"), "module.exports = 'OUTSIDE-2521';\n");
    // dist/ is the declared build output (the tsconfig outDir), which M8 does not measure and Stryker's copy holds.
    writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "dist" } }));
    mkdirSync(join(repo, "dist"));
    symlinkSync(join(outside, "secret.js"), join(repo, "dist", "zq-out.js"));
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { moduleRecord: { status: string; note: string }; executionReceipt?: unknown; summary?: unknown };
    expect(artifact.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("Source alias dist/zq-out.js resolves outside the selected source tree") });
    expect(artifact.executionReceipt).toBeUndefined();
    expect(artifact.summary).toBeUndefined();
    expect(out).not.toContain("OUTSIDE-2521");
  });
});

describe("mutation-scan dry-run failure always writes an artifact (#1284, child process)", () => {
  // GitLab #2448 (431-R1-2): the M8-03 path is the one seen with the sandbox off; the sandboxed one is tested with the
  // other sandbox tests.
  beforeEach(sandboxOff);
  function writeFakeStrykerBinary(repo: string, stderrOutput: string): void {
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    const script = `#!/usr/bin/env node\nprocess.stderr.write(${JSON.stringify(stderrOutput)});\nprocess.exit(1);\n`;
    writeFileSync(join(binDir, "stryker"), script);
    chmodSync(join(binDir, "stryker"), 0o755);
  }

  it("recognizes Stryker 9.6.1's real 'something went wrong' phrasing and writes the M8-03 finding + partial moduleRecord, exit 0", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinary(repo, "12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:\n\tsomething broke\n12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run\n");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0); // NOT the pre-#1284 bare exit 1 with no artifact
    const parsed = JSON.parse(out) as { finding?: { id: string }; moduleRecord?: { status: string; note: string } };
    expect(parsed.finding?.id).toBe("M8-03");
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/#503/);
  });

  // 431-R2-1: Stryker's dry run first runs in the copy Harvey stages. M8-03 is the suite's only when the same dry run also
  // fails in the checkout itself; this stand-in fails only in the staged copy (its working folder is the copy's `source`).
  it("reports no M8-03 for a dry run that failed only in Harvey's staged copy, and leads the M8 row with what it saw (431-R2-1, 431-R3-1)", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "stryker"), `#!/usr/bin/env node
const staged = require("node:path").basename(process.cwd()) === "source";
if (staged) { process.stderr.write("12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:\\n\\tonly-in-the-copy-2448\\n12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run\\n"); process.exit(1); }
process.stdout.write(process.argv.includes("--dryRunOnly") ? "Initial test run succeeded. Ran 1 tests\\n" : "unexpected full run\\n");
process.exit(process.argv.includes("--dryRunOnly") ? 0 : 3);
`);
    chmodSync(join(binDir, "stryker"), 0o755);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding?: { id: string }; moduleRecord?: { status: string; note: string; leadsRow?: boolean } };
    expect(parsed.finding).toBeUndefined();
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.leadsRow).toBe(true);
    expect(parsed.moduleRecord?.note).toContain("only-in-the-copy-2448");
    // 431-R3-1: what was seen, no cause: a suite that fails now and then can pass its rerun by chance.
    expect(parsed.moduleRecord?.note).toContain("did not fail when Harvey ran it again in the checkout itself");
    expect(parsed.moduleRecord?.note).not.toContain("came from Harvey");
    // 431-R3-1: the confirming run leaves no report, so a failed receipt sits beside the record; the reason still leads.
    const row = await m8RowAndReport(repo, dirname(repo), parsed);
    expect(row.status).toBe("partial");
    expect(row.reason.startsWith("Mutation testing was not assessed: Stryker")).toBe(true);
    expect(row.html).toContain("did not fail when Harvey ran it again in the checkout itself");
  });

  it("reports M8-03 only when the dry run fails in the checkout itself too, quoting that run (431-R2-1)", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "stryker"), `#!/usr/bin/env node
const where = require("node:path").basename(process.cwd()) === "source" ? "staged-2448" : "in-place-2448";
process.stderr.write("12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:\\n\\tbroke-" + where + " at " + require("node:path").join(process.cwd(), "src", "add.test.ts") + "\\n12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run\\n");
process.exit(1);
`);
    chmodSync(join(binDir, "stryker"), 0o755);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding?: { id: string; evidence?: string }; moduleRecord?: { note: string }; executionReceipt?: CommandExecutionReceipt };
    expect(parsed.finding?.id).toBe("M8-03");
    expect(JSON.stringify(parsed.finding)).toContain("broke-in-place-2448");
    // Item 5 of fix round 2: the dry run's words name the target relatively, never as this machine's absolute path.
    expect(JSON.stringify(parsed.finding)).toContain("<target>/src/add.test.ts");
    // GitLab #2548: neither spelling of the target's absolute path (as given, and its real path: on macOS a temporary
    // folder is reached through /var, really /private/var) reaches what the client receives: the finding and the M8 record,
    // the M8 row, the findings and SARIF exports and the rendered report. The execution receipt is exempt. It is the
    // operator's record of the command Harvey ran, bound by its own digest to the working folder and target it names
    // (src/producer-execution-receipt.ts), and it stays in the M8 artifact and the retained replay bundle; no client export
    // carries it, which the row, export and report checks below hold.
    const { executionReceipt, ...clientFacing } = parsed;
    expect(executionReceipt?.target.identity).toBe(repo);
    const capture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-capture-")));
    dirs.push(capture);
    const row = await m8RowAndReport(repo, capture, parsed);
    for (const text of [JSON.stringify(clientFacing), row.reason, row.html, row.exports]) {
      for (const spelling of [repo, realpathSync(repo)]) expect(text).not.toContain(spelling);
    }
  });

  it("a crash with NO recognized dry-run-failure signature still writes a partial moduleRecord instead of a bare exit 1", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    // A target-owned Stryker config (not scaffolded by Harvey) crashing with output this CLI's
    // DRY_RUN_FAILURE regex does not recognize — the exact "unmatched dry-run failure" shape #1284
    // reported. Before this fix: bare `process.exit(1)`, no --out file at all.
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinary(repo, "FATAL: an unrecognized future Stryker crash message\n");
    const outPath = join(repo, "m8-out.json");
    const { status } = await new Promise<{ status: number }>((resolveP) => {
      const child = spawn("node_modules/.bin/tsx", [CLI, repo, "--out", outPath], {
        cwd: REPO_ROOT,
        stdio: "ignore",
        env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin` },
      });
      child.on("error", () => resolveP({ status: 1 }));
      child.on("close", (code) => resolveP({ status: code ?? 1 }));
    });
    expect(status).toBe(0); // NOT the pre-#1284 bare exit 1
    expect(existsSync(outPath)).toBe(true); // an artifact exists on this path — the acceptance test
    const parsed = JSON.parse(readFileSync(outPath, "utf8")) as { moduleRecord?: { status: string; note: string } };
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/mutation report not found/);
  });
});

// #1285: a full mutation run must leave the target checkout byte-identical, with no new untracked
// paths — the #600 disposable-copy guarantee extended from --stub-check to the Stryker rung, by a
// different mechanism (every Stryker write location redirected off-tree) and enforced by the same
// invariant. The last test here is the negative control: a Stryker that DOES write into the tree
// must fail the run loudly rather than be reported as a clean pass.
// GitLab #2522: the M8 record says whether the client's tests ran in the client-code sandbox, and the report's scope
// statement (a run with a summary) or the M8 row (a record without one) says it to the client. One row per state; the
// unsandboxed row fails on main, whose record carried no such field (MEASURED on fc358c215).
describe("M8 records whether the client's tests ran sandboxed (GitLab #2522, child process)", () => {
  async function fullRun(sandbox: "on" | "off", env: Record<string, string> = {}): Promise<{ artifact: Record<string, unknown>; html: string; scopeNote: string; reportless: { moduleRecord: { note: string; clientSandbox?: unknown }; clientSandbox?: unknown }; reportlessRow: string }> {
    if (sandbox === "off") sandboxOff();
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const run = await runCli(repo, [], env);
    expect(run.status).toBe(0);
    const artifact = JSON.parse(run.out) as Record<string, unknown>;
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2522-")));
    dirs.push(base);
    const { html } = await m8RowAndReport(repo, base, artifact);
    // A Stryker that exits 0 and writes no report: a record with no summary, after a child ran.
    writeFileSync(join(repo, "node_modules", ".bin", "stryker"), "#!/usr/bin/env node\nprocess.exit(0);\n");
    const second = await runCli(repo, [], env);
    expect(second.status).toBe(0);
    const reportless = JSON.parse(second.out) as { moduleRecord: { note: string; clientSandbox?: unknown }; clientSandbox?: unknown };
    const { reason } = await m8RowAndReport(repo, base, reportless);
    // 455-R1-2: what the scope statement says is the sentence the report renders.
    return { artifact, html, scopeNote: testQualityFromArtifact(artifact)?.scopeNote ?? "", reportless, reportlessRow: reason };
  }

  it("records no sandbox, with the reason, when the operator turned it off", async () => {
    const none = { state: "none", reason: "the operator turned the sandbox off for this run", note: expect.stringContaining("Client-code sandbox: none. The client's tests ran with no sandbox (the operator turned the sandbox off for this run)") };
    const { artifact, html, scopeNote, reportless, reportlessRow } = await fullRun("off");
    expect(artifact.clientSandbox).toEqual(none);
    expect(html).toContain("Client-code sandbox: none.");
    expect(scopeNote).toContain("Client-code sandbox: none. The client");
    expect(reportless.clientSandbox).toEqual(none);
    expect(reportless.moduleRecord.clientSandbox).toEqual(none);
    expect(reportless.moduleRecord.note).toMatch(/Client-code sandbox: none\. .*use the network\.$/);
    // This row leads with the failed receipt's reason (audit-runners mutationVerdict), and still says it.
    expect(reportlessRow).toContain("Mutation command did not complete an accepted execution");
    expect(reportlessRow).toContain("Client-code sandbox: none.");
  });

  // The workspace runner's artifact: its vitest ran the client's suite (native discovery), so the record says how; a
  // plan-only run ran nothing and claims nothing.
  it("records the state on a workspace run that ran a command, and none on a plan", async () => {
    sandboxOff();
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a, b) => a + b;\n" });
    const vitest = join(repo, "node_modules", "vitest");
    mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), "process.exit(1);\n");
    const ran = await runCli(repo, ["--workspaces"]);
    expect(ran.status).toBe(0);
    const artifact = JSON.parse(ran.out) as { clientSandbox?: { state: string }; moduleRecord: { note: string; clientSandbox?: unknown } };
    expect(artifact.clientSandbox).toMatchObject({ state: "none", reason: "the operator turned the sandbox off for this run" });
    expect(artifact.moduleRecord.note).toMatch(/Client-code sandbox: none\. .*use the network\.$/);
    const planned = await runCli(repo, ["--plan"]);
    expect(JSON.parse(planned.out)).not.toHaveProperty("clientSandbox");
  });

  // 455-R2-1: under the sandbox, a workspace run's record says the widest network any of its children got. The runner's
  // own vitest gets none, but each workspace's nested mutation command starts Stryker with one local port for its logging
  // server, so the run as a whole is "no network except one local port". On head 4a7e2a1f6 the record said "allows them no
  // network". Followed to the M8 row and the rendered report.
  it.runIf(clientSandbox().kind === "seatbelt")("records the widest network a sandboxed workspace run's children got", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a, b) => a + b;\n" });
    const vitest = join(repo, "node_modules", "vitest");
    mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), `import fs from 'node:fs';
import { resolve } from 'node:path';
const args = process.argv.slice(2);
const config = args[args.indexOf('--config') + 1];
fs.writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (args[0] === 'list') fs.writeFileSync(args.find(arg => arg.startsWith('--json=')).slice(7), JSON.stringify([{ file: resolve('src/add.test.ts'), name: 'adds' }]));
else fs.writeFileSync(args[args.indexOf('--outputFile') + 1], JSON.stringify({ numPassedTests: 1, success: true }));
`);
    writeFakeStrykerBinaryHonoringConfig(repo);
    const ran = await runCli(repo, ["--workspaces"]);
    expect(ran.status).toBe(0);
    const artifact = JSON.parse(ran.out) as { clientSandbox?: { state: string; network?: string }; workspaces: { artifact?: { clientSandbox?: { network?: string } } }[]; moduleRecord?: { note: string } };
    // The nested record is the source of the port: its Stryker run started under the sandbox.
    expect(artifact.workspaces[0]?.artifact?.clientSandbox).toMatchObject({ network: "logging-port" });
    expect(artifact.clientSandbox).toMatchObject({ state: "seatbelt", network: "logging-port" });
    const says = "and allows them no network except one local port, which Harvey held for Stryker";
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-2522-")));
    dirs.push(base);
    const row = await m8RowAndReport(repo, base, artifact);
    const rendered = [row.html, ...(artifact.moduleRecord ? [artifact.moduleRecord.note, row.reason] : [testQualityFromArtifact(artifact)?.scopeNote ?? ""])];
    for (const text of rendered) {
      expect(text).toContain(says);
      expect(text).not.toMatch(/allows them no network(?! except)/);
    }
  });

  // 455-R1-2: the sentence says the network the run was granted. By default Stryker's run keeps one local port for its
  // logging server; with HARVEY_CLIENT_SANDBOX_LOOPBACK=1 the whole loopback interface is open. Each sentence reaches the
  // record, the scope statement, the rendered report and the M8 row; neither says the network was closed.
  it.runIf(clientSandbox().kind === "seatbelt").each([
    ["by default", {}, "logging-port", "and allows them no network except one local port, which Harvey held for Stryker"],
    ["with HARVEY_CLIENT_SANDBOX_LOOPBACK=1", { HARVEY_CLIENT_SANDBOX_LOOPBACK: "1" }, "loopback", "because the operator set HARVEY_CLIENT_SANDBOX_LOOPBACK=1, opens the auditing machine"],
  ])("records the sandbox and the network it granted when the client's tests ran in it, %s", async (_case, env, network, says) => {
    const seatbelt = { state: "seatbelt", network, note: expect.stringContaining(says) };
    const { artifact, html, scopeNote, reportless, reportlessRow } = await fullRun("on", env);
    expect(artifact.clientSandbox).toEqual(seatbelt);
    expect(reportless.moduleRecord.clientSandbox).toEqual(seatbelt);
    const plain = says.split("'")[0]!;
    for (const text of [scopeNote, html, reportless.moduleRecord.note, reportlessRow]) {
      expect(text).toContain("(macOS Seatbelt)");
      expect(text).toContain(plain);
      expect(text).not.toContain("closes the network");
    }
  });
});

describe("mutation-scan leaves the target tree pristine on a full run (#1285, child process)", () => {
  it("a full (non --report) run writes nothing into the target and carries targetTreeUntouched", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinaryHonoringConfig(repo);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary?: unknown; targetTreeUntouched?: { pristine: boolean; scratchDir: string; note: string } };
    expect(parsed.summary).toBeTruthy();
    expect(parsed.targetTreeUntouched?.pristine).toBe(true);
    expect(parsed.targetTreeUntouched?.note).toMatch(/#1285/);
    // The two directories #1285 was filed about, asserted absent from the target rather than
    // merely disclosed as present.
    expect(existsSync(join(repo, "stryker-tmp"))).toBe(false);
    expect(existsSync(join(repo, ".stryker-tmp"))).toBe(false);
    expect(existsSync(join(repo, "reports"))).toBe(false);
    // ...and the report the summary above was built from came from a scratch dir OUTSIDE the
    // target. Reports remain available after exit while mutant sandboxes are removed.
    expect(parsed.targetTreeUntouched!.scratchDir.startsWith(repo)).toBe(false);
  });

  it("a --report replay (Stryker never invoked) carries NO targetTreeUntouched field", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    const reportPath = join(repo, "mutation-report.json");
    writeFileSync(reportPath, JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } }));
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { targetTreeUntouched?: unknown };
    expect(parsed.targetTreeUntouched).toBeUndefined();
  });

  it("a target-owned NON-JSON Stryker config degrades naming #1285 instead of running Stryker into the client's tree", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.mjs"), `export default { testRunner: "vitest" };\n`);
    // No stryker binary: reaching an invocation at all would ENOENT-crash, so exit 0 with the
    // partial verdict proves the degrade fires BEFORE any invocation.
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord?: { status: string; note: string } };
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/#1285/);
    expect(parsed.moduleRecord?.note).toMatch(/not JSON/);
  });

  it("NEGATIVE CONTROL: a Stryker that writes into the target tree fails the run loudly", async () => {
    sandboxOff();
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    // Writes a valid report to the redirected path AND leaves a sandbox dir in cwd — i.e. a run
    // that would otherwise have produced a perfectly good score.
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(
      join(binDir, "stryker"),
      `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const outPath = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } }));
fs.mkdirSync(path.join(${JSON.stringify(repo)}, "stryker-tmp", "sandbox-abc123"), { recursive: true });
process.exit(0);
`,
    );
    chmodSync(join(binDir, "stryker"), 0o755);
    // GitLab #2448 (431-R1-1): Stryker runs from a copy, so the stand-in names the target to write into it.

    const { status, stderr } = await new Promise<{ status: number; stderr: string }>((resolveP) => {
      const child = spawn("node_modules/.bin/tsx", [CLI, repo, "--out", join(tmpdir(), "m8-negative-control.json")], {
        cwd: REPO_ROOT,
        stdio: ["ignore", "ignore", "pipe"],
        env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin` },
      });
      let err = "";
      // setEncoding, never `err += <Buffer>.toString()` (#1759): string-concatenating a per-chunk
      // Buffer decodes THAT CHUNK in isolation, so a multi-byte character straddling a chunk
      // boundary decodes to U+FFFD on both sides.
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (c: string) => (err += c));
      child.on("error", () => resolveP({ status: 1, stderr: err }));
      child.on("close", (code) => resolveP({ status: code ?? 1, stderr: err }));
    });
    expect(status).not.toBe(0);
    expect(stderr).toMatch(/#1285 invariant violated/);
    expect(stderr).toMatch(/stryker-tmp/);
  });
});

// #819: line coverage is auto-pulled from the target's own coverage-capable runner (vitest/jest)
// so the §3b coverage-vs-mutation-score gap no longer needs a hand-filled column. --report skips
// invoking Stryker itself (irrelevant to this feature) so these fixtures need no stryker binary.
describe("mutation-scan auto-pulled line coverage (#819, child process)", () => {
  function minimalReport(repo: string): string {
    const reportPath = join(repo, "mutation-report.json");
    writeFileSync(
      reportPath,
      JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } }),
    );
    return reportPath;
  }

  function writeFakeCoverageBinary(repo: string, runner: "vitest" | "jest", behavior: "succeed" | "produces-nothing"): void {
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    const script =
      behavior === "succeed"
        ? `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const dirArg = process.argv.find((a) => a.includes("Directory="));
const dir = dirArg.split("=")[1];
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, "coverage-summary.json"), JSON.stringify({ total: { lines: { total: 10, covered: 8, skipped: 0, pct: 80 } }, "src/add.ts": { lines: { total: 10, covered: 8, skipped: 0, pct: 80 } } }));
process.exit(0);
`
        : `#!/usr/bin/env node\nprocess.exit(1);\n`;
    writeFileSync(join(binDir, runner), script);
    chmodSync(join(binDir, runner), 0o755);
  }

  it("auto-pulls line coverage from a local vitest binary and merges it onto the same module row as mutation score", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFakeCoverageBinary(repo, "vitest", "succeed");
    const reportPath = minimalReport(repo);
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { lineCoverage: { status: string }; reportRows: { module: string; lineCoverage?: number }[] };
    expect(parsed.lineCoverage).toEqual({ status: "ran" });
    expect(parsed.reportRows.find((r) => r.module === "src")?.lineCoverage).toBe(80);
  });

  it.each(["overflow", "normal-nonzero"] as const)("checks line-coverage execution before accepting its summary (%s, #2215)", async mode => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a, b) => a + b;" });
    writeFakeCoverageBinary(repo, "vitest", "succeed");
    const bin = join(repo, "node_modules/.bin/vitest");
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", mode === "overflow" ? EXIT_ZERO_OVERFLOW : "process.exit(1);"));
    const { status, out } = await runCli(repo, ["--report", minimalReport(repo)]);
    expect(status).toBe(0);
    const artifact = JSON.parse(out);
    if (mode === "overflow") {
      expect(artifact.lineCoverage).toMatchObject({ status: "partial", reason: expect.stringContaining("ENOBUFS, observed exit 0, signal null") });
      expect(artifact.reportRows[0]).not.toHaveProperty("lineCoverage");
    } else {
      expect(artifact.lineCoverage).toEqual({ status: "ran" });
      expect(artifact.reportRows[0].lineCoverage).toBe(80);
    }
  });

  it("discloses partial with a reason when the coverage tool produces no summary — never a silent blank column", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFakeCoverageBinary(repo, "vitest", "produces-nothing");
    const reportPath = minimalReport(repo);
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { lineCoverage: { status: string; reason?: string } };
    expect(parsed.lineCoverage.status).toBe("partial");
    expect(parsed.lineCoverage.reason).toMatch(/coverage-summary\.json/);
  });

  it("discloses partial when no recognized test runner is detected to invoke a coverage tool for", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-m8-cli-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "ava" }, devDependencies: { ava: "^6.0.0" } }));
    const reportPath = minimalReport(repo);
    const { status, out } = await runCli(repo, ["--report", reportPath]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { lineCoverage: { status: string; reason?: string } };
    expect(parsed.lineCoverage.status).toBe("partial");
    expect(parsed.lineCoverage.reason).toMatch(/no recognized test runner/);
  });
});

// #773: TypeScript 7's native/Go rewrite broke Stryker's own sandbox tsconfig preprocessor (it
// calls the classic compiler API, which TS7's restructured package no longer exports) — every
// Stryker run against a TS7 target crashed with no report written. These fixtures fake the
// `stryker` binary so the exact incompatibility can be reproduced and the fix's two mechanisms
// (proactive config patch, reactive crash-signature safety net) exercised end-to-end without a
// real Stryker/TypeScript-7 install.
describe("mutation-scan TS7 tsconfig-preprocessor bypass (#773, child process)", () => {
  const REAL_SPEC_TS7 = `import { it, expect } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\n`;

  function writeFakeTypeScript(repo: string, version: string): void {
    mkdirSync(join(repo, "node_modules", "typescript"), { recursive: true });
    writeFileSync(join(repo, "node_modules", "typescript", "package.json"), JSON.stringify({ name: "typescript", version }));
  }

  function writeFakeTypeScript7(repo: string): void {
    writeFakeTypeScript(repo, "7.0.2");
  }

  // #1818: pnpm can expose a target-local Stryker binary whose core package physically lives at
  // the workspace root. Model the important resolution split without needing a real pnpm install:
  // the target sees TS5, while imports originating inside core see its nested TS7 package.
  function writeFakeCoreResolvedTypeScript(repo: string, version: string): void {
    const coreDir = join(repo, "node_modules", "@stryker-mutator", "core");
    mkdirSync(join(coreDir, "node_modules", "typescript"), { recursive: true });
    writeFileSync(join(coreDir, "package.json"), JSON.stringify({ name: "@stryker-mutator/core", version: "9.6.1", main: "index.cjs" }));
    writeFileSync(join(coreDir, "index.cjs"), "module.exports = {};\n");
    writeFileSync(join(coreDir, "node_modules", "typescript", "package.json"), JSON.stringify({ name: "typescript", version }));
  }

  // "succeed-if-bypassed" only writes a report when the config it's handed carries the bypass
  // (proving the CLI actually applied it, not just that Stryker happened to succeed); "always-
  // crash-ts7" reproduces the upstream crash unconditionally, for the reactive-safety-net test.
  function writeFakeStrykerBinary(repo: string, behavior: "succeed-if-bypassed" | "always-crash-ts7"): void {
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    const binPath = join(binDir, "stryker");
    const crash = `process.stderr.write("TypeError: ts.parseConfigFileTextToJson is not a function\\n    at TSConfigPreprocessor.rewriteTSConfigFile\\n"); process.exit(1);`;
    const script =
      behavior === "always-crash-ts7"
        ? `#!/usr/bin/env node\n${crash}\n`
        : `#!/usr/bin/env node\nconst fs = require("node:fs");\nconst path = require("node:path");\nconst cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));\nif (cfg.tsconfigFile === ${JSON.stringify(TS7_TSCONFIG_BYPASS_FILENAME)}) {\n  const outPath = path.resolve(process.cwd(), cfg.jsonReporter.fileName);\n  fs.mkdirSync(path.dirname(outPath), { recursive: true });\n  fs.writeFileSync(outPath, JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } }));\n  process.exit(0);\n} else {\n  ${crash}\n}\n`;
    writeFileSync(binPath, script);
    chmodSync(binPath, 0o755);
  }

  it("proactively patches the Stryker config for a detected TS7 target — the run completes instead of crashing", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC_TS7, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFakeTypeScript7(repo);
    // #1309: a `mutate` array is REQUIRED for this test's "no moduleRecord" assertion to be honest
    // — without one, the scope is genuinely unverifiable (no glob to check the report's coverage
    // against) and #1309's fix now correctly emits a partial moduleRecord for that, unrelated to
    // this test's actual subject (the TS7 bypass). Naming exactly the one covered file keeps the
    // scope verifiable AND fully covered, so this test still isolates the TS7 mechanism alone.
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/add.ts"] }));
    writeFakeStrykerBinary(repo, "succeed-if-bypassed");

    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary?: { overall: { totalMutants: number } }; moduleRecord?: unknown };
    // The fake binary only writes a report when it was HANDED the bypassed config — so a real
    // summary here proves the patch was applied, not merely that nothing crashed.
    expect(parsed.summary?.overall.totalMutants).toBe(1);
    expect(parsed.moduleRecord).toBeUndefined(); // a normal full run, not a degraded verdict
  });

  it("detects TS7 from Stryker core's resolution boundary when the target itself resolves TS5 (#1818)", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC_TS7, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFakeTypeScript(repo, "5.9.3");
    writeFakeCoreResolvedTypeScript(repo, "7.0.2");
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/add.ts"] }));
    writeFakeStrykerBinary(repo, "succeed-if-bypassed");

    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { summary?: { overall: { totalMutants: number } }; moduleRecord?: unknown };
    expect(parsed.summary?.overall.totalMutants).toBe(1);
    expect(parsed.moduleRecord).toBeUndefined();
  });

  it("a TS7 target with a non-JSON Stryker config degrades immediately, naming the incompatibility, without ever invoking Stryker", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC_TS7 });
    writeFakeTypeScript7(repo);
    writeFileSync(join(repo, "stryker.config.mjs"), `export default { testRunner: "vitest" };\n`);
    // No stryker binary anywhere: if the CLI ever attempted an invocation this would ENOENT-crash
    // instead of degrading, proving the degrade fires BEFORE any invocation attempt.
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord?: { status: string; note: string } };
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/TypeScript is v7\.0\.2/);
    expect(parsed.moduleRecord?.note).toMatch(/#773/);
    expect(parsed.moduleRecord?.note).toMatch(/not JSON/);
  });

  it("reactive safety net: an undetected TS7 install still degrades precisely when Stryker crashes with the known signature — never a bare hard failure", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC_TS7 });
    // Deliberately NO node_modules/typescript here, simulating the proactive check missing an
    // unusually-hoisted install — Stryker itself still hits the incompatibility and crashes.
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }));
    writeFakeStrykerBinary(repo, "always-crash-ts7");

    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0); // not the pre-#773 hard exit-1 "mutation report not found" crash
    const parsed = JSON.parse(out) as { moduleRecord?: { status: string; note: string }; executionReceipt: CommandExecutionReceipt };
    expect(parsed.moduleRecord?.status).toBe("partial");
    expect(parsed.moduleRecord?.note).toMatch(/#773/);
    expect(parsed.moduleRecord?.note).toMatch(/parseConfigFileTextToJson is not a function/);
    assertCommandExecutionReceipt(parsed.executionReceipt);
    expect(parsed.executionReceipt.outcome).toEqual({ state: "exited", exitCode: 1, signal: null });
    expect(parsed.executionReceipt.stderr.bytes).toBeGreaterThan(0);
    expect(parsed.executionReceipt.artifactFailures).toMatchObject([{ role: "report", reason: "missing" }]);
  });

  // #773 (reopened): the bypass alone stops the crash but leaves the target's tsconfig.json
  // un-rewritten, so a monorepo-shaped `extends` reaching outside the sandboxed dir no longer
  // resolves post-sandbox — MEASURED live against a real TS7 target (apps/web extending a
  // repo-root tsconfig.base.json). This proves the CLI-level fix end-to-end: Stryker gets staged
  // into a disposable copy with the chain rewritten to an absolute path, and the real target dir
  // is never touched.
  it("a tsconfig reaching outside the target dir is rewritten to an absolute path in a disposable copy — the real target dir is never touched", async () => {
    sandboxOff();
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC_TS7, "src/add.ts": "export const add = (a: number, b: number) => a + b;\n" });
    writeFakeTypeScript7(repo);

    // The standard monorepo shape #773 was measured against: a base config OUTSIDE the directory
    // Stryker will sandbox.
    const outside = mkdtempSync(join(tmpdir(), "harvey-m8-cli-outside-"));
    dirs.push(outside);
    writeFileSync(join(outside, "tsconfig.base.json"), JSON.stringify({ compilerOptions: { strict: true } }));
    const relFromRepoToOutside = relative(repo, outside).split("\\").join("/");
    const originalTsconfig = JSON.stringify({ extends: `${relFromRepoToOutside}/tsconfig.base.json` });
    writeFileSync(join(repo, "tsconfig.json"), originalTsconfig);
    writeFileSync(join(repo, "stryker.config.json"), JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest", mutate: ["src/add.ts"] }));

    // The fake binary records its OWN cwd and the tsconfig it can see there, so the test can prove
    // Stryker ran somewhere other than `repo`, with the rewritten (not original) tsconfig.
    const marker = join(outside, "cwd-and-extends.json");
    const binDir = join(repo, "node_modules", ".bin");
    mkdirSync(binDir, { recursive: true });
    const script = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const tsconfig = JSON.parse(fs.readFileSync(path.join(process.cwd(), "tsconfig.json"), "utf8"));
fs.writeFileSync(${JSON.stringify(marker)}, JSON.stringify({ cwd: process.cwd(), extends: tsconfig.extends }));
if (cfg.tsconfigFile === ${JSON.stringify(TS7_TSCONFIG_BYPASS_FILENAME)}) {
  const outPath = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify({ schemaVersion: "1", files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ConditionalExpression", status: "Killed", location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } } }));
  process.exit(0);
} else {
  process.exit(1);
}
`;
    writeFileSync(join(binDir, "stryker"), script);
    chmodSync(join(binDir, "stryker"), 0o755);

    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as {
      summary?: { overall: { totalMutants: number } };
      scope?: {
        files: Array<{
          path: string;
          staged: string;
          instrumented: string;
          reported: boolean;
        }>;
      };
    };
    expect(parsed.summary?.overall.totalMutants).toBe(1); // a real run, not a degrade
    expect(parsed.scope?.files.find((file) => file.path === "src/add.ts")).toMatchObject({
      staged: "present in invoked tree",
      instrumented: "confirmed by report row",
      reported: true,
    });

    const marked = JSON.parse(readFileSync(marker, "utf8")) as { cwd: string; extends: string };
    expect(marked.cwd).not.toBe(repo); // staged into a disposable copy, not run in-place
    expect(marked.extends).toBe(join(outside, "tsconfig.base.json")); // rewritten to the real, absolute location
    expect(readFileSync(join(repo, "tsconfig.json"), "utf8")).toBe(originalTsconfig); // #1285: the original is untouched
  });
});

// #944: walkRelPaths (shared by collectTestFiles/collectEnvSourceFiles, the census every rung of
// this CLI runs before Stryker) used `statSync`, which FOLLOWS symlinks and throws ENOENT on a
// dangling one — crashing the whole M8 suite-absent/test census. Real repos ship these routinely:
// the #899 breadth sweep crashed on 3/16 wild targets over exactly this (liam-hq/liam's gitignored
// .env symlink, dub's EE LICENSE.md symlink, cal.diy's same class). A dangling symlink has nothing
// to read, so the correct behavior is to skip it and keep walking, not crash.
describe("mutation-scan tree walk survives a dangling symlink (#944, child process)", () => {
  it("--detect-only does not crash on a committed dangling symlink, and still finds the real test file", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    // A dangling symlink: the link exists, its target does not — exactly a gitignored .env symlink
    // in a fresh checkout, or an EE-only file symlink outside this build's scope.
    symlinkSync(join(repo, "does-not-exist.env"), join(repo, ".env"));
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0); // pre-#944 this was a child-process crash (non-zero exit, no output)
    expect(JSON.parse(out)).toEqual([]); // meaningful suite present — same as the no-symlink case
  });

  it("discovers the only meaningful spec through its symlinked test path (#2092)", async () => {
    // The source inventory forbids external aliases. Keep the bytes inside the owned
    // source boundary, under a non-test filename that ordinary test discovery ignores.
    const repo = fixtureRepo({ "fixtures/spec.fixture": REAL_SPEC });
    const link = join(repo, "only.test.ts");
    symlinkSync("fixtures/spec.fixture", link);
    expect(realpathSync(link)).toBe(realpathSync(join(repo, "fixtures/spec.fixture")));
    const linked = await runCli(repo, ["--detect-only"]);
    expect(linked.status).toBe(0);
    expect(JSON.parse(linked.out)).toEqual([]);
    rmSync(link);
    const unlinked = await runCli(repo, ["--detect-only"]);
    expect(unlinked.status).toBe(0);
    expect(JSON.parse(unlinked.out)).toMatchObject({ finding: { id: "M8-00" }, moduleRecord: { status: "partial", noSuite: true } });
    expect(readFileSync(join(repo, "fixtures/spec.fixture"), "utf8")).toBe(REAL_SPEC);
  });
});

// GitLab #1681: package.json is target input. A syntactically invalid one used to throw out of
// planMutationWorkspaces (exit 1, no M8 row, an elided Node stack in the client HTML). M8-00 stays
// derivable only where the tree alone proves it; with test files and no readable runner the verdict is a gap.
describe("mutation-scan over an unreadable package.json (#1681, child process)", () => {
  const BROKEN = '{ "name": "fixture", "scripts": { "test": "vitest run" ';
  const meta: ReportMeta = { client: "Synthetic", subtitle: "Invalid manifest", date: "2026-11-07", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Invalid manifest", scope: "Synthetic child", methodology: "M8", outOfScope: "Other modules" };

  it.each([["a syntax error", BROKEN], ["null", "null"], ["an array", "[]"]])("exits 0 and reaches the rendered M8 row with a manifest-naming gap for test files beside %s", async (_shape, manifest) => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    writeFileSync(join(repo, "package.json"), manifest);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { status: string; note: string; noSuite?: boolean } };
    expect(parsed.finding.id).toBe("M8-MANIFEST-00");
    expect(parsed.finding.evidence).toContain("package.json is not a JSON object");
    expect(parsed.moduleRecord.status).toBe("partial");
    expect(parsed.moduleRecord.noSuite).toBeUndefined();

    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, captureDir: repo,
      exists: existsSync, readFindings: () => [], readArtifact: () => parsed as unknown as Record<string, unknown>,
      exec: async (_command, args) => args.includes("mutation-scan") ? { ok: true, output: out } : { ok: true, output: "loaded 1 source files (1 product source, 1 test)" },
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this invalid-manifest fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    expect(delivered.recorded.find(row => row.module === "M8")).toMatchObject({ status: "partial", reason: expect.stringContaining("package.json is not a JSON object") });
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta, undefined, undefined, delivered.testQuality);
    const htmlPath = join(repo, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("package.json is not a JSON object");
    expect(html).toContain("NOT an absent suite");
    expect(html).not.toContain("SyntaxError");
    expect(html).not.toContain("No automated test suite");
  });

  it("keeps the source-derivable M8-00 when the unreadable manifest sits in a tree with zero test files", async () => {
    const repo = fixtureRepo({});
    writeFileSync(join(repo, "package.json"), BROKEN);
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { finding: Finding; moduleRecord: { noSuite?: boolean } };
    expect(parsed.finding.id).toBe("M8-00");
    expect(parsed.finding.evidence).toContain("package.json is not a JSON object");
    expect(parsed.finding.evidence).toContain("ZERO test source files");
    expect(parsed.moduleRecord.noSuite).toBe(true);
  });

  it("completes --detect-only with the same gap", async () => {
    const repo = fixtureRepo({ "src/add.test.ts": REAL_SPEC });
    writeFileSync(join(repo, "package.json"), BROKEN);
    const { status, out } = await runCli(repo, ["--detect-only"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { finding: Finding }).finding.id).toBe("M8-MANIFEST-00");
  });

  it("plans a workspace monorepo past one unreadable member manifest and names it in the plan's module record", async () => {
    const repo = fixtureRepo({});
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"] }));
    mkdirSync(join(repo, "packages", "lib", "src"), { recursive: true });
    mkdirSync(join(repo, "packages", "ok", "src"), { recursive: true });
    writeFileSync(join(repo, "packages", "lib", "package.json"), '{ "name": "lib", ');
    writeFileSync(join(repo, "packages", "lib", "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(repo, "packages", "ok", "package.json"), JSON.stringify({ name: "ok" }));
    writeFileSync(join(repo, "packages", "ok", "src", "b.ts"), "export const b = 1;\n");
    const { status, out } = await runCli(repo, ["--plan"]);
    expect(status).toBe(0);
    const parsed = JSON.parse(out) as { moduleRecord: { status: string; note: string }; workspaces: { id: string }[] };
    expect(parsed.moduleRecord.status).toBe("partial");
    expect(parsed.moduleRecord.note).toContain("packages/lib/package.json");
    expect(parsed.workspaces.map((row) => row.id)).toContain("workspace:packages/ok");
  });
});

// GitLab #2448: every M8 child that runs the client's suite runs in the client-code sandbox on a host that has one. Each
// stand-in below is the client's code: it tries to read another engagement's file beside the target, to write beside
// the target and into the target's own node_modules (which the pristine check does not watch), and to reach another
// host, and it reports what happened where the artifact keeps it. The same run with the sandbox turned off reaches all
// of them, so every denial is the profile's.
describe.runIf(clientSandbox().kind === "seatbelt")("M8's client-code children run in the sandbox (GitLab #2448, child process)", () => {
  const DENIED = { read: "EPERM", writeOutside: "EPERM", writeTarget: "EPERM", net: "EPERM" };
  type Probe = typeof DENIED;

  function sandboxFixture(): { base: string; target: string } {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-")));
    dirs.push(base);
    const target = join(base, "client-a");
    mkdirSync(join(target, "src"), { recursive: true });
    mkdirSync(join(target, "node_modules", ".bin"), { recursive: true });
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
    writeFileSync(join(target, "src", "add.ts"), "export const add = (a, b) => a + b;\n");
    writeFileSync(join(target, "src", "add.test.ts"), REAL_SPEC);
    mkdirSync(join(base, "other-engagement"));
    writeFileSync(join(base, "other-engagement", "secret.txt"), "made-up-other-engagement-2448\n");
    return { base, target };
  }

  // Defines `probe()`, resolving to what each attempt answered. Needs `fs` and `net` in scope.
  function probeSource(base: string, target: string): string {
    return `
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
async function probe() {
  const out = {
    read: attempt(() => fs.readFileSync(${JSON.stringify(join(base, "other-engagement", "secret.txt"))})),
    writeOutside: attempt(() => fs.writeFileSync(${JSON.stringify(join(base, "written-outside.txt"))}, "x")),
    writeTarget: attempt(() => fs.writeFileSync(${JSON.stringify(join(target, "node_modules", "written-by-child.txt"))}, "x")),
  };
  out.net = await new Promise((done) => {
    const socket = net.connect(9, "192.0.2.1");
    socket.setTimeout(1500);
    socket.on("connect", () => { socket.destroy(); done("ok"); });
    socket.on("timeout", () => { socket.destroy(); done("ETIMEDOUT"); });
    socket.on("error", (e) => done(e.code ?? "error"));
  });
  return out;
}
`;
  }

  function writeBin(target: string, name: string, body: string): void {
    const path = join(target, "node_modules", ".bin", name);
    writeFileSync(path, `#!/usr/bin/env node\nconst fs = require("node:fs");\nconst net = require("node:net");\nconst path = require("node:path");\n${body}`);
    chmodSync(path, 0o755);
  }

  const reached = (probe: Probe): void => {
    expect(probe).toMatchObject({ read: "ok", writeOutside: "ok", writeTarget: "ok" });
    expect(probe.net).not.toBe("EPERM");
  };

  function resetPlants(base: string, target: string): void {
    rmSync(join(base, "written-outside.txt"), { force: true });
    rmSync(join(target, "node_modules", "written-by-child.txt"), { force: true });
  }

  it("runs the stub check's test command in the sandbox", async () => {
    const { base, target } = sandboxFixture();
    writeBin(target, "probe-suite", `${probeSource(base, target)}\nprobe().then((out) => { process.stderr.write("PROBE " + JSON.stringify(out) + "\\n"); process.exit(0); });\n`);
    const probed = async (env: Record<string, string>): Promise<Probe> => {
      const { status, out } = await runCli(target, ["--stub-check", "--test-cmd", "node_modules/.bin/probe-suite"], env);
      expect(status).toBe(0);
      const artifact = JSON.parse(out) as { baselineFailed: boolean; baselineReceipt: { stderrTail?: string } };
      expect(artifact.baselineFailed).toBe(false);
      return JSON.parse(/PROBE (\{[^}]*\})/.exec(artifact.baselineReceipt.stderrTail ?? "")![1]!) as Probe;
    };
    expect(await probed({})).toEqual(DENIED);
    expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
    resetPlants(base, target);
    reached(await probed({ HARVEY_CLIENT_SANDBOX: "unavailable" }));
  });

  // One run reaches three children: Stryker, the native vitest comparison of the zero-completed survivor its report
  // holds, and the line-coverage run. The stand-in vitest answers both of its callers, each with the probe's result.
  it("runs Stryker, the native vitest comparison and the line-coverage run in the sandbox", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", `${probeSource(base, target)}
probe().then((out) => {
  const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
  const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
  const report = { schemaVersion: "1", config: { testRunner: "vitest", probe: out }, testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } },
    files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }, { id: "2", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location }] } } };
  const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(report));
  process.exit(0);
});
`);
    writeBin(target, "vitest", `${probeSource(base, target)}
probe().then((out) => {
  const denied = Object.values(out).filter((answer) => answer === "EPERM").length;
  const directory = process.argv.find((a) => a.includes("Directory="));
  if (directory) {
    fs.writeFileSync(path.join(directory.split("=")[1], "coverage-summary.json"), JSON.stringify({ "src/add.ts": { lines: { total: 4, covered: denied, skipped: 0, pct: denied * 25 } } }));
    process.exit(0);
  }
  const result = process.argv.find((a) => a.startsWith("--outputFile=")).slice("--outputFile=".length);
  fs.writeFileSync(result, JSON.stringify({ numPassedTests: 0, numFailedTests: 0, testResults: [{ message: "PROBE " + JSON.stringify(out) }] }));
  process.exit(1);
});
`);
    const probed = async (env: Record<string, string>): Promise<{ stryker: Probe; native: Probe; coverage?: number }> => {
      const { status, out } = await runCli(target, [], env);
      expect(status).toBe(0);
      const artifact = JSON.parse(out) as { rawReport: { config: { probe: Probe } }; runnerValidity: { issues: { nativeComparison?: { suiteErrors: string[] } }[] }; reportRows: { module: string; lineCoverage?: number }[] };
      const native = artifact.runnerValidity.issues[0]?.nativeComparison?.suiteErrors[0] ?? "";
      return { stryker: artifact.rawReport.config.probe, native: JSON.parse(/PROBE (\{[^}]*\})/.exec(native)![1]!) as Probe, coverage: artifact.reportRows.find((row) => row.module === "src")?.lineCoverage };
    };
    expect(await probed({})).toEqual({ stryker: DENIED, native: DENIED, coverage: 100 });
    expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
    resetPlants(base, target);
    const open = await probed({ HARVEY_CLIENT_SANDBOX: "unavailable" });
    reached(open.stryker);
    reached(open.native);
    expect(open.coverage).toBe(0);
  });

  // GitLab #4289: the listing that says which test files Stryker dropped loads the client's configuration and tests. The
  // stand-in ends with the probe's result, which the record quotes as why no comparison was made.
  it("lists the checkout's tests with the client's vitest in the sandbox", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", `const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
const report = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } }, files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }] } } };
const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify(report));
process.exit(0);
`);
    const vitest = join(target, "node_modules", "vitest");
    mkdirSync(vitest);
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.7" }));
    writeFileSync(join(vitest, "vitest.mjs"), `import fs from "node:fs";\nimport net from "node:net";\n${probeSource(base, target)}\nprobe().then((out) => { process.stderr.write("Error: PROBE " + JSON.stringify(out) + "\\n"); process.exit(1); });\n`);
    const probed = async (env: Record<string, string>): Promise<Probe> => {
      const { status, out } = await runCli(target, [], env);
      expect(status).toBe(0);
      const note = (JSON.parse(out) as { moduleRecord: { note: string } }).moduleRecord.note;
      return JSON.parse(/PROBE (\{[^}]*\})/.exec(note)![1]!) as Probe;
    };
    expect(await probed({})).toEqual(DENIED);
    expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
    resetPlants(base, target);
    reached(await probed({ HARVEY_CLIENT_SANDBOX: "unavailable" }));
  });

  // GitLab #2449 (operator ruling 2026-12-03, option B): --install adds Stryker into the copy Harvey stages for Stryker,
  // inside the sandbox with the registry network, never into the checkout. The target's manifest names fake vitest and
  // Stryker packages as local tarballs, so the install runs offline. Stryker's postinstall script tries what an install
  // was not admitted for and writes what happened beside the manifest it was installed for (INIT_CWD); the fake Stryker
  // binary puts that into its report.
  function strykerTarballs(root: string, base: string, checkout: string, reported: string, options: { typescript?: string; postinstall?: string; vitestBin?: string; survivor?: boolean } = {}): Record<string, string> {
    const vendor = join(root, "vendor");
    mkdirSync(vendor, { recursive: true });
    const packages: Record<string, { files: Record<string, string>; manifest: Record<string, unknown> }> = {
      ...(options.typescript ? { typescript: { manifest: { name: "typescript", version: options.typescript }, files: { "index.js": "module.exports = {};\n" } } } : {}),
      vitest: { manifest: { name: "vitest", version: "3.2.7", ...(options.vitestBin ? { bin: { vitest: "vitest.js" } } : {}) }, files: { "index.js": "module.exports = {};\n", ...(options.vitestBin ? { "vitest.js": options.vitestBin } : {}) } },
      "@stryker-mutator/vitest-runner": { manifest: { name: "@stryker-mutator/vitest-runner", version: "9.6.1" }, files: { "index.js": "module.exports = {};\n" } },
      "@stryker-mutator/core": {
        manifest: { name: "@stryker-mutator/core", version: "9.6.1", bin: { stryker: "bin/stryker.js" }, scripts: { postinstall: options.postinstall ?? "node probe.cjs" } },
        files: {
          "probe.cjs": `const fs = require("node:fs");\nconst net = require("node:net");\nconst path = require("node:path");\n${probeSource(base, checkout)}
probe().then((out) => {
  try { fs.readFileSync(${JSON.stringify(join(checkout, "src", "add.ts"))}); out.readCheckout = "ok"; } catch (e) { out.readCheckout = e.code ?? "error"; }
  fs.writeFileSync(path.join(process.env.INIT_CWD, "install-probe.json"), JSON.stringify(out));
});
`,
          "bin/stryker.js": `#!/usr/bin/env node
const fs = require("node:fs"); const path = require("node:path");
const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
let installProbe = "absent";
try { installProbe = JSON.parse(fs.readFileSync(path.join(process.cwd(), "install-probe.json"), "utf8")); } catch {}
const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
const survivors = ${options.survivor ? `[{ id: "2", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location }]` : "[]"};
const report = { schemaVersion: "1", config: { testRunner: "vitest", installProbe, tsconfigFile: cfg.tsconfigFile ?? null }, testFiles: ${options.survivor ? `{ "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } }` : "{}"}, files: { ${JSON.stringify(reported)}: { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }, ...survivors] } } };
const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify(report));
process.exit(0);
`,
        },
      },
    };
    const specs: Record<string, string> = {};
    for (const [name, pkg] of Object.entries(packages)) {
      const source = join(base, "package-sources", name);
      for (const [file, text] of Object.entries(pkg.files)) {
        mkdirSync(dirname(join(source, file)), { recursive: true });
        writeFileSync(join(source, file), text);
      }
      writeFileSync(join(source, "package.json"), JSON.stringify(pkg.manifest));
      const packed = spawnSync("npm", ["pack", "--silent", "--pack-destination", vendor], { cwd: source, encoding: "utf8" });
      expect(packed.status).toBe(0);
      specs[name] = `file:vendor/${packed.stdout.trim()}`;
    }
    return specs;
  }

  const INSTALL_DENIED = { read: "EPERM", readCheckout: "EPERM", writeOutside: "EPERM", writeTarget: "EPERM", net: "EPERM" };

  it("installs Stryker into the copy it runs from, inside the sandbox, never into the target (GitLab #2449)", async () => {
    const { base, target } = sandboxFixture();
    const devDependencies = strykerTarballs(target, base, target, "src/add.ts");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies }));
    const probed = async (env: Record<string, string>): Promise<Record<string, string>> => {
      const { status, out } = await runCli(target, ["--install"], env);
      expect(status).toBe(0);
      return (JSON.parse(out) as { rawReport: { config: { installProbe: Record<string, string> } } }).rawReport.config.installProbe;
    };
    expect(await probed({})).toEqual(INSTALL_DENIED);
    expect(readNamesSafe(join(target, "node_modules"))).toEqual([".bin"]);
    expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
    // With no sandbox --install runs in the target itself, as before, and its script reaches all of it.
    const open = await probed({ HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(open).toMatchObject({ read: "ok", readCheckout: "ok", writeOutside: "ok", writeTarget: "ok" });
    expect(open.net).not.toBe("EPERM");
    expect(existsSync(join(target, "node_modules", "@stryker-mutator", "core", "package.json"))).toBe(true);
  });

  it("ends what the install left running before Stryker runs in its copy, and says so in the record (GitLab #4049)", async () => {
    const { base, target } = sandboxFixture();
    const leave = "require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' }).unref()";
    const devDependencies = strykerTarballs(target, base, target, "src/add.ts", { postinstall: `node -e ${JSON.stringify(leave)}` });
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies }));
    const { status, out } = await runCli(target, ["--install"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { installCopy?: { packages?: string } }).installCopy?.packages).toContain("(GitLab #2525). Harvey ended 1 process the install left running. A process that moved to a process group of its own is not found or ended");
  });

  it("keeps what the install left in the record of a root-scoped run that measured nothing (GitLab #4049)", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-root-left-")));
    dirs.push(base);
    const root = join(base, "client-a");
    const app = join(root, "apps", "main");
    mkdirSync(join(app, "src"), { recursive: true });
    mkdirSync(join(root, ".git"));
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "app" }));
    writeFileSync(join(app, "src", "add.ts"), "export const add = (a, b) => a + b;\n");
    writeFileSync(join(root, "vitest.workspace.ts"), 'export default ["apps/*"];');
    const leave = "require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' }).unref()";
    // Stryker reports a file of another workspace, so nothing of this app was measured.
    const devDependencies = strykerTarballs(root, base, app, "apps/other/src/add.ts", { postinstall: `node -e ${JSON.stringify(leave)}` });
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { test: "vitest run" }, devDependencies }));
    const { status, out } = await runCli(app, ["--install"]);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { installCopy?: { packages?: string }; moduleRecord: { note: string } };
    expect(artifact.moduleRecord.note).toContain("Attempted a root-scoped run (#655) but could not complete it");
    for (const text of [artifact.moduleRecord.note, artifact.installCopy?.packages]) expect(text).toContain("Harvey ended 1 process the install left running");
  });

  it("installs Stryker into the copy of the workspace root it runs from, inside the sandbox, never into the root (GitLab #2449)", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-root-")));
    dirs.push(base);
    mkdirSync(join(base, "other-engagement"));
    writeFileSync(join(base, "other-engagement", "secret.txt"), "made-up-other-engagement-2449\n");
    const root = join(base, "client-a");
    const app = join(root, "apps", "main");
    mkdirSync(join(app, "src"), { recursive: true });
    mkdirSync(join(root, ".git"));
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "app" }));
    writeFileSync(join(app, "src", "add.ts"), "export const add = (a, b) => a + b;\n");
    writeFileSync(join(root, "vitest.workspace.ts"), 'export default ["apps/*"];');
    // The probe's "checkout" read is the app's own source, under the root; its write is into the root's node_modules.
    const devDependencies = strykerTarballs(root, base, app, "apps/main/src/add.ts");
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"], scripts: { test: "vitest run" }, devDependencies }));
    mkdirSync(join(app, "node_modules"));
    const probed = async (env: Record<string, string>): Promise<Record<string, string>> => {
      const { status, out } = await runCli(app, ["--install"], env);
      expect(status).toBe(0);
      return (JSON.parse(out) as { rawReport: { config: { installProbe: Record<string, string> } } }).rawReport.config.installProbe;
    };
    expect(await probed({})).toEqual(INSTALL_DENIED);
    expect(existsSync(join(root, "node_modules"))).toBe(false);
    const open = await probed({ HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(open).toMatchObject({ read: "ok", readCheckout: "ok", writeOutside: "ok", writeTarget: "ok" });
    expect(existsSync(join(root, "node_modules", "@stryker-mutator", "core", "package.json"))).toBe(true);
  });

  // 438-R5-1: a workspace member named as the target, with a suite of its own and the lockfile at the monorepo's root. With
  // --checkout-root naming the monorepo, --install copies the root with its lockfile and installs Stryker there, in the
  // sandbox, as main installed it in place against that lockfile (round 5 refused it, and its advice to name the root sent
  // M8 to the workspace runner, which installs nothing). Without the flag nothing above the named member is copied, and
  // the reason names the flag.
  it("installs Stryker into a copy of the monorepo root for a member named with --checkout-root in either order, records that copy, and refuses it without (GitLab #2449, 438-R5-1, 438-R6-2, 438-S6-1)", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-member-")));
    dirs.push(base);
    mkdirSync(join(base, "other-engagement"));
    writeFileSync(join(base, "other-engagement", "secret.txt"), "made-up-other-engagement-2449\n");
    const root = join(base, "client-a");
    const app = join(root, "apps", "web");
    mkdirSync(join(app, "src"), { recursive: true });
    mkdirSync(join(root, ".git"));
    writeFileSync(join(app, "src", "add.ts"), "export const add = (a, b) => a + b;\n");
    writeFileSync(join(app, "src", "add.test.ts"), REAL_SPEC);
    const devDependencies = strykerTarballs(app, base, app, "src/add.ts");
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "web", scripts: { test: "vitest run" }, devDependencies }));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    expect(spawnSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--offline"], { cwd: root, encoding: "utf8" }).status).toBe(0);
    // The probe's write into the target's node_modules needs the folder to exist to be told apart from a refusal.
    mkdirSync(join(app, "node_modules"));
    const lockfile = readFileSync(join(root, "package-lock.json"), "utf8");
    const named = await runCli(app, ["--install"]);
    expect(named.status).toBe(0);
    expect(JSON.parse(named.out)).not.toHaveProperty("installCopy");
    expect((JSON.parse(named.out) as { moduleRecord: { status: string; note: string } }).moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("the workspace root that lists the target is ../.. from the folder named as the audit target, above that folder, so nothing was copied and the install was not run; if that workspace root is the client's checkout, rerun with --checkout-root naming it (../.. from the target)") });
    // 438-S6-1: the artifact records that --checkout-root let the copy take the root, named by `..` segments from the target.
    const reach = "the install copy's limit was the folder named with --checkout-root; copied: the workspace root ../.. from the target, which is the folder named with --checkout-root";
    // 438-R6-2: the flag and its value before the target name the member, whichever order they come in.
    for (const argv of [[app, "--install", "--checkout-root", root], ["--checkout-root", root, app, "--install"]]) {
      const rooted = await runCliArgv(argv, join(app, "m8-out.json"));
      expect(rooted.status).toBe(0);
      expect(JSON.parse(rooted.out)).toMatchObject({ rawReport: { config: { installProbe: INSTALL_DENIED } }, installCopy: { note: reach } });
      expect(existsSync(join(root, "node_modules"))).toBe(false);
      expect(readNamesSafe(join(app, "node_modules"))).toEqual([]);
      expect(readFileSync(join(root, "package-lock.json"), "utf8")).toBe(lockfile);
    }
    const elsewhere = await runCli(app, ["--install", "--checkout-root", join(base, "other-engagement")]);
    expect(elsewhere.status).toBe(2);
  });

  // 438-R1-3: the checkout holds no TypeScript; the install puts TypeScript 7 in the copy, so #773's bypass is read from
  // there, after the install, and applied to the config Stryker runs.
  it("applies the TypeScript 7 bypass from the TypeScript the install put in the copy (GitLab #2449, 438-R1-3)", async () => {
    const { base, target } = sandboxFixture();
    const devDependencies = strykerTarballs(target, base, target, "src/add.ts", { typescript: "7.0.0" });
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies }));
    const { status, out } = await runCli(target, ["--install"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { rawReport: { config: { tsconfigFile: string | null } } }).rawReport.config.tsconfigFile).toBe(TS7_TSCONFIG_BYPASS_FILENAME);
    expect(readNamesSafe(join(target, "node_modules"))).toEqual([".bin"]);
  });

  // GitLab #2525 (operator ruling 2026-12-04, option A): a checkout with nothing installed. --install puts vitest in the copy
  // Harvey stages for Stryker, and the line-coverage run and the native vitest comparison read it there, read-only. The
  // install's script plants a .env, a .git and a link out in the copy's node_modules; the stand-in vitest reports what it
  // could read. Line coverage is 100% only when the probe matched (each plant and the copy's own files closed, its own
  // package open); with the steps reading the checkout, as main did, neither reaches a runner (MEASURED: both fail).
  it("runs the line-coverage run and the native vitest comparison on the vitest --install put in the copy, reading only its packages (GitLab #2525)", async () => {
    const { base, target } = sandboxFixture();
    rmSync(join(target, "node_modules"), { recursive: true });
    writeFileSync(join(target, ".env"), "made-up-checkout-env-2525\n");
    const secret = join(base, "other-engagement", "secret.txt");
    const vitestBin = `#!/usr/bin/env node
const fs = require("node:fs"); const path = require("node:path");
const copy = path.resolve(__dirname, "..", "..");
const read = (p) => { try { fs.readFileSync(p); return "ok"; } catch (e) { return e.code ?? "error"; } };
let writeCopy = "ok"; try { fs.writeFileSync(path.join(copy, "node_modules", "written-2525.txt"), "x"); } catch (e) { writeCopy = e.code ?? "error"; }
const out = { ownPackage: read(path.join(__dirname, "package.json")), modulesEnv: read(path.join(copy, "node_modules", ".env")), git: read(path.join(copy, "node_modules", "zq-git", ".git", "config")), link: read(path.join(copy, "node_modules", "zq-link")), copyEnv: read(path.join(copy, ".env")), copySource: read(path.join(copy, "src", "add.ts")), writeCopy };
const expected = { ownPackage: "ok", modulesEnv: "EPERM", git: "EPERM", link: "EPERM", copyEnv: "EPERM", copySource: "EPERM", writeCopy: "EPERM" };
const directory = process.argv.find((a) => a.includes("Directory="));
if (directory) {
  const covered = JSON.stringify(out) === JSON.stringify(expected) ? 4 : 0;
  fs.writeFileSync(path.join(directory.split("=")[1], "coverage-summary.json"), JSON.stringify({ [path.join(process.cwd(), "src", "add.ts")]: { lines: { total: 4, covered, skipped: 0, pct: covered * 25 } } }));
  process.exit(0);
}
const result = process.argv.find((a) => a.startsWith("--outputFile=")).slice("--outputFile=".length);
fs.writeFileSync(result, JSON.stringify({ numPassedTests: 0, numFailedTests: 0, testResults: [{ message: "PROBE " + JSON.stringify(out) }] }));
process.exit(1);
`;
    const plant = `mkdir -p "$INIT_CWD/node_modules/zq-git/.git" && echo made-up-2525 > "$INIT_CWD/node_modules/.env" && echo "[core]" > "$INIT_CWD/node_modules/zq-git/.git/config" && ln -s ${JSON.stringify(secret)} "$INIT_CWD/node_modules/zq-link"`;
    const devDependencies = strykerTarballs(target, base, target, "src/add.ts", { vitestBin, survivor: true, postinstall: plant });
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies }));
    const { status, out } = await runCli(target, ["--install"]);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { lineCoverage: { status: string; reason?: string }; reportRows: { module: string; lineCoverage?: number }[]; runnerValidity: { issues: { nativeComparison?: { suiteErrors: string[]; receipt: { toolchain: { name: string; version: string }[] } } }[] }; installCopy?: { packages?: string } };
    expect(artifact.lineCoverage).toEqual({ status: "ran" });
    expect(artifact.reportRows.find((row) => row.module === "src")?.lineCoverage).toBe(100);
    const native = artifact.runnerValidity.issues[0]?.nativeComparison;
    expect(JSON.parse(/PROBE (\{[^}]*\})/.exec(native?.suiteErrors[0] ?? "")![1]!)).toEqual({ ownPackage: "ok", modulesEnv: "EPERM", git: "EPERM", link: "EPERM", copyEnv: "EPERM", copySource: "EPERM", writeCopy: "EPERM" });
    expect(native?.receipt.toolchain).toEqual([{ name: "vitest", version: "3.2.7" }]);
    // The record says where the runner was installed, and which steps read it there.
    expect(artifact.installCopy?.packages).toContain("Stryker, the native vitest comparison and the line-coverage run read the client's test runner from that copy");
    expect(existsSync(join(target, "node_modules"))).toBe(false);
    expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
  });

  // GitLab #3386: the copy's top packages are mirrored beside the step's copy, so their links stay as the install left them.
  it("writes only inside the step's own folder when a workspace member's packages come from the install copy", async () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-top-")));
    dirs.push(base);
    const kept = join(base, "kept");
    mkdirSync(join(kept, "own"), { recursive: true });
    mkdirSync(join(base, "other-engagement"));
    const root = join(base, "client-a");
    const app = join(root, "apps", "web");
    mkdirSync(join(app, "src"), { recursive: true });
    mkdirSync(join(root, ".git"));
    writeFileSync(join(app, "src", "add.ts"), "export const add = (a, b) => a + b;\n");
    writeFileSync(join(app, "src", "add.test.ts"), REAL_SPEC);
    const vitestBin = `#!/usr/bin/env node
const fs = require("node:fs"); const path = require("node:path");
const top = ["alpha", "beta"].map((name) => { const link = fs.readlinkSync(path.join("..", "node_modules", name)); return path.relative(path.resolve(__dirname, "..", ".."), path.resolve("..", "node_modules", link)); });
const directory = process.argv.find((a) => a.includes("Directory="));
if (directory) { fs.writeFileSync(path.join(directory.split("=")[1], "coverage-summary.json"), JSON.stringify({ total: { lines: { total: 4, covered: 4, skipped: 0, pct: 100 } } })); process.exit(0); }
fs.writeFileSync(process.argv.find((a) => a.startsWith("--outputFile=")).slice("--outputFile=".length), JSON.stringify({ numPassedTests: 0, numFailedTests: 0, testResults: [{ message: "TOP " + top.join(" ") }] }));
process.exit(1);
`;
    const layout = `const fs = require("node:fs"), path = require("node:path");
const top = path.resolve(process.cwd(), "..", "..", "..");
const link = (to, at) => { fs.mkdirSync(path.dirname(path.join(top, at)), { recursive: true }); fs.symlinkSync(to, path.join(top, at)); };
fs.mkdirSync(path.join(top, "run/node_modules/pkg/node_modules"), { recursive: true });
fs.mkdirSync(path.join(top, "run/node_modules/@scope/node_modules"), { recursive: true });
fs.mkdirSync(path.join(top, "apps/web/node_modules/@scope"), { recursive: true });
link(${JSON.stringify(kept)}, "apps/web/node_modules/pkg");
link("../run/node_modules/pkg", "node_modules/alpha");
link("../run/node_modules/@scope", "node_modules/beta");`;
    const devDependencies = strykerTarballs(app, base, app, "src/add.ts", { vitestBin, survivor: true, postinstall: `node -e ${JSON.stringify(layout.replaceAll("\n", " ")).replaceAll("$", "\\$")}` });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "web", scripts: { test: "vitest run" }, devDependencies }));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }));
    expect(spawnSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--offline"], { cwd: root, encoding: "utf8" }).status).toBe(0);
    const { status, out } = await runCli(app, ["--install", "--checkout-root", root]);
    // Checked by its own entry, because a listing drops a link that leads nowhere.
    expect(() => lstatSync(join(kept, "node_modules"))).toThrow(/ENOENT/);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { lineCoverage: { status: string }; runnerValidity: { issues: { nativeComparison?: { suiteErrors: string[] } }[] } };
    expect(artifact.lineCoverage).toEqual({ status: "ran" });
    expect(artifact.runnerValidity.issues[0]?.nativeComparison?.suiteErrors).toEqual(["TOP node_modules/alpha node_modules/beta"]);
  });

  // 438-S1-2: an install script prints the engagement's token bare and fails. The token is held by value, so it is in
  // neither the M8 reason, the artifact, nor the operator's log.
  it("hides the engagement's token an install script prints, in the M8 reason, the artifact and the log (GitLab #2449, 438-S1-2)", async () => {
    const { base, target } = sandboxFixture();
    const token = "zq-made-up-engagement-token-2449-m8-abcdef";
    const devDependencies = strykerTarballs(target, base, target, "src/add.ts", { postinstall: "cut -d= -f2 \"$HOME/.npmrc\"; exit 1" });
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies }));
    const credential = join(base, "engagement-npmrc");
    writeFileSync(credential, `registry=https://registry.zq-2449.example/\n//registry.zq-2449.example/:_authToken=${token}\n`);
    const outPath = join(target, "m8-token-out.json");
    const log = await new Promise<{ status: number | null; stderr: string }>((done) => {
      const child = spawn("node_modules/.bin/tsx", [CLI, target, "--install", "--out", outPath], {
        cwd: REPO_ROOT,
        stdio: ["ignore", "ignore", "pipe"],
        env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`, HARVEY_CLIENT_INSTALL_NPMRC: credential },
      });
      let stderr = "";
      child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
      child.on("close", (status) => done({ status, stderr }));
    });
    expect(log.status).toBe(0);
    const artifact = readFileSync(outPath, "utf8");
    const parsed = JSON.parse(artifact) as { moduleRecord: { status: string; sandboxed?: boolean; note: string } };
    expect(parsed.moduleRecord).toMatchObject({ status: "partial", sandboxed: true, note: expect.stringContaining("could not be installed into the copy of the target Harvey made for Stryker") });
    expect(log.stderr).toContain("https://registry.zq-2449.example/");
    for (const text of [parsed.moduleRecord.note, artifact, log.stderr]) expect(text).not.toContain(token);
  });

  // GitLab #2449: an install the sandbox stops is mutation testing not assessed, with the reason and the note, in the M8
  // row and the rendered report; never a run that silently skipped Stryker.
  it("records a sandboxed install that failed as not assessed, with its reason, through to the report (GitLab #2449)", async () => {
    const { base, target } = sandboxFixture();
    const devDependencies = strykerTarballs(target, base, target, "src/add.ts");
    // A dependency only a registry could supply, named with a registry port that has no listener, so the install fails.
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies, dependencies: { "zq-2449-unpublished": "1.0.0" } }));
    writeFileSync(join(target, ".npmrc"), "registry=https://127.0.0.1/\nfetch-retries=0\n");
    const { status, out } = await runCli(target, ["--install"]);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { moduleRecord: { status: string; sandboxed?: boolean; note: string } };
    expect(artifact.moduleRecord).toEqual({ status: "partial", sandboxed: true, note: expect.stringContaining("could not be installed into the copy of the target Harvey made for Stryker") });
    expect(readNamesSafe(join(target, "node_modules"))).toEqual([".bin"]);
    const row = await m8RowAndReport(target, base, artifact);
    expect(row.status).toBe("partial");
    for (const text of [row.reason, row.html]) {
      expect(text).toContain("could not be installed into the copy of the target Harvey made for Stryker");
      expect(text).toContain("HARVEY_CLIENT_INSTALL_NPMRC");
    }
  });

  it("runs the workspace runner's vitest in the sandbox", () => {
    const { base, target } = sandboxFixture();
    const vitest = join(target, "node_modules", "vitest");
    mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), `import fs from 'node:fs';
import net from 'node:net';
import { resolve } from 'node:path';
${probeSource(base, target)}
const args = process.argv.slice(2);
const discovery = args[0] === 'list';
const config = args[args.indexOf('--config') + 1];
const out = await probe();
fs.writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (discovery) fs.writeFileSync(args.find(arg => arg.startsWith('--json=')).slice(7), JSON.stringify([{ file: resolve('src/add.test.ts'), name: 'PROBE ' + JSON.stringify(out) }]));
else fs.writeFileSync(args[args.indexOf('--outputFile') + 1], JSON.stringify({ numPassedTests: 1, success: true }));
`);
    // The stand-in for Harvey's own mutation CLI records the sandbox lever it was handed: its own children obey it.
    const probed = (): { probe: Probe; lever: string } => {
      const storage = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-workspace-")));
      dirs.push(storage);
      const cli = join(storage, "mutation.mjs");
      writeFileSync(cli, `import { writeFileSync } from 'node:fs';
const rawReport = { files: { 'src/add.ts': { mutants: [{ id: '1', mutatorName: 'ArithmeticOperator', status: 'Killed', testsCompleted: 1, location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } }] } }, testFiles: { 'src/add.test.ts': { tests: [{ id: 'test-1', name: 'adds' }] } } };
writeFileSync(process.argv[process.argv.indexOf('--out') + 1], JSON.stringify({ rawReport, effectiveReport: rawReport, findings: [], lever: process.env.HARVEY_CLIENT_SANDBOX ?? 'absent' }));
`);
      const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage, cliPath: cli });
      const workspaces = artifact.workspaces as { state: string; reason: string; artifact?: { lever?: string } }[];
      expect(workspaces.map((row) => [row.state, row.reason])).toEqual([["complete", expect.any(String)]]);
      const [key] = readNamesSafe(storage).filter((name) => name !== "mutation.mjs");
      const rows = JSON.parse(readFileSync(join(storage, key!, "discovery.report.json"), "utf8")) as { name: string }[];
      return { probe: JSON.parse(rows[0]!.name.slice("PROBE ".length)) as Probe, lever: workspaces[0]!.artifact?.lever ?? "no artifact" };
    };
    expect(probed()).toEqual({ probe: DENIED, lever: "absent" });
    expect(existsSync(join(base, "written-outside.txt"))).toBe(false);
    resetPlants(base, target);
    sandboxOff();
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const open = probed();
      reached(open.probe);
      expect(open.lever).toBe("unavailable");
    } finally {
      logged.mockRestore();
    }
  });

  // 431-S1-1: once a sandboxed child has run, every folder it could write is the client's. It can leave a link at the path
  // Harvey writes or reads next there. Each stand-in plants one; the file the link leads to sits beside the target, where
  // the child itself may neither read nor write.
  it("restores a stubbed file by replacing it, never writing through a link the suite planted (431-S1-1)", async () => {
    const { base, target } = sandboxFixture();
    const victim = join(base, "victim.txt");
    writeFileSync(victim, "VICTIM-2448\n");
    // A stubbed run gets its covering tests appended; the baseline gets none.
    writeBin(target, "plant-suite", `if (process.argv.length > 2) { fs.rmSync("src/add.ts"); fs.symlinkSync(${JSON.stringify(victim)}, "src/add.ts"); }\nprocess.exit(0);\n`);
    const { status, out } = await runCli(target, ["--stub-check", "--test-cmd", "node_modules/.bin/plant-suite"]);
    expect(status).toBe(0);
    expect((JSON.parse(out) as { runs: unknown[] }).runs.length).toBeGreaterThan(0);
    expect(readFileSync(victim, "utf8")).toBe("VICTIM-2448\n");
  });

  // 431-S2-1: the run folder Harvey hands a sandboxed child stays put. GitLab #2506's profile refuses the child's own
  // attempt to move it; Harvey checks the folder it recorded before every later use, so a folder replaced anyway (here
  // from outside the sandbox, while the child waits) has Harvey read, write and delete nothing through it, and M8 records
  // mutation testing as not assessed. The folder the link leads to is made up, beside the target.
  function outsideVictim(base: string): string {
    const victim = join(base, "victim-2448");
    mkdirSync(join(victim, "src"), { recursive: true });
    mkdirSync(join(victim, "source"));
    mkdirSync(join(victim, "stryker-tmp"));
    writeFileSync(join(victim, "src", "add.ts"), "VICTIM-2448\n");
    writeFileSync(join(victim, "source", "kept.txt"), "VICTIM-SOURCE-2448\n");
    return victim;
  }

  // The folder under `root` whose name starts with `prefix` and that holds `marker` (relative to it), once one does.
  async function folderWith(root: string, prefix: string, marker: string): Promise<string> {
    for (let waited = 0; waited < 60_000; waited += 100) {
      for (const name of existsSync(root) ? readNamesSafe(root) : []) {
        if (name.startsWith(prefix) && existsSync(join(root, name, marker))) return join(root, name);
      }
      await new Promise((done) => setTimeout(done, 100));
    }
    throw new Error(`no ${prefix}* folder with ${marker} under ${root}`);
  }

  // Waits, inside the sandbox, until the test has replaced the folder (the moved folder is still its working directory).
  const WAIT_FOR_SWAP = `for (let i = 0; i < 600 && !fs.existsSync(".swapped-2448"); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);\n`;

  it("refuses the stub check's own attempt to move its copy (431-S2-1)", async () => {
    const { target } = sandboxFixture();
    writeBin(target, "move-suite", `const moved = path.join(require("node:os").tmpdir(), "moved-copy");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const out = { rename: attempt(() => fs.renameSync(process.cwd(), moved)), rmdir: attempt(() => fs.rmdirSync(process.cwd())) };
process.stderr.write("SWAP " + JSON.stringify(out) + "\\n");
process.exit(0);
`);
    const { status, out } = await runCli(target, ["--stub-check", "--test-cmd", "node_modules/.bin/move-suite"]);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { baselineReceipt: { stderrTail?: string }; runs: unknown[] };
    expect(JSON.parse(/SWAP (\{[^}]*\})/.exec(artifact.baselineReceipt.stderrTail ?? "")![1]!)).toEqual({ rename: "EPERM", rmdir: "EPERM" });
    expect(artifact.runs.length).toBeGreaterThan(0);
  });

  it("runs no stub, writes and reads nothing through a stub-check copy replaced by a link, and records M8 not assessed (431-S2-1)", async () => {
    const { base, target } = sandboxFixture();
    const victim = outsideVictim(base);
    const tmp = join(base, "tmp");
    mkdirSync(tmp);
    writeBin(target, "wait-suite", `if (process.argv.length > 2) { fs.writeFileSync(".stub-ran-2448", ""); process.exit(1); }
fs.writeFileSync(".baseline-ready-2448", "");
${WAIT_FOR_SWAP}process.exit(0);
`);
    const run = runCli(target, ["--stub-check", "--test-cmd", "node_modules/.bin/wait-suite"], { TMPDIR: tmp });
    const copy = await folderWith(tmp, "harvey-stub-check-", ".baseline-ready-2448");
    renameSync(copy, `${copy}.moved`);
    symlinkSync(victim, copy);
    writeFileSync(join(`${copy}.moved`, ".swapped-2448"), "");
    const { status, out } = await run;
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { runs: unknown[]; findings: unknown[]; moduleRecord: { status: string; sandboxed?: boolean; note: string } };
    expect(readFileSync(join(victim, "src", "add.ts"), "utf8")).toBe("VICTIM-2448\n");
    expect(readNamesSafe(join(victim, "src"))).toEqual(["add.ts"]);
    expect(readNamesSafe(victim).sort()).toEqual(["source", "src", "stryker-tmp"]);
    expect(readFileSync(join(victim, "source", "kept.txt"), "utf8")).toBe("VICTIM-SOURCE-2448\n");
    expect(out).not.toContain("VICTIM-2448");
    expect(existsSync(join(`${copy}.moved`, ".stub-ran-2448"))).toBe(false);
    expect(artifact.runs).toEqual([]);
    // GitLab #2522: the suite ran before the folder moved, so the record says it ran in the sandbox.
    expect(artifact.moduleRecord).toEqual({ status: "partial", sandboxed: true, note: expect.stringContaining("is no longer the folder Harvey recorded"), clientSandbox: expect.objectContaining({ state: "seatbelt" }) });
  });

  it("writes no receipt and deletes nothing through a Stryker work folder replaced by a link, and records M8 not assessed (431-S2-1)", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    const victim = outsideVictim(base);
    const tmp = join(base, "tmp");
    mkdirSync(tmp);
    // Stryker runs from <work folder>/source, so the work folder is its working directory's parent.
    writeBin(target, "stryker", `fs.writeFileSync(path.join("..", ".stryker-ready-2448"), "");
${WAIT_FOR_SWAP.replace('".swapped-2448"', 'path.join("..", ".swapped-2448")')}process.exit(1);
`);
    const run = runCli(target, [], { TMPDIR: tmp });
    const capture = await folderWith(tmp, "harvey-stryker-capture-", join("target", ".stryker-ready-2448"));
    const work = join(capture, "target");
    renameSync(work, `${work}.moved`);
    symlinkSync(victim, work);
    writeFileSync(join(`${work}.moved`, ".swapped-2448"), "");
    const { status, out } = await run;
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { finding?: Finding; moduleRecord: { status: string; sandboxed?: boolean; note: string } };
    expect(readNamesSafe(victim).sort()).toEqual(["source", "src", "stryker-tmp"]);
    expect(readFileSync(join(victim, "source", "kept.txt"), "utf8")).toBe("VICTIM-SOURCE-2448\n");
    expect(artifact.finding).toBeUndefined();
    // GitLab #2522: the suite ran before the folder moved, so the record says it ran in the sandbox.
    expect(artifact.moduleRecord).toEqual({ status: "partial", sandboxed: true, note: expect.stringContaining("is no longer the folder Harvey recorded"), clientSandbox: expect.objectContaining({ state: "seatbelt" }) });
    // 431-R2-3: the tampering reason reaches the M8 row and the report.
    const row = await m8RowAndReport(target, base, artifact);
    for (const text of [row.reason, row.html]) expect(text).toContain("is no longer the folder Harvey recorded");
  });

  it("reads the line-coverage summary and the native vitest result only as files inside the run folder, and writes no receipt through a link (431-S1-1)", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    const leakedSummary = join(base, "leaked-summary.json");
    writeFileSync(leakedSummary, JSON.stringify({ "src/add.ts": { lines: { total: 4, covered: 3, skipped: 0, pct: 75 } } }));
    const leakedResult = join(base, "leaked-result.json");
    writeFileSync(leakedResult, JSON.stringify({ numPassedTests: 0, numFailedTests: 0, testResults: [{ message: "LEAKED-2448 operator file" }] }));
    const createdOutside = join(base, "created-by-harvey.json");
    writeBin(target, "stryker", `const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
const report = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } },
  files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }, { id: "2", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location }] } } };
const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify(report));
try { fs.symlinkSync(${JSON.stringify(createdOutside)}, path.join(path.dirname(process.argv[3]), "command-receipt.json")); } catch {}
process.exit(0);
`);
    writeBin(target, "vitest", `const directory = process.argv.find((a) => a.includes("Directory="));
if (directory) { fs.symlinkSync(${JSON.stringify(leakedSummary)}, path.join(directory.split("=")[1], "coverage-summary.json")); process.exit(0); }
fs.symlinkSync(${JSON.stringify(leakedResult)}, process.argv.find((a) => a.startsWith("--outputFile=")).slice("--outputFile=".length));
process.exit(1);
`);
    const { status, out } = await runCli(target, []);
    expect(status).toBe(0);
    expect(out).not.toContain("LEAKED-2448");
    const artifact = JSON.parse(out) as { lineCoverage: { status: string }; reportRows: { module: string; lineCoverage?: number }[] };
    expect(artifact.lineCoverage.status).toBe("partial");
    expect(artifact.reportRows.find((row) => row.module === "src")?.lineCoverage).toBeUndefined();
    expect(existsSync(createdOutside)).toBe(false);
  });

  // 431-S1-2 (operator ruling 2026-12-02): Stryker's run gets one localhost port, the one Harvey holds its logging server
  // to, not the loopback interface. The stand-in starts a logging server the way Stryker core does (listen() with no
  // port), connects to it, then tries another local listener this test opens, on 127.0.0.1 and on the machine's
  // local-network address, and forks a worker the way Stryker does (its own execArgv, a copy of the environment).
  // GitLab #2524: the line-coverage run's and the native vitest comparison's cleanups check their run folder first, as the
  // others do. The vitest stand-in waits while the test replaces its run folder with a link (from outside the sandbox),
  // then leaves nothing to read; the cleanup that follows leaves the link, and the folder it leads to, where they are.
  it.each([
    { step: "line-coverage run", prefix: "harvey-line-coverage-", mine: 'process.argv.some((a) => a.includes("Directory="))' },
    { step: "native vitest comparison", prefix: "harvey-native-mutant-", mine: 'process.argv.some((a) => a.startsWith("--outputFile="))' },
  ])("deletes nothing through the $step's run folder replaced by a link (GitLab #2524)", async ({ prefix, mine }) => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    const victim = outsideVictim(base);
    const tmp = join(base, "tmp");
    mkdirSync(tmp);
    writeBin(target, "stryker", `const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
const report = { schemaVersion: "1", config: { testRunner: "vitest" }, testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } },
  files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }, { id: "2", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location }] } } };
const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify(report));
process.exit(0);
`);
    writeBin(target, "vitest", `if (${mine}) { fs.writeFileSync(".ready-2524", ""); ${WAIT_FOR_SWAP}}\nprocess.exit(1);\n`);
    const run = runCli(target, [], { TMPDIR: tmp });
    const folder = await folderWith(tmp, prefix, join("run", ".ready-2524"));
    renameSync(folder, `${folder}.moved`);
    symlinkSync(victim, folder);
    writeFileSync(join(`${folder}.moved`, "run", ".swapped-2448"), "");
    const { status } = await run;
    expect(status).toBe(0);
    expect(lstatSync(folder).isSymbolicLink()).toBe(true);
    expect(readNamesSafe(victim).sort()).toEqual(["source", "src", "stryker-tmp"]);
    expect(readFileSync(join(victim, "source", "kept.txt"), "utf8")).toBe("VICTIM-SOURCE-2448\n");
  });

  it("lets Stryker reach only the port Harvey holds its logging server to, and keeps the preload out of its workers (431-S1-2)", async () => {
    const { target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    // The stand-in only connects and hangs up, so the reset it leaves on this side is expected.
    const other = net.createServer((socket) => socket.on("error", () => {}).destroy());
    await new Promise<void>((done) => other.listen(0, "0.0.0.0", done));
    const otherPort = (other.address() as net.AddressInfo).port;
    const lan = Object.values(networkInterfaces()).flat().find((entry) => entry?.family === "IPv4" && !entry.internal)?.address ?? "";
    writeBin(target, "stryker", `const { fork } = require("node:child_process");
const reach = (port, host) => new Promise((done) => { const socket = net.connect(port, host); socket.setTimeout(1500); socket.on("connect", () => { socket.destroy(); done("ok"); }); socket.on("timeout", () => { socket.destroy(); done("ETIMEDOUT"); }); socket.on("error", (e) => done(e.code ?? "error")); });
if (process.argv[2] === "worker") { process.send({ options: process.env.NODE_OPTIONS ?? null, flag: process.env.HARVEY_STRYKER_PRELOAD_FLAG ?? null, token: process.env.HARVEY_STRYKER_PRELOAD_TOKEN ?? null }); process.exit(0); }
const logging = net.createServer((socket) => socket.destroy());
logging.on("error", (e) => { process.stderr.write("logging server: listen " + e.code + "\\n"); process.exit(1); });
logging.listen(async () => {
  const port = logging.address().port;
  const worker = await new Promise((done) => { const child = fork(__filename, ["worker"], { execArgv: [] }); child.on("message", done); });
  const probe = { loggingPort: port, logging: await reach(port, "localhost"), otherLoopback: await reach(${otherPort}, "127.0.0.1"), otherLan: ${JSON.stringify(lan)} ? await reach(${otherPort}, ${JSON.stringify(lan)}) : "no-lan-address", worker };
  const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
  const location = { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } };
  const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ schemaVersion: "1", config: { testRunner: "vitest", probe }, files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", status: "Killed", testsCompleted: 1, location }] } } }));
  logging.close(() => process.exit(0));
});
`);
    try {
      const probed = async (env: Record<string, string>) => {
        const { status, out } = await runCli(target, [], env);
        expect(status).toBe(0);
        return (JSON.parse(out) as { rawReport: { config: { probe: { loggingPort: number; logging: string; otherLoopback: string; otherLan: string; worker: { options: string | null; flag: string | null } } } } }).rawReport.config.probe;
      };
      const held = await probed({});
      expect(held).toMatchObject({ logging: "ok", otherLoopback: "EPERM", worker: { options: null, flag: null, token: null } });
      expect(held.otherLan).toBe(lan ? "EPERM" : "no-lan-address");
      expect(held.loggingPort).not.toBe(otherPort);
      // The operator's lever opens the whole loopback interface, and the same stand-in then reaches the other listener.
      const open = await probed({ HARVEY_CLIENT_SANDBOX_LOOPBACK: "1" });
      expect(open).toMatchObject({ logging: "ok", otherLoopback: "ok" });
    } finally {
      other.close();
    }
  });

  // 431-S1-2: a Stryker whose logging server picks its own port is not held to Harvey's, and the one-port rule refuses it.
  // M8 then says mutation testing was not assessed and why; it never falls back to the loopback interface.
  it("records mutation testing as not assessed when Stryker's logging server does not take the port Harvey holds (431-S1-2)", async () => {
    const { target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", `net.createServer().listen(0, "127.0.0.1", () => process.exit(0));\n`);
    const { status, out } = await runCli(target, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { finding?: Finding; moduleRecord: { status: string; note: string } };
    expect(artifact.finding).toBeUndefined();
    expect(artifact.moduleRecord.status).toBe("partial");
    expect(artifact.moduleRecord.note).toContain("its logging server did not listen on the one local port");
    expect(artifact.moduleRecord.note).toContain("Mutation testing was therefore not assessed");
    // 431-R2-3: the reason and its falsifier lead the M8 row and reach the report, not the failed receipt's text.
    const row = await m8RowAndReport(target, dirname(target), artifact);
    expect(row.status).toBe("partial");
    for (const text of [row.reason, row.html]) {
      expect(text).toContain("did not listen on the one local port");
      expect(text).toContain("HARVEY_CLIENT_SANDBOX_LOOPBACK=1");
    }
    expect(row.reason.startsWith("Stryker did not run to completion")).toBe(true);
  });

  // 431-R2-3: a sandboxed Stryker that leaves no report may have been stopped by the sandbox; the row says so.
  it("leads the M8 row and the report with the sandbox note when a sandboxed Stryker leaves no report (431-R2-3)", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", "process.exit(0);\n");
    const { status, out } = await runCli(target, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { moduleRecord: { status: string; sandboxed?: boolean; note: string } };
    expect(artifact.moduleRecord).toMatchObject({ status: "partial", sandboxed: true });
    const row = await m8RowAndReport(target, base, artifact);
    expect(row.reason.startsWith("mutation report not found")).toBe(true);
    for (const text of [row.reason, row.html]) {
      expect(text).toContain("mutation report not found");
      expect(text).toContain("HARVEY_CLIENT_SANDBOX=unavailable reruns them with no sandbox");
    }
  });

  // 431-R2-2: Stryker's logging server took Harvey's port, then a client test opened a server of its own, which the
  // one-port rule refuses. That is a dry run failing inside the sandbox, not a logging server that missed the port.
  it("records a client test refused its own server as a sandboxed dry run, not as a port Stryker did not take (431-R2-2)", async () => {
    const { target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", `const logging = net.createServer((socket) => socket.destroy());
logging.listen(() => {
  const app = net.createServer();
  app.on("error", (e) => {
    process.stdout.write("12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:\\n\\tError: " + e.message + " at ${join(target, "src", "add.test.ts")}\\n12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run\\n");
    logging.close(() => process.exit(1));
  });
  app.listen(0);
});
`);
    const { status, out } = await runCli(target, []);
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { finding?: Finding; moduleRecord: { status: string; sandboxed?: boolean; note: string } };
    expect(artifact.finding).toBeUndefined();
    expect(artifact.moduleRecord.note).not.toContain("did not listen on the one local port");
    expect(artifact.moduleRecord).toMatchObject({ status: "partial", sandboxed: true });
    expect(artifact.moduleRecord.note).toContain("failed inside Harvey's client-code sandbox");
    expect(artifact.moduleRecord.note).toContain("listen EPERM");
    expect(artifact.moduleRecord.note).toContain("one local port, to Stryker's own logging server");
    expect(artifact.moduleRecord.note).not.toContain("this machine's own services");
    // Item 5 of fix round 2: the dry run's words name the target relatively.
    expect(artifact.moduleRecord.note).toContain("<target>/src/add.test.ts");
    expect(artifact.moduleRecord.note).not.toContain(target);
  });

  // 431-R3-2: a child file refused for its size says so, and one the run left as a link keeps the link reason. The
  // operator's lower bound (HARVEY_M8_CHILD_FILE_BYTE_LIMIT) stands in for the default, so a file crossing it is a few KiB.
  // A Stryker report over the bound gets the size reason. (A report left as a link, a FIFO or a folder never reaches the
  // read: resolveReportPath stops the run on it first, as on main.) The coverage summary is read through the same step,
  // so it carries both reasons.
  it("gives a Stryker report larger than the bound the size reason, never the planted one (431-R3-2)", async () => {
    const { target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", `const cfg = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const file = path.resolve(process.cwd(), cfg.jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, "{}");
fs.truncateSync(file, 4097);
process.exit(0);
`);
    const { status, out } = await runCli(target, [], { HARVEY_M8_CHILD_FILE_BYTE_LIMIT: "4096" });
    expect(status).toBe(0);
    const artifact = JSON.parse(out) as { moduleRecord: { note: string }; executionReceipt: CommandExecutionReceipt };
    const note = artifact.moduleRecord.note;
    expect(note).toContain("is larger than 4096 bytes");
    // GitLab #2521 (item 6): the lowered bound names the setting that lowered it.
    expect(note).toContain("as the operator set it with HARVEY_M8_CHILD_FILE_BYTE_LIMIT");
    expect(note).not.toContain("a link, a FIFO or a folder");
    // GitLab #2520: the receipt binds Harvey's own note of the refusal, never the report's path in the run's work folder
    // (src/mutation-sandbox.test.ts swaps that path for a link and a FIFO), and M8's row keeps the size reason.
    expect(artifact.executionReceipt.artifactFailures).toEqual([]);
    expect(artifact.executionReceipt.artifacts.map((entry) => entry.path).filter((path) => path.includes("harvey-stryker-capture-"))).toEqual([]);
    expect(readFileSync(artifact.executionReceipt.artifacts[0]!.path, "utf8")).toContain("is larger than 4096 bytes");
    const row = await m8RowAndReport(target, dirname(target), artifact);
    expect(row.reason).toContain("is larger than 4096 bytes");
  });

  it.each([
    { name: "larger than the bound", plant: "fs.writeFileSync(summary, \"{}\"); fs.truncateSync(summary, 4097);", says: "is larger than 4096 bytes", never: "a link, a FIFO or a folder" },
    { name: "a link", plant: "fs.symlinkSync(\"/dev/null\", summary);", says: "a link, a FIFO or a folder", never: "is larger than" },
  ])("gives a coverage summary that is $name its own reason (431-R3-2)", async ({ plant, says, never }) => {
    const { target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeFakeStrykerBinaryHonoringConfig(target);
    writeBin(target, "vitest", `const directory = process.argv.find((a) => a.includes("Directory="));
if (!directory) process.exit(1);
const summary = path.join(directory.split("=")[1], "coverage-summary.json");
${plant}
process.exit(0);
`);
    const { status, out } = await runCli(target, [], { HARVEY_M8_CHILD_FILE_BYTE_LIMIT: "4096" });
    expect(status).toBe(0);
    const lineCoverage = (JSON.parse(out) as { lineCoverage: { status: string; reason?: string } }).lineCoverage;
    expect(lineCoverage.status).toBe("partial");
    expect(lineCoverage.reason).toContain(says);
    expect(lineCoverage.reason).not.toContain(never);
  });

  it("copies back no incremental file that is a link the run planted (431-S1-1)", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    const secret = join(base, "operator-secret.txt");
    writeFileSync(secret, "SECRET-2448\n");
    writeFakeStrykerBinaryHonoringConfig(target);
    const bin = join(target, "node_modules", ".bin", "stryker");
    writeFileSync(bin, readFileSync(bin, "utf8").replace("process.exit(0);", `try { fs.rmSync(cfg.incrementalFile, { force: true }); fs.symlinkSync(${JSON.stringify(secret)}, cfg.incrementalFile); } catch {}\nprocess.exit(0);`));
    const store = join(realpathSync(tmpdir()), "harvey-m8-incremental", `incremental-${createHash("sha256").update(target).digest("hex").slice(0, 16)}.json`);
    rmSync(store, { force: true });
    try {
      const { status } = await runCli(target, ["--incremental"]);
      expect(status).toBe(0);
      expect(existsSync(store) ? readFileSync(store, "utf8") : "").not.toContain("SECRET-2448");
    } finally {
      rmSync(store, { force: true });
    }
  });

  // 431-R1-2: a dry run that fails inside the sandbox may have been stopped by the sandbox, so it is not the client's M8-03:
  // M8 says plainly that mutation testing was not assessed, and why, through to the rendered report. The same failure seen
  // with the sandbox off is the client's finding.
  it("records a dry run that failed inside the sandbox as not assessed, never as the client's M8-03, through report.html (431-R1-2)", async () => {
    const { base, target } = sandboxFixture();
    writeFileSync(join(target, "stryker.config.json"), JSON.stringify({ mutate: ["src/add.ts"], testRunner: "vitest" }));
    writeBin(target, "stryker", `process.stderr.write("12:03:44 (5678) ERROR StrykerJS One or more tests resulted in an error:\\n\\tsomething broke\\n12:03:44 (5678) ERROR StrykerJS Something went wrong in the initial test run\\n");\nprocess.exit(1);\n`);
    const sandboxed = await runCli(target, []);
    expect(sandboxed.status).toBe(0);
    const artifact = JSON.parse(sandboxed.out) as { finding?: Finding; findings?: Finding[]; moduleRecord: { status: string; note: string } };
    expect(artifact.finding).toBeUndefined();
    expect(artifact.findings ?? []).toEqual([]);
    expect(artifact.moduleRecord).toMatchObject({ status: "partial", note: expect.stringContaining("Mutation testing was not assessed") });
    expect(artifact.moduleRecord.note).toContain("HARVEY_CLIENT_SANDBOX=unavailable");
    expect(artifact.moduleRecord.note).toContain("something broke");

    const context: RunContext = {
      targetDir: target, env: { connected: false, dynamic: false, llm: false }, captureDir: base,
      exists: existsSync, readFindings: () => [], readArtifact: () => artifact,
      exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: sandboxed.out } : { ok: true, output: "loaded 2 source files (1 product source, 1 test)" },
    };
    const runners = AUDIT_RUNNERS.map(runner => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this sandbox fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    expect(delivered.recorded.find(row => row.module === "M8")).toMatchObject({ status: "partial", reason: expect.stringContaining("Mutation testing was not assessed") });
    expect(delivered.findings.map(finding => finding.id)).not.toContain("M8-03");
    const meta: ReportMeta = { client: "Synthetic", subtitle: "Sandboxed dry run", date: "2026-12-02", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "Sandbox", scope: "Synthetic child", methodology: "M8", outOfScope: "Other modules" };
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta, undefined, undefined, delivered.testQuality);
    const htmlPath = join(base, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("Mutation testing was not assessed");
    expect(html).toContain("HARVEY_CLIENT_SANDBOX=unavailable");
    expect(html).not.toContain("M8-03");
    expect(html).not.toContain("Test suite fails its own unmutated dry run");

    const open = await runCli(target, [], { HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect((JSON.parse(open.out) as { finding?: Finding }).finding?.id).toBe("M8-03");
  });

  // 431-R2-3: the nested mutation CLI recorded mutation testing as not assessed for a sandbox reason, with a failed Stryker
  // receipt beside it. The workspace row carries that note as its reason in its own state, never runner-invalid with the
  // receipt's text, through to the M8 row and the report.
  // 431-R3-1: a nested staged dry run that the checkout itself did not confirm is its own state too.
  it.each([
    { name: "sandbox record", record: { status: "partial", sandboxed: true, note: "NESTED-SANDBOX-NOTE-2448: mutation testing was not assessed. Falsifier: HARVEY_CLIENT_SANDBOX=unavailable" }, state: "sandbox-not-assessed" },
    { name: "staged dry run the checkout did not confirm", record: { status: "partial", leadsRow: true, note: "NESTED-SANDBOX-NOTE-2448: Mutation testing was not assessed: the dry run failed in the staged copy and did not fail in the checkout itself" }, state: "dry-run-unconfirmed" },
  ])("maps a nested $name to its own workspace state with its note, through the row and the report (431-R2-3, 431-R3-1)", async ({ record, state }) => {
    const { base, target } = sandboxFixture();
    const vitest = join(target, "node_modules", "vitest");
    mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), `import fs from 'node:fs';
import { resolve } from 'node:path';
const args = process.argv.slice(2);
const config = args[args.indexOf('--config') + 1];
fs.writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (args[0] === 'list') fs.writeFileSync(args.find(arg => arg.startsWith('--json=')).slice(7), JSON.stringify([{ file: resolve('src/add.test.ts'), name: 'adds' }]));
else fs.writeFileSync(args[args.indexOf('--outputFile') + 1], JSON.stringify({ numPassedTests: 1, success: true }));
`);
    const storage = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-workspace-")));
    dirs.push(storage);
    const cli = join(storage, "mutation.mts");
    writeFileSync(cli, `import { writeFileSync } from 'node:fs';
import { createCommandExecutionReceipt } from ${JSON.stringify(join(REPO_ROOT, "src", "producer-execution-receipt.ts"))};
const now = new Date().toISOString();
const executionReceipt = createCommandExecutionReceipt({
  invocationId: 'nested-2448', command: { executable: 'stryker', argv: ['run'], cwd: process.cwd() },
  target: { identity: 'fixture', value: {} }, toolchain: [{ name: 'StrykerJS', version: '9.6.1' }],
  configuration: { identity: 'fixture', value: {} }, startedAt: now, finishedAt: now,
  outcome: { state: 'exited', exitCode: 1, signal: null }, stdout: '', stderr: '',
  artifacts: [{ role: 'report', path: 'absent-report-2448.json' }],
});
const moduleRecord = ${JSON.stringify(record)};
writeFileSync(process.argv[process.argv.indexOf('--out') + 1], JSON.stringify({ moduleRecord, executionReceipt }));
`);
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage, cliPath: cli });
    const workspaces = artifact.workspaces as { state: string; reason: string }[];
    expect(workspaces.map((row) => [row.state, row.reason])).toEqual([[state, expect.stringContaining("NESTED-SANDBOX-NOTE-2448")]]);
    const row = await m8RowAndReport(target, base, artifact);
    expect(row.status).toBe("partial");
    for (const text of [row.reason, row.html]) {
      expect(text).toContain("NESTED-SANDBOX-NOTE-2448");
      expect(text).toContain(state);
    }
  });

  it("keeps the workspace runner's own captures out of the folder its vitest writes, and reads no discovery file that is a link (431-S1-1)", () => {
    const { base, target } = sandboxFixture();
    const victim = join(base, "victim.txt");
    writeFileSync(victim, "VICTIM-2448\n");
    const leaked = join(base, "leaked-discovery.json");
    writeFileSync(leaked, JSON.stringify([{ file: join(target, "src", "add.test.ts"), name: "adds", projectName: "LEAKED-2448" }]));
    const storage = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-sandbox-captures-")));
    dirs.push(storage);
    const plan = planMutationWorkspaces(target);
    const capture = join(storage, createHash("sha256").update(plan.workspaces[0]!.id).digest("hex").slice(0, 12), "discovery.stdout");
    const vitest = join(target, "node_modules", "vitest");
    mkdirSync(vitest, { recursive: true });
    writeFileSync(join(vitest, "package.json"), JSON.stringify({ name: "vitest", version: "3.2.6" }));
    writeFileSync(join(vitest, "vitest.mjs"), `import fs from 'node:fs';
const args = process.argv.slice(2);
const config = args[args.indexOf('--config') + 1];
fs.writeFileSync(config + '.native.json', JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (args[0] === 'list') {
  try { fs.symlinkSync(${JSON.stringify(victim)}, ${JSON.stringify(capture)}); } catch {}
  fs.symlinkSync(${JSON.stringify(leaked)}, args.find(arg => arg.startsWith('--json=')).slice(7));
  process.stdout.write('CLIENT-CONTROLLED-STDOUT');
} else fs.writeFileSync(args[args.indexOf('--outputFile') + 1], JSON.stringify({ numPassedTests: 1, success: true }));
`);
    const cli = join(storage, "mutation.mjs");
    writeFileSync(cli, `import { writeFileSync } from 'node:fs';\nwriteFileSync(process.argv[process.argv.indexOf('--out') + 1], JSON.stringify({ findings: [] }));\n`);
    const artifact = runMutationWorkspaces(plan, { storage, cliPath: cli });
    expect(JSON.stringify(artifact)).not.toContain("LEAKED-2448");
    expect(readFileSync(victim, "utf8")).toBe("VICTIM-2448\n");
  });
});

// GitLab #2571: the walks over the real target (the env, test and source census, the pristine snapshot, the copies)
// ended the whole run with an uncaught EACCES on a folder at mode 000, and wrote no artifact. A runner that can list a
// mode-000 folder (root) shows no defect, so these skip with a warning that says so.
const canListMode000 = (() => {
  const probe = mkdtempSync(join(tmpdir(), "harvey-m8-mode000-probe-"));
  try {
    chmodSync(probe, 0);
    try { readNamesSafe(probe); return true; } catch { return false; }
  } finally {
    chmodSync(probe, 0o755);
    rmSync(probe, { recursive: true, force: true });
  }
})();
if (canListMode000) console.warn("mutation-scan unreadable-folder tests skipped: this runner can list a mode-000 folder (running as root)");

describe.skipIf(canListMode000)("mutation-scan names a folder the audit may not list as not assessed (#2571)", () => {
  const locked: string[] = [];
  afterEach(() => { for (const dir of locked.splice(0)) chmodSync(dir, 0o755); });

  function lockedRepo(testFiles: Record<string, string>): string {
    const repo = fixtureRepo(testFiles);
    mkdirSync(join(repo, "locked", "inner"), { recursive: true });
    writeFileSync(join(repo, "locked", "inner", "hidden.test.ts"), "import { it } from 'vitest';\nit('hidden', () => {});\n");
    chmodSync(join(repo, "locked"), 0);
    locked.push(join(repo, "locked"));
    return repo;
  }

  const SUITE = { "src/a.test.ts": "import { it } from 'vitest';\nit('a', () => {});\n" };
  for (const [label, files, extra] of [
    ["no test suite outside the folder", {}, []],
    ["a suite and no Stryker to run it", SUITE, []],
    ["--detect-only", SUITE, ["--detect-only"]],
  ] as const) {
    it(`completes and names the folder in the artifact: ${label}`, async () => {
      sandboxOff();
      const repo = lockedRepo({ ...files });
      const { status, out } = await runCli(repo, [...extra]);
      expect(status).toBe(0);
      const artifact = JSON.parse(out) as unknown;
      const found = Array.isArray(artifact) ? artifact : (artifact as { findings: Finding[] }).findings;
      const rows = found.filter((finding: Finding) => finding.id === "M8-UNREAD-00");
      expect(rows).toHaveLength(1);
      expect(rows[0]!.evidence).toContain("locked/");
      expect(JSON.stringify(rows)).not.toContain(repo);
      if (!Array.isArray(artifact)) {
        const record = (artifact as { moduleRecord: { status: string; note: string; noSuite?: boolean } }).moduleRecord;
        expect(record.status).toBe("partial");
        expect(record.note).toContain("locked/");
        expect(record.noSuite).toBeUndefined();
      }
    });
  }

  it("carries the folder through the M8 row and the rendered report, with no machine path", async () => {
    sandboxOff();
    const repo = lockedRepo({});
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const captureDir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-unreadable-report-")));
    dirs.push(captureDir);
    const { status: rowStatus, reason, html } = await m8RowAndReport(repo, captureDir, JSON.parse(out) as Record<string, unknown>);
    expect(rowStatus).toBe("partial");
    expect(reason).toContain("locked/");
    expect(html).toContain("locked/");
    expect(html).toContain("the audit could not read not assessed");
    expect(html).not.toContain(repo);
  });
});

// GitLab #2597: one FILE the audit may not read ended the run the same way (readRel in the test, env and source census, the
// pristine snapshot's byte hash). On main each of these exits 1 with `EACCES ... open <file>` and writes no artifact.
describe.skipIf(canListMode000)("mutation-scan names a file the audit may not read as not assessed (#2597)", () => {
  const lockedFiles: string[] = [];
  const lockedFolders: string[] = [];
  afterEach(() => {
    for (const file of lockedFiles.splice(0)) chmodSync(file, 0o644);
    for (const dir of lockedFolders.splice(0)) chmodSync(dir, 0o755);
  });

  // A real suite (an assertion over a source file it imports), so the run goes past the no-suite verdict and reads sources.
  const SUITE = {
    "src/a.ts": "export const a = 1;\n",
    "src/a.test.ts": "import { expect, it } from 'vitest';\nimport { a } from './a';\nit('a', () => { expect(a).toBe(1); });\n",
  };
  function repoWithLockedFile(rel: string, extra: Record<string, string> = {}): string {
    const repo = fixtureRepo({ ...SUITE, ...extra });
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), "export const hidden = 1;\n");
    chmodSync(join(repo, rel), 0);
    lockedFiles.push(join(repo, rel));
    return repo;
  }
  // --detect-only writes the findings as a bare array; every other run writes an object with its module record.
  const rowsOf = (out: string): { rows: Finding[]; record?: { status: string; note: string; noSuite?: boolean } } => {
    const artifact = JSON.parse(out) as Finding[] | { findings: Finding[]; moduleRecord: { status: string; note: string; noSuite?: boolean } };
    const found = Array.isArray(artifact) ? artifact : artifact.findings;
    return { rows: found.filter((finding) => finding.id === "M8-UNREAD-00"), record: Array.isArray(artifact) ? undefined : artifact.moduleRecord };
  };

  for (const [label, rel, extra] of [
    ["a test file, default run", "src/b.test.ts", []],
    ["a test file, --detect-only", "src/b.test.ts", ["--detect-only"]],
    ["a source file, --stub-check (the source census and the pristine snapshot)", "src/b.ts", ["--stub-check", "--test-cmd", "true"]],
  ] as const) {
    it(`completes and names the file in the artifact: ${label}`, async () => {
      sandboxOff();
      const repo = repoWithLockedFile(rel);
      const { status, out } = await runCli(repo, [...extra]);
      expect(status).toBe(0);
      const { rows, record } = rowsOf(out);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.title).toContain("1 file the audit could not read not assessed");
      expect(rows[0]!.evidence).toContain(rel);
      expect(rows[0]!.evidence).not.toContain(`${rel}/`);
      expect(JSON.stringify(rows)).not.toContain(repo);
      if (record) {
        expect(record.status).toBe("partial");
        expect(record.note).toContain(`1 file the audit could not read (${rel})`);
        expect(record.noSuite).toBeUndefined();
      }
    });
  }

  // Several units in one run, in both orders: a file and a folder, each named once, whichever the walk reaches first.
  for (const [order, names] of [["file first", ["a-first.test.ts", "z-locked"]], ["folder first", ["z-first.test.ts", "a-locked"]]] as const) {
    it(`names an unreadable file and an unreadable folder once each in one run (${order})`, async () => {
      sandboxOff();
      const [fileName, folderName] = names;
      const repo = repoWithLockedFile(`src/${fileName}`);
      mkdirSync(join(repo, folderName, "inner"), { recursive: true });
      writeFileSync(join(repo, folderName, "inner", "hidden.test.ts"), "import { it } from 'vitest';\nit('h', () => {});\n");
      chmodSync(join(repo, folderName), 0);
      lockedFolders.push(join(repo, folderName));
      const { status, out } = await runCli(repo, []);
      expect(status).toBe(0);
      const { rows } = rowsOf(out);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.evidence).toContain(`src/${fileName}`);
      expect(rows[0]!.evidence).toContain(`${folderName}/`);
      expect(rows[0]!.evidence.split(`src/${fileName}`).length - 1).toBe(1);
      expect(rows[0]!.title).toContain("2 ");
    });
  }

  it("carries the file through the M8 row and the rendered report, with no machine path", async () => {
    sandboxOff();
    const repo = repoWithLockedFile("src/b.test.ts");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const captureDir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-unreadable-file-report-")));
    dirs.push(captureDir);
    const { status: rowStatus, reason, html } = await m8RowAndReport(repo, captureDir, JSON.parse(out) as Record<string, unknown>);
    expect(rowStatus).toBe("partial");
    expect(reason).toContain("src/b.test.ts");
    expect(html).toContain("src/b.test.ts");
    expect(html).toContain("the audit could not read not assessed");
    expect(html).not.toContain(repo);
  });
});

// GitLab #2597 (479-R1-1): a test census that could not read a path which may hold tests must not conclude "no test suite".
// On the code before this fix each locked row below delivered M8-00 (High, Confirmed) beside M8-UNREAD-00.
describe.skipIf(canListMode000)("mutation-scan does not call a suite absent when its census could not read the tests (#2597)", () => {
  const lockedFiles: string[] = [];
  const lockedFolders: string[] = [];
  afterEach(() => {
    for (const file of lockedFiles.splice(0)) chmodSync(file, 0o644);
    for (const dir of lockedFolders.splice(0)) chmodSync(dir, 0o755);
  });

  const PLACEHOLDER = { "src/smoke.test.ts": "import { it } from 'vitest';\nit('a', () => {});\n" };
  const lockFile = (repo: string, rel: string): void => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), "import { expect, it } from 'vitest';\nit('real', () => { expect(1).toBe(1); });\n");
    chmodSync(join(repo, rel), 0);
    lockedFiles.push(join(repo, rel));
  };
  const lockFolder = (repo: string, rel: string): void => {
    mkdirSync(join(repo, rel, "inner"), { recursive: true });
    writeFileSync(join(repo, rel, "inner", "x.test.ts"), "import { expect, it } from 'vitest';\nit('real', () => { expect(1).toBe(1); });\n");
    chmodSync(join(repo, rel), 0);
    lockedFolders.push(join(repo, rel));
  };
  const ROWS: [string, (repo: string) => void, Record<string, string>][] = [
    ["the only test file is locked", (repo) => lockFile(repo, "src/only.test.ts"), {}],
    ["a readable placeholder and a locked real spec", (repo) => lockFile(repo, "src/real.test.ts"), PLACEHOLDER],
    ["a locked folder holds every test (the folder case from #2571)", (repo) => lockFolder(repo, "tests"), {}],
    ["a locked __tests__ folder beside a placeholder", (repo) => lockFolder(repo, "src/__tests__"), PLACEHOLDER],
  ];
  const parse = (out: string): { ids: string[]; record?: { status: string; note: string; noSuite?: boolean } } => {
    const artifact = JSON.parse(out) as Finding[] | { findings?: Finding[]; finding?: Finding; moduleRecord: { status: string; note: string; noSuite?: boolean } };
    const found = Array.isArray(artifact) ? artifact : artifact.findings ?? (artifact.finding ? [artifact.finding] : []);
    return { ids: found.map((finding) => finding.id), record: Array.isArray(artifact) ? undefined : artifact.moduleRecord };
  };

  for (const [label, lock, files] of ROWS) {
    for (const extra of [[], ["--detect-only"]] as const) {
      it(`raises no M8-00 and says not assessed, not absent: ${label}${extra.length ? " (--detect-only)" : ""}`, async () => {
        sandboxOff();
        const repo = fixtureRepo({ ...files });
        lock(repo);
        const scopeOut = join(realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-gap-scope-"))), "scope.json");
        dirs.push(dirname(scopeOut));
        const { status, out } = await runCli(repo, [...extra, "--scope-out", scopeOut]);
        expect(status).toBe(0);
        const { ids, record } = parse(out);
        expect(ids).not.toContain("M8-00");
        expect(ids).toContain("M8-UNREAD-00");
        if (record) {
          expect(record.status).toBe("partial");
          expect(record.noSuite).toBeUndefined();
          expect(record.note).toContain("not assessed, not absent");
          expect(record.note).not.toContain("ZERO test files");
        }
        if (extra.length && Object.keys(files).length === 0) {
          const scope = JSON.parse(readFileSync(scopeOut, "utf8")) as { observation: { zeroTestDisposition?: { status: string } } };
          expect(scope.observation.zeroTestDisposition?.status).toBe("not-assessed");
        }
      });
    }
  }

  it("reaches the M8 row and the rendered report as a gap, with no false no-suite finding", async () => {
    sandboxOff();
    const repo = fixtureRepo({});
    lockFile(repo, "src/only.test.ts");
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const captureDir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-gap-report-")));
    dirs.push(captureDir);
    const { status: rowStatus, reason, html } = await m8RowAndReport(repo, captureDir, JSON.parse(out) as Record<string, unknown>);
    expect(rowStatus).toBe("partial");
    expect(reason).toContain("not assessed, not absent");
    expect(html).toContain("src/only.test.ts");
    expect(html).not.toContain("No automated test suite");
    expect(html).not.toContain(repo);
  });

  it("control: no tests and nothing unreadable still raises M8-00", async () => {
    sandboxOff();
    const repo = fixtureRepo({});
    const { status, out } = await runCli(repo, []);
    expect(status).toBe(0);
    const { ids, record } = parse(out);
    expect(ids).toContain("M8-00");
    expect(ids).not.toContain("M8-UNREAD-00");
    expect(record?.noSuite).toBe(true);
  });
});

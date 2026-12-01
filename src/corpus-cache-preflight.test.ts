import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { assertCorpusCachePreflight } from "./corpus-cache-preflight.js";
import { signalOwnedInvocation, terminateAndReap } from "./cli/corpus-preflight-teardown-test-support.js";
import { assertPreparedTargetUnchanged, prepareCurrentMechanicalTarget, semgrepPackReceipt } from "./corpus-mechanical-readiness.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { mechanicalPhasePayloadDigest } from "./scan/mechanical-phase-cache.js";
import { watchCpuBound } from "./cli/cpu-bound-child-test-support.js";
import { createBoundHitCap } from "./cli/corpus-preflight-cpu-bound-test-support.js";
import { GroupCpuMeter } from "./process-group-cpu.js";
import { runOsvScanner } from "./scan/dependencies.js";
import { REGISTRY_PACKS, registryPackIdentity } from "./scan/semgrep.js";

const root = process.cwd();
const fixtures = join(root, "src", "__fixtures__", "corpus-cache-preflight");
/** The variables binary.mjs reads, as the operator's passthrough list (HARVEY_CLIENT_ENV_PASSTHROUGH). */
const PREFLIGHT_BINARY_VARIABLES = ["TRACE", "TOOL_VERSION", "HANG", "CANCEL_RECORD", "CANCEL_STAGED_WRITE", "CHANGED_OUTPUT"].map((name) => `HARVEY_PREFLIGHT_${name}`).join(",");
// GitLab #1533 / #1599: every test and hook that runs the shipping corpus CLI carries a wall-clock
// BACKSTOP, and each invocation is bounded by the CPU it consumes, not by the clock. Neither is a
// change to the suite-wide 30 s timeouts (src/vitest-timeout-budget.test.ts holds those to one number).
//
// MEASURED 2026-11-08 (darwin arm64, 10 cores, GitLab #1763), whole file passing both times. CPU is the
// group CPU GroupCpuMeter sampled per test (all of a test's invocations summed): a LOWER BOUND on macOS (#1744).
// Wall is the invocation wall (seconds), the figure the backstop must outlast. The `[preflight-measure]` line
// each invocation prints is the source; raw logs in ~/.cache/claude-raw-logs/Harvey/:
//   a = 2026-11-08-1763-attempt1-start3.79-end15.7.log. NOT a sustained near-idle run: the 1-minute load
//       average read 3.79 (5-minute 7.52) when it started and 15.68 when it ended, other sessions' work
//       included; no load sample was taken in between. The host never held a 1-minute load under 4 again
//       in about an hour spent waiting for one (6.27 and 18.93 were the last readings at two gave-ups).
//   b = 2026-11-08-1763-loaded.log (+ .load, 10 s samples). 1-minute load 28.8 at start, 28.8-76.3 across
//       the run: 24 busy loops this run added plus other sessions' work, so it is contention, not a
//       natural day. Wall 604 s for the file.
// A figure of the same invocation moves 1.5-4x in wall between a and b while its CPU moves little (and some
// sampled CPU is LOWER under load, which is the macOS lower bound, not less work).
//
//   test (seed hooks first)                                          CPU a  wall a   CPU b  wall b
//   main seed hook                                                  11.0   20.6   21.5   62.5
//   snapshot seed hook                                               7.4    9.4   11.7   29.6
//   no-install seed hook                                            18.7   37.7   18.1   46.5
//   emits completion only at the real scorer's successful exit and   7.8    9.7    9.2   21.4
//   compares every eligible family, phase and scanner for fixture-   8.3   12.1   14.1   38.0
//   compares every eligible family, phase and scanner for fixture-   8.0   13.5   15.4   43.1
//   kills an invocation that spends more CPU than its budget and n   3.0    2.0    1.3    3.0
//   rejects absent seeds before any family or provider scan          3.2    2.1    3.9    7.7
//   snapshot phase consumers compares the additional reproducible    9.1   13.4   12.5   36.5
//   snapshot phase consumers rejects a missing snapshot advisory s   3.0    2.5    4.3    8.1
//   checks a later target before scanning any earlier target         3.3    2.7    4.3    9.8
//   rejects physically changed Harvey source through the productio   4.5    3.4    5.2    8.5
//   rejects a changed observed tool version before execution         2.9    2.9    3.9    7.7
//   rejects changed materialized configuration and planned ownersh   3.0    2.9    3.7    8.0
//   rejects a changed later target pin/tree before scanning the ea   4.3    3.6    4.5    9.6
//   rejects a changed snapshot mode with the exact mismatching opt   3.9    4.8    4.1    8.5
//   rejects a changed live-verify mode with the exact mismatching    2.8    4.9    3.8    7.9
//   rejects a malformed exact-address family artifact before expen   3.1    2.6    4.0    8.7
//   rejects a missing eligible quality seed after real preparation   5.0    5.9    6.6   16.5
//   checks the scoped quality consumer at its own real preparation  13.6   22.4   13.4   43.4
//   source scanner population without dependency installation plan  19.9   34.6   20.6   57.7
//   source scanner population without dependency installation reje   5.3    5.3    4.6    9.6
//   keeps physically changed fresh family output red after a valid   7.0    9.7    6.3   16.0
//   reaps a cancelled CLI group before its disposable tool fixture   4.2    3.7    4.1    8.3
//   compares phase semantic output rather than accepting a validat   8.0   13.2    8.3   35.4
//   compares scanner semantic output rather than accepting a valid   9.0   14.1   11.1   43.3
//
// Columns: CPU a, wall a, CPU b, wall b (seconds). The two tests with no CLI invocation take 0.0 s.
// Largest figures: sampled CPU 21.5 s (b, main seed hook), wall 62.5 s (b, same hook), against the 120 s CPU
// budget and 300 s backstop, so nothing approaches either bound. The older 2026-11-05 runs (load up to 107)
// recorded a 124.0 s main-seed wall; that is the figure WALL_BACKSTOP_MS was set above, and it stands.
// CPU is steady across runs (the cheap rejection controls are 3-5 s of it) while wall moves with host load, so
// a wall limit measures the machine and the CPU bound below measures the CLI.
//
// WHY THE BACKSTOP IS ABOVE 60 s: the 60 s limit is vitest's worker RPC acknowledgement (#1120), and it
// binds a worker whose event loop is blocked. These hooks and tests await asynchronous children, so the
// loop stays free. MEASURED: the 124.0 s hook and the 84.5 s test (2026-11-05, raw logs 2026-11-05-sweep-1533-baseline-*.log) completed with 0 occurrences of
// `Timeout calling "onTaskUpdate"` in either log. The previous 50 s hook budget therefore protected
// nothing and failed the seed at load 24-41. The backstop only has to outlast the worst measured wall.
// FALSIFIER (exit 0 once the 60 s ack is shown to bind here): a run of this file with this backstop
// whose log contains `Timeout calling "onTaskUpdate"`.
const WALL_BACKSTOP_MS = 300_000;
// A run that burns this much CPU in one invocation is broken, not slow: 4.4x the 27.3 s measured maximum.
const CPU_BUDGET_MS = 120_000;
// An invocation whose whole process group gains no CPU for this long is hung, not starved.
const CPU_STALL_MS = 90_000;
// HANG COST (GitLab #1757), against the 30 m `timeout:` of heavy:cli in .gitlab-ci.yml. A regression that
// hangs every invocation would cost one bound each: 24 invoke() call sites (grep, before any it.each fan-out) x 90-300 s = 36-120 min, past the
// shard timeout, so the job would die with no per-test report. After MAX_BOUND_HITS invocations ended by a
// bound, every later invoke() throws at once naming them, so each remaining test fails individually.
// Worst case is then MAX_BOUND_HITS x WALL_BACKSTOP_MS = 3 x 300 s = 15 min, half the shard timeout, which
// leaves the other half for the files that share the shard (src/vitest-timeout-budget.test.ts holds the product).
const MAX_BOUND_HITS = 3;
let measuredInvocations = 0;
// The seed hooks run outside any test, where vitest still reports the previous test's name.
let measureLabel: string | undefined;
const boundHitCap = createBoundHitCap(MAX_BOUND_HITS);
const directories: string[] = [];
const activeInvocations = new Set<TrackedInvocation>();

interface ExternalInvocation {
  binary: string;
  args: string[];
  cwd: string;
  targetIsCwd?: boolean;
  targetEntries?: string[];
}
interface InvocationResult { status: number | null; stdout: string; stderr: string }
interface TrackedInvocation {
  child: ChildProcess;
  result: Promise<InvocationResult>;
  firstByte: Promise<boolean>;
  progress: () => string;
  finished: boolean;
  cleanup?: Promise<void>;
}

const wait = (milliseconds: number) => new Promise<void>((resolve) => setTimeout(resolve, milliseconds));

const registryValidationConfigNames = REGISTRY_PACKS.map((pack, ordinal) => `${ordinal}-${pack.replaceAll("/", "-")}.yml`);

function isRegistryValidation(invocation: ExternalInvocation): boolean {
  const { args } = invocation;
  if (invocation.binary !== "semgrep" || args.length !== 19 || args[0] !== "scan") return false;
  for (let ordinal = 0; ordinal < registryValidationConfigNames.length; ordinal += 1) {
    if (args[1 + (ordinal * 2)] !== "--config" || basename(args[2 + (ordinal * 2)]!) !== registryValidationConfigNames[ordinal]) return false;
  }
  return JSON.stringify(args.slice(13, 18)) === JSON.stringify(["--json", "--strict", "--metrics", "off", "--disable-version-check"])
    && invocation.targetIsCwd === true
    && invocation.targetEntries?.length === 0;
}

function targetScans(invocations: ExternalInvocation[]): ExternalInvocation[] {
  // Receipt validation is an offline parse of six exact local configs against its own empty cwd.
  // Every command that does not carry that complete evidence remains a target/provider execution.
  return invocations.filter((invocation) => !isRegistryValidation(invocation));
}

async function reapActiveInvocations(): Promise<void> {
  await Promise.all([...activeInvocations].map((invocation) => terminateAndReap(invocation)));
}

function reportInterruptedInvocations(): void {
  for (const invocation of activeInvocations) {
    if (!invocation.finished) console.error(invocation.progress());
  }
}

// GitLab #1392: bounded by the producer staying alive, not by a fixed 5 s wall deadline that expired
// before the loaded CLI even reached its scanner. A CLI that exits without the record fails here at
// once with its output; one that hangs alive is the test timeout's to report.
async function waitForFile(path: string, invocation: TrackedInvocation): Promise<void> {
  while (!existsSync(path)) {
    if (invocation.finished) throw new Error(`the corpus CLI exited before fixture record ${path} existed\n${invocation.progress()}`);
    await wait(10);
  }
}
const temporary = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  directories.push(dir);
  return dir;
};

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}`;
  return JSON.stringify(value);
}

function artifacts(cache: string): Array<{ path: string; value: Record<string, unknown> }> {
  return readRecursiveSafe(cache).filter((path) => path.endsWith(".json")).map((path) => ({ path: join(cache, path), value: JSON.parse(readFileSync(join(cache, path), "utf8")) as Record<string, unknown> }));
}

function registryFixture(registry: string, message = "fixture"): string {
  const packs = REGISTRY_PACKS.map((pack, ordinal) => ({ pack, body: `rules:\n  - id: fixture-registry-${ordinal}\n    languages: [typescript]\n    message: ${message}\n    severity: WARNING\n    pattern: fixture_never_matches()\n` }));
  const identity = registryPackIdentity(packs);
  const packDir = join(registry, "registry-packs", identity);
  mkdirSync(packDir, { recursive: true });
  const files = packs.map(({ pack, body }, ordinal) => {
    const path = join(packDir, `${ordinal}-${pack.replaceAll("/", "-")}.yml`);
    writeFileSync(path, body);
    return path;
  });
  writeFileSync(join(registry, "registry-packs", "current.json"), JSON.stringify({ schema: 1, identity }));
  writeFileSync(join(registry, "receipt.json"), JSON.stringify(semgrepPackReceipt(files, identity)));
  return registry;
}

describe("forced-cold cache preflight through the shipping corpus CLI (#2049)", () => {
  let seedCache: string;
  let environment: NodeJS.ProcessEnv;
  let seedOutput: string;
  let targetRepository: string;

  async function invoke(cache: string, flags: string[] = [], extraEnvironment: NodeJS.ProcessEnv = {}, install = true, cpuBudgetMs = CPU_BUDGET_MS) {
    boundHitCap.assertRoom();
    const observation = temporary("harvey-preflight-observation-");
    const trace = join(observation, "children.jsonl");
    const cliRoot = extraEnvironment.HARVEY_PREFLIGHT_CLI_ROOT ?? root;
    const mode = extraEnvironment.HARVEY_CORPUS_EXTERNAL_STATE_MODE ?? environment.HARVEY_CORPUS_EXTERNAL_STATE_MODE;
    const args = ["--import", "tsx", "--import", join(fixtures, "hook.mjs"), join(cliRoot, "src", "cli", "corpus-drift.ts"), ...(install ? ["--install"] : []), "--json", join(observation, "scorecard.json"), ...(mode === "live-verify" ? ["--advisory-observation", join(observation, "advisories.json")] : []), ...flags];
    const child = spawn(process.execPath, args, {
      cwd: root,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
      // GitLab #2422: Semgrep and TruffleHog children get a built environment, so the fixture binary's own variables
      // reach them through the operator's passthrough list.
      env: { ...environment, HARVEY_CLIENT_ENV_PASSTHROUGH: PREFLIGHT_BINARY_VARIABLES, HARVEY_CORPUS_PHASE_CACHE_DIR: cache, HARVEY_PREFLIGHT_TRACE: trace, ...extraEnvironment },
    });
    let settle!: (result: InvocationResult) => void;
    const result = new Promise<InvocationResult>((resolve) => { settle = resolve; });
    let observeFirstByte!: (observed: boolean) => void;
    const firstByte = new Promise<boolean>((resolve) => { observeFirstByte = resolve; });
    const startedAt = Date.now();
    let lastOutputAt = startedAt;
    const invocation: TrackedInvocation = {
      child, result, firstByte, finished: false,
      progress: () => `Interrupted corpus preflight CLI (pid ${child.pid}, ${(Date.now() - startedAt) / 1000}s elapsed, ${(Date.now() - lastOutputAt) / 1000}s since output)\nstdout tail:\n${stdout.slice(-2_000)}\nstderr tail:\n${stderr.slice(-6_000)}`,
    };
    // The outer CLI owns scanner children. A detached group lets test teardown terminate only this
    // invocation and await it before the shared disposable fixture directories are removed.
    let stdout = "";
    let stderr = "";
    let outputBytes = 0;
    let settled = false;
    let observedFirstByte = false;
    const finish = (status: number | null, cause = "") => {
      if (settled) return;
      settled = true;
      if (!observedFirstByte) observeFirstByte(false);
      invocation.finished = true;
      settle({ status, stdout, stderr: `${stderr}${cause}` });
    };
    const retain = (kind: "stdout" | "stderr") => (chunk: Buffer) => {
      lastOutputAt = Date.now();
      if (!observedFirstByte) {
        observedFirstByte = true;
        observeFirstByte(true);
      }
      outputBytes += chunk.length;
      if (outputBytes > 8 * 1024 * 1024) {
        // Fire and forget: a refusal here resurfaces from terminateAndReap, which signals again.
        void signalOwnedInvocation(invocation, "SIGKILL").catch(() => undefined);
        finish(null, "\npreflight CLI output exceeded 8 MiB\n");
        return;
      }
      if (kind === "stdout") stdout += chunk.toString("utf8");
      else stderr += chunk.toString("utf8");
    };
    child.stdout.on("data", retain("stdout"));
    child.stderr.on("data", retain("stderr"));
    child.once("error", (error) => finish(null, `\n${error.message}\n`));
    child.once("close", (code) => finish(code));
    activeInvocations.add(invocation);
    // GitLab #1757: the bound's decisions (a failed or empty sample is never a stall) live in the
    // support module, where a light test drives them.
    const meter = new GroupCpuMeter(child.pid ?? 0);
    const stopWatching = watchCpuBound({
      limits: { budgetMs: cpuBudgetMs, stallMs: CPU_STALL_MS, wallCeilingMs: WALL_BACKSTOP_MS },
      meter,
      onBound: (_kind, cause) => {
        boundHitCap.hit();
        void signalOwnedInvocation(invocation, "SIGKILL").catch(() => undefined);
        finish(null, `\npreflight CLI ${cause}\n`);
      },
    });
    const completed = await result.finally(stopWatching);
    // The figures the MEASURED table above is built from (GitLab #1763); sampled CPU was a lower bound on macOS until #1744 (python3 helper), and still is when python3 is absent.
    measuredInvocations += 1;
    console.info(`[preflight-measure] #${measuredInvocations} ${(measureLabel ?? expect.getState().currentTestName ?? "(hook)").replaceAll(" > ", " / ")} :: ${[...flags, ...(install ? [] : ["(no install)"]), ...(extraEnvironment.HARVEY_CORPUS_EXTERNAL_STATE_MODE ? [`mode=${extraEnvironment.HARVEY_CORPUS_EXTERNAL_STATE_MODE}`] : [])].join(" ") || "(no flags)"} | cpu_ms=${meter.total} wall_ms=${Date.now() - startedAt}`);
    await terminateAndReap(invocation);
    activeInvocations.delete(invocation);
    return {
      ...completed,
      output: `${completed.stdout}\n${completed.stderr}`,
      children: existsSync(trace) ? readFileSync(trace, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as ExternalInvocation) : [],
    };
  }

  const copyCache = (source = seedCache): string => {
    const cache = temporary("harvey-preflight-cache-copy-");
    cpSync(source, cache, { recursive: true });
    return cache;
  };

  beforeAll(async () => {
    const fixtureRoot = temporary("harvey-preflight-inputs-");
    const target = join(fixtureRoot, "target");
    targetRepository = target;
    mkdirSync(target);
    writeFileSync(join(target, "package.json"), `${JSON.stringify({ name: "cache-preflight-fixture", version: "1.0.0", private: true, license: "MIT", scripts: { test: "node --test" } })}\n`);
    writeFileSync(join(target, "package-lock.json"), `${JSON.stringify({ name: "cache-preflight-fixture", version: "1.0.0", lockfileVersion: 3, requires: true, packages: { "": { name: "cache-preflight-fixture", version: "1.0.0", license: "MIT" } } })}\n`);
    writeFileSync(join(target, "index.ts"), 'console.log("cache preflight fixture");\n');
    writeFileSync(join(target, "index.test.ts"), 'import { test } from "node:test";\nimport { strictEqual } from "node:assert";\ntest("compares actual values", () => strictEqual(1 + 1, 2));\n');
    mkdirSync(join(target, "nested"));
    cpSync(join(target, "package.json"), join(target, "nested", "package.json"));
    cpSync(join(target, "package-lock.json"), join(target, "nested", "package-lock.json"));
    writeFileSync(join(target, "nested", "index.ts"), 'console.log("independent nested quality root");\n');
    for (const args of [["init", "-q"], ["add", "."], ["-c", "user.name=Cache fixture", "-c", "user.email=cache@example.invalid", "commit", "-qm", "Pin offline cache fixture"]]) execFileSync("git", ["-C", target, ...args]);
    const commit = execFileSync("git", ["-C", target, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    writeFileSync(join(target, "unrelated.lock"), "untracked working state\n");
    writeFileSync(join(target, ".git", "census.lock"), "untracked Git state\n");
    const targets = join(fixtureRoot, "targets.json");
    const advisories = join(fixtureRoot, "advisories");
    mkdirSync(advisories);
    // Capture the same pinned, prepared population as the shipping snapshot CLI. Raw working
    // trees also contain untracked inputs and transient Git locks that replay never receives.
    const snapshotRoot = temporary("harvey-preflight-snapshot-inputs-");
    const snapshotCache = join(snapshotRoot, "cache");
    mkdirSync(snapshotCache);
    execFileSync("git", ["clone", "--quiet", "--no-hardlinks", target, join(snapshotCache, "fixture__cache-target")]);
    const prepared = prepareCurrentMechanicalTarget({
      target: { slug: "fixture-first", repo: "fixture/cache-target", commit },
      checkoutDir: join(snapshotRoot, "checkout"),
      preparedDir: join(snapshotRoot, "prepared"),
      cloneCacheDir: snapshotCache,
      verifyRemote: false,
    });
    const { result, assessment } = runOsvScanner(prepared.preparedDir);
    assertPreparedTargetUnchanged(prepared);
    expect(assessment.inventory.inputs.map(({ path, sha256 }) => ({ path, sha256 }))).toEqual(
      ["nested/package-lock.json", "nested/package.json", "package-lock.json", "package.json"].map((path) => ({
        path, sha256: createHash("sha256").update(readFileSync(join(target, path))).digest("hex"),
      })),
    );
    const bytes = gzipSync(JSON.stringify({ schema: 1, result, assessment }));
    writeFileSync(join(advisories, "fixture.osv.json.gz"), bytes);
    writeFileSync(join(advisories, "manifest.json"), JSON.stringify({ schema: 2, targets: Object.fromEntries(["fixture-first", "fixture-later"].map((slug) => [slug, {
      file: "fixture.osv.json.gz", sha256: createHash("sha256").update(bytes).digest("hex"), targetCommit: commit,
      capturedAt: "2026-01-01T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z", osvScannerVersion: "fixture-osv-1",
    }])) }));
    // The registry integrity capture the snapshot-mode run replays (GitLab #1556): the fixture's
    // lockfiles carry no advisory, so an empty answer set is the complete capture.
    const registryIntegrity = join(fixtureRoot, "registry-integrity");
    mkdirSync(registryIntegrity);
    const integrityBytes = gzipSync(JSON.stringify({ schema: 1, capturedAt: "2026-01-01T00:00:00Z", registry: "https://registry.npmjs.org", integrity: {} }));
    writeFileSync(join(registryIntegrity, "fixture.registry-integrity.json.gz"), integrityBytes);
    writeFileSync(join(registryIntegrity, "manifest.json"), JSON.stringify({ schema: 1, targets: Object.fromEntries(["fixture-first", "fixture-later"].map((slug) => [slug, {
      file: "fixture.registry-integrity.json.gz", sha256: createHash("sha256").update(integrityBytes).digest("hex"), targetCommit: commit, capturedAt: "2026-01-01T00:00:00Z",
    }])) }));
    // The detect-only consumer does not recognize strictEqual as a supported assertion;
    // its one assertion-free-suite finding is retained by both cache passes.
    writeFileSync(targets, JSON.stringify(["fixture-first", "fixture-later"].map((slug) => ({ slug, repo: "fixture/cache-target", commit, modules: { M4: { counted: 0, total: 0 }, M8: { counted: 1, total: 1 }, "M1-boundary": { counted: 0, total: 0 } }, ...(slug === "fixture-later" ? { scanRoots: { "M5-knip": "nested" } } : {}) }))));
    const registry = registryFixture(join(fixtureRoot, "registry"));
    const bin = join(fixtureRoot, "bin");
    mkdirSync(bin);
    // Reuse only V8's bytecode for unchanged module bytes. Every scanner still starts its real
    // CLI and recomputes findings. The launcher reaches tools inside quality's bounded PATH
    // without widening its production environment allowlist; the whole cache is suite-owned.
    const compileCache = join(fixtureRoot, "node-compile-cache");
    const nodeLauncher = join(bin, "node");
    const shellQuote = (value: string): string => `'${value.replaceAll("'", "'\\''")}'`;
    writeFileSync(nodeLauncher, `#!/bin/sh\nexport NODE_COMPILE_CACHE=${shellQuote(compileCache)}\nexec ${shellQuote(process.execPath)} "$@"\n`);
    chmodSync(nodeLauncher, 0o755);
    // Copy before chmod: a test must never mutate committed fixture permissions or a shared tool.
    const binary = join(bin, "binary.mjs");
    cpSync(join(fixtures, "binary.mjs"), binary);
    symlinkSync(join(root, "node_modules"), join(fixtureRoot, "node_modules"), "dir");
    chmodSync(binary, 0o755);
    for (const name of ["semgrep", "gitleaks", "trufflehog", "osv-scanner"]) symlinkSync(binary, join(bin, name));
    environment = {
      ...process.env,
      pnpm_config_verify_deps_before_run: "false",
      PATH: `${bin}:${process.env.PATH}`,
      NODE_COMPILE_CACHE: compileCache,
      HARVEY_PREFLIGHT_TARGETS: targets,
      HARVEY_PREFLIGHT_ADVISORIES: advisories,
      HARVEY_PREFLIGHT_REGISTRY_INTEGRITY: registryIntegrity,
      HARVEY_CORPUS_EXTERNAL_STATE_MODE: "live",
      HARVEY_CURRENT_MECHANICAL_READINESS: "0",
      HARVEY_SEMGREP_REGISTRY_SNAPSHOT_MODE: "reuse",
      HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR: registry,
      HARVEY_CORPUS_CACHE_DIR: join(fixtureRoot, "clone-cache"),
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: `url.file://${target}.insteadOf`,
      GIT_CONFIG_VALUE_0: "https://github.com/fixture/cache-target",
    };
    seedCache = temporary("harvey-preflight-seed-");
    measureLabel = "main seed hook";
    const seeded = await invoke(seedCache);
    measureLabel = undefined;
    seedOutput = seeded.output;
    expect(seeded.status, seeded.output).toBe(0);
    expect(targetScans(seeded.children).some((child) => child.binary === "semgrep")).toBe(true);
    expect(seeded.output).toContain("CACHE MISS semgrep family");
    expect(seeded.output).toContain("CACHE MISS quality-scan");
  }, WALL_BACKSTOP_MS);

  afterEach(async ({ task }) => {
    if (task.result?.state === "fail") reportInterruptedInvocations();
    await reapActiveInvocations();
  });

  afterAll(async () => {
    reportInterruptedInvocations();
    await reapActiveInvocations();
    directories.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
  });

  it("emits completion only at the real scorer's successful exit and invalidates it before a failed retry", async () => {
    const cache = copyCache();
    const producer = { HARVEY_CORPUS_CACHE_JOB_ID: "107531560982", HARVEY_CORPUS_CACHE_JOB_NAME: "corpus shard 1", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_RUN_ID: "35968096776", GITHUB_RUN_ATTEMPT: "1", GITHUB_SHA: "a".repeat(40), HARVEY_CORPUS_CACHE_RUN_HEAD_SHA: "a".repeat(40) };
    const success = await invoke(cache, ["--shard", "1/4"], producer);
    expect(success.status, success.output).toBe(0);
    const receiptPath = join(cache, "shard1", "scoring-complete.json");
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8")) as { policy: string; producer: Record<string, string>; scorecard: { rows: Array<{ pass: boolean }>; findings: Record<string, unknown> } };
    expect(receipt.policy).toBe("completed-scoring-v1");
    expect(receipt.producer).toEqual({ event: "push", ref: "refs/heads/main", runId: "35968096776", runAttempt: "1", headSha: "a".repeat(40), runHeadSha: "a".repeat(40), jobId: "107531560982", jobName: "corpus shard 1" });
    expect(receipt.scorecard.rows.length).toBeGreaterThan(0);
    expect(receipt.scorecard.rows.every((row) => row.pass)).toBe(true);
    expect(Object.keys(receipt.scorecard.findings)).toEqual(["fixture-first"]);
    const staleManifest = join(cache, "shard1", "transport-provenance.json");
    writeFileSync(staleManifest, "prior transport manifest");
    const changedTargets = join(temporary("harvey-incomplete-scoring-"), "targets.json");
    const targetDefinitions = JSON.parse(readFileSync(environment.HARVEY_PREFLIGHT_TARGETS!, "utf8")) as Array<{ slug: string; modules: { M4: { counted: number } } }>;
    targetDefinitions.find((target) => target.slug === "fixture-first")!.modules.M4.counted = 1;
    writeFileSync(changedTargets, JSON.stringify(targetDefinitions));
    const failed = await invoke(cache, ["--shard", "1/4"], { ...producer, GITHUB_RUN_ATTEMPT: "2", HARVEY_PREFLIGHT_TARGETS: changedTargets });
    expect(failed.status, failed.output).toBe(1);
    expect(failed.output).toContain("DRIFT");
    expect(existsSync(receiptPath)).toBe(false);
    expect(existsSync(staleManifest)).toBe(false);
  }, WALL_BACKSTOP_MS);

  it.each([
    ["fixture-first", 22],
    ["fixture-later", 23],
  ] as const)("compares every eligible family, phase and scanner for %s after a same-input local seed", async (slug, expectedCount) => {
    const before = artifacts(seedCache);
    const result = await invoke(copyCache(), ["--force-cold-cache", "--target", slug]);
    expect(result.status, result.output).toBe(0);
    const expected = before.flatMap(({ path, value }) => {
      const component = value.schema === 10 && value.family && value.output ? `semgrep family ${String(value.family)}`
        : value.schema === 5 && value.phase ? String(value.phase)
          : value.schema === 2 && value.scanner ? String(value.scanner) : undefined;
      const artifactSlug = path.startsWith(join(seedCache, "shard1")) ? "fixture-first" : "fixture-later";
      return component ? [`${artifactSlug}: CACHE VERIFY ${component} ${String(value.key).slice(0, 12)}`] : [];
    });
    expect(expected).toHaveLength(45);
    expect(new Set(expected).size).toBe(45);
    const selected = expected.filter((line) => line.startsWith(`${slug}: `));
    expect(selected).toHaveLength(expectedCount);
    const shard = slug === "fixture-first" ? "shard1" : "shard2";
    expect(new Set(before.filter(({ path, value }) => path.startsWith(join(seedCache, shard)) && value.schema === 2).map(({ value }) => value.scanner)))
      .toEqual(new Set(["detect-static", "quality-scan", "mutation-detect-only"]));
    const compared = [...result.output.matchAll(/^ {2}(fixture-(?:first|later): CACHE VERIFY .+? [a-f0-9]{12}):/gm)].map((match) => match[1]!);
    expect(compared.sort()).toEqual(selected.sort());
    expect(new Set(before.filter(({ value }) => value.schema === 2).map(({ value }) => value.scanner)))
      .toEqual(new Set(["detect-static", "quality-scan", "mutation-detect-only"]));
    expect(result.output).not.toContain("CACHE MISS semgrep family");
    expect(seedOutput).not.toContain("CACHE VERIFY");
    expect(result.output).toContain("Live provider phases and dependency installation are not cache-equivalence proof");
    expect(result.children.some((child) => child.binary === "trufflehog")).toBe(true);
  }, WALL_BACKSTOP_MS);

  it("kills an invocation that spends more CPU than its budget and names the budget (#1599)", async () => {
    const bounded = await invoke(copyCache(), ["--force-cold-cache"], {}, true, 1_000);
    expect(bounded.status, bounded.output).toBeNull();
    expect(bounded.output).toContain("used its 1000ms CPU budget");
  }, WALL_BACKSTOP_MS);

  it("rejects absent seeds before any family or provider scan", async () => {
    const result = await invoke(temporary("harvey-preflight-empty-"), ["--force-cold-cache"]);
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("fixture-first: forced-cold cache preflight rejected before scan execution");
    expect(result.output).toContain("semgrep-family:");
    expect(result.output).toContain("missing:");
    expect(result.output).toContain("without --force-cold-cache");
    expect(result.children.some(isRegistryValidation), JSON.stringify(result.children, null, 2)).toBe(true);
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  describe("snapshot phase consumers", () => {
    let snapshotSeed: string;
    const flags = ["--target", "fixture-first"];
    const snapshot = { HARVEY_CORPUS_EXTERNAL_STATE_MODE: "snapshot" };

    beforeAll(async () => {
      snapshotSeed = temporary("harvey-preflight-snapshot-cache-");
      measureLabel = "snapshot seed hook";
      const seeded = await invoke(snapshotSeed, flags, snapshot);
      measureLabel = undefined;
      expect(seeded.status, seeded.output).toBe(0);
    }, WALL_BACKSTOP_MS);

    it("compares the additional reproducible phase consumers in snapshot mode", async () => {
      const result = await invoke(copyCache(snapshotSeed), [...flags, "--force-cold-cache"], snapshot);
      expect(result.status, result.output).toBe(0);
      expect(result.output).toContain("CACHE VERIFY secrets-history");
      expect(result.output).toContain("CACHE VERIFY dependency-advisory");
      expect(result.children.some((child) => child.binary === "trufflehog")).toBe(false);
    }, WALL_BACKSTOP_MS);

    it("rejects a missing snapshot advisory seed before any scan", async () => {
      const cache = copyCache(snapshotSeed);
      rmSync(join(cache, "shard1", "dependency-advisory"), { recursive: true });
      const missing = await invoke(cache, [...flags, "--force-cold-cache"], snapshot);
      expect(missing.status, missing.output).not.toBe(0);
      expect(missing.output).toContain("mechanical-phase:dependency-advisory: missing:");
      expect(targetScans(missing.children)).toEqual([]);
    }, WALL_BACKSTOP_MS);
  });

  it("checks a later target before scanning any earlier target", async () => {
    const cache = copyCache();
    rmSync(join(cache, "shard2"), { recursive: true });
    const result = await invoke(cache, ["--force-cold-cache"]);
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("fixture-later: forced-cold cache preflight rejected");
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  it("rejects physically changed Harvey source through the production implementation builder", async () => {
    const changedRoot = temporary("harvey-preflight-changed-source-");
    for (const path of ["src", "tools", "report-template", "package.json", "pnpm-lock.yaml", "audit-execution-log.json"]) cpSync(join(root, path), join(changedRoot, path), { recursive: true });
    symlinkSync(join(root, "node_modules"), join(changedRoot, "node_modules"), "dir");
    const path = join(changedRoot, "src", "scan", "mechanical.ts");
    writeFileSync(path, `${readFileSync(path, "utf8")}\n// physically changed implementation input\n`);
    const result = await invoke(copyCache(), ["--force-cold-cache"], { HARVEY_PREFLIGHT_CLI_ROOT: changedRoot });
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("identity.implementation");
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  it("rejects a changed observed tool version before execution", async () => {
    const changedBin = temporary("harvey-preflight-changed-tool-");
    const binary = join(changedBin, "binary.mjs");
    const semgrep = join(changedBin, "semgrep");
    cpSync(join(fixtures, "binary.mjs"), binary);
    chmodSync(binary, 0o755);
    symlinkSync(binary, semgrep);
    symlinkSync(join(root, "node_modules"), join(changedBin, "node_modules"), "dir");
    const observedVersion = () => execFileSync(semgrep, ["--version"], { env: environment, encoding: "utf8" }).trim();
    expect(observedVersion()).toBe("semgrep fixture-1");
    // Warm this exact path, then change its bytes: V8 reuse must not preserve the prior tool
    // behavior, and the production version probe must still reject its now-incompatible seed.
    writeFileSync(binary, readFileSync(binary, "utf8").replace('?? "fixture-1"', '?? "fixture-2"'));
    expect(observedVersion()).toBe("semgrep fixture-2");
    const result = await invoke(copyCache(), ["--force-cold-cache"], { PATH: `${changedBin}:${environment.PATH}` });
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("identity.externalInputs.semgrep");
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  it("rejects changed materialized configuration and planned ownership identities", async () => {
    const registry = registryFixture(temporary("harvey-preflight-changed-config-"), "changed configuration input");
    const result = await invoke(copyCache(), ["--force-cold-cache"], { HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR: registry });
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("identity.externalInputs.registryPacks");
    expect(result.output).toContain("identity.rules");
    expect(result.output).toContain("identity.plannedExecution");
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  it("rejects a changed later target pin/tree before scanning the earlier pin", async () => {
    writeFileSync(join(targetRepository, "new-source.ts"), 'console.log("changed target input");\n');
    execFileSync("git", ["-C", targetRepository, "add", "new-source.ts"]);
    execFileSync("git", ["-C", targetRepository, "-c", "user.name=Cache fixture", "-c", "user.email=cache@example.invalid", "commit", "-qm", "Move disposable target pin"]);
    const commit = execFileSync("git", ["-C", targetRepository, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    const targets = JSON.parse(readFileSync(environment.HARVEY_PREFLIGHT_TARGETS!, "utf8")) as Array<{ slug: string; commit: string }>;
    targets[1]!.commit = commit;
    const input = join(temporary("harvey-preflight-moved-pin-"), "targets.json");
    writeFileSync(input, JSON.stringify(targets));
    const result = await invoke(copyCache(), ["--force-cold-cache"], { HARVEY_PREFLIGHT_TARGETS: input });
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("fixture-later: forced-cold cache preflight rejected");
    expect(result.output).toContain("identity.targetRevision");
    expect(result.output).toContain("identity.targetTree");
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  it.each(["snapshot", "live-verify"])("rejects a changed %s mode with the exact mismatching option component", async (mode) => {
    const result = await invoke(copyCache(), ["--force-cold-cache"], { HARVEY_CORPUS_EXTERNAL_STATE_MODE: mode });
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("identity.externalInputs.options");
    expect(targetScans(result.children)).toEqual([]);
  }, WALL_BACKSTOP_MS);

  it("rejects a malformed exact-address family artifact before expensive execution", async () => {
    const cache = copyCache();
    const family = artifacts(cache).find(({ value }) => value.schema === 10 && value.family && value.output)!;
    writeFileSync(family.path, "{corrupt");
    const result = await invoke(cache, ["--force-cold-cache"]);
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain(`semgrep-family:${String(family.value.family)}: invalid:`);
    expect(targetScans(result.children)).toEqual([]);
    expect(readFileSync(family.path, "utf8")).toBe("{corrupt");
  }, WALL_BACKSTOP_MS);

  it("rejects a missing eligible quality seed after real preparation and before mechanical scanning", async () => {
    const cache = copyCache();
    for (const { path, value } of artifacts(cache)) if (value.schema === 2 && value.scanner === "quality-scan") rmSync(path);
    const result = await invoke(cache, ["--force-cold-cache"]);
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain('corpus-scanner:quality-scan {"root":".","install":true}: missing:');
    expect(targetScans(result.children)).toEqual([]);
    expect(result.output).not.toContain("SCANNER quality-scan —");
  }, WALL_BACKSTOP_MS);

  it("checks the scoped quality consumer at its own real preparation boundary", async () => {
    const cache = copyCache();
    const qualityKeys = [...seedOutput.matchAll(/fixture-later: CACHE MISS quality-scan ([a-f0-9]+)/g)].map((match) => match[1]!);
    expect(qualityKeys).toHaveLength(2);
    const scoped = artifacts(cache).find(({ value }) => value.schema === 2 && value.scanner === "quality-scan" && String(value.key).startsWith(qualityKeys[1]!))!;
    rmSync(scoped.path);
    // This assertion concerns fixture-later's root and nested quality consumers. Selecting that
    // target retains both real preparation boundaries without spending this test's budget on the
    // independent fixture-first scan that the population-wide tests already cover.
    const result = await invoke(cache, ["--force-cold-cache", "--target", "fixture-later"]);
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain('corpus-scanner:quality-scan {"root":"nested","install":true}: incompatible:');
    expect(result.output).toContain("identity.externalInputs.targetConfig");
    expect(result.output).toContain("CACHE VERIFY quality-scan");
    expect(result.output).not.toContain(`CACHE MISS quality-scan ${qualityKeys[1]}`);
  }, WALL_BACKSTOP_MS);

  describe("source scanner population without dependency installation", () => {
    let sourceSeed: string;

    beforeAll(async () => {
      sourceSeed = temporary("harvey-preflight-without-install-");
      measureLabel = "no-install seed hook";
      const seeded = await invoke(sourceSeed, [], {}, false);
      measureLabel = undefined;
      expect(seeded.status, seeded.output).toBe(0);
    }, WALL_BACKSTOP_MS);

    it("plans eligible source scanners across the population without installing dependencies", async () => {
      const verified = await invoke(copyCache(sourceSeed), ["--force-cold-cache"], {}, false);
      expect(verified.status, verified.output).toBe(0);
      expect(verified.output).toContain("CACHE PREFLIGHT EXCLUDED quality-scan");
      expect(verified.output).toContain("CACHE VERIFY detect-static");
      expect(verified.output).toContain("CACHE VERIFY mutation-detect-only");
    }, WALL_BACKSTOP_MS);

    it("rejects a missing later source scanner seed across the uninstalled population", async () => {
      const cache = copyCache(sourceSeed);
      rmSync(join(cache, "shard2", "corpus-scanners", "mutation-detect-only"), { recursive: true });
      const missing = await invoke(cache, ["--force-cold-cache"], {}, false);
      expect(missing.status, missing.output).not.toBe(0);
      expect(missing.output).toContain("fixture-later: forced-cold cache preflight rejected");
      expect(missing.output).toContain("corpus-scanner:mutation-detect-only");
      expect(targetScans(missing.children)).toEqual([]);
    }, WALL_BACKSTOP_MS);
  });

  it("keeps physically changed fresh family output red after a valid preflight", async () => {
    const result = await invoke(copyCache(), ["--force-cold-cache"], { HARVEY_PREFLIGHT_CHANGED_OUTPUT: "1" });
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain("forced-cold output differs from cached artifact");
    expect(targetScans(result.children).some((child) => child.binary === "semgrep")).toBe(true);
  }, WALL_BACKSTOP_MS);

  // Bounded census of the cancellation fixture (src/__fixtures__/corpus-cache-preflight/binary.mjs,
  // HARVEY_PREFLIGHT_HANG branch) and this test, GitLab #1392. Each path, and the control that owns it:
  //   Producer, 3 paths. (P1) writeRecord stages `${record}.tmp` and renames it over the record: the
  //     JSON.parse of `first` and the final unchanged-record read. (P2) beat 2 with the staged-write
  //     marker stops halfway through the staged file: the `${record}.writing` marker contents and the
  //     SyntaxError on the staged file. (P3) the 10 ms setInterval beats after P1: the final
  //     unchanged-record read after reaping.
  //   Readiness, 4 paths. (R1) the SIGTERM handler is installed before the descendant spawns. No
  //     control here distinguishes it: the test passes whether the tool dies on SIGTERM or SIGKILL.
  //     (R2) the descendant writes `${record}.descendant-ready` and then sends its pid and nonce over
  //     IPC: the readinessNonce and descendant pid assertions. (R3, R4) the descendant fails readiness
  //     (exit or error before the message, or a wrong pid or nonce): the fixture throws before any
  //     record exists, so the test fails at waitForFile, at once if the CLI exits and at the test
  //     timeout if it does not.
  //   Cancellation, 2 paths. (C1) terminateAndReap sends SIGTERM to the detached CLI group, waits
  //     250 ms and then sends SIGKILL, reaching the tool and descendant in that group: ESRCH for both
  //     pids. (C2) the cancelled CLI does not leave the prior cache proofs in place: the two
  //     existsSync(false) assertions.
  //   Consumer, 3 paths. (K1) waitForFile for the record and the marker, bound by the CLI staying
  //     alive. (K2) the receipt fields: version, beat 1, distinct live pids and the readiness nonce.
  //     (K3) the post-reap read, 75 ms (more than 7 beat periods) after both pids are gone.
  // Physical mutations, MEASURED 2026-10-22 against this test; results are in the #1392 merge request:
  // in-place publication (P1), receipt without pids (K2) and beat 1 before readiness (R2).
  it("reaps a cancelled CLI group before its disposable tool fixture can write again", async () => {
    const record = join(temporary("harvey-preflight-cancel-record-"), "lifecycle.json");
    const stagedWrite = `${record}.writing`;
    const cache = temporary("harvey-preflight-cancel-cache-");
    mkdirSync(join(cache, "shard1"));
    for (const name of ["scoring-complete.json", "transport-provenance.json"]) writeFileSync(join(cache, "shard1", name), "previous producer proof");
    const pending = invoke(cache, [], {
      HARVEY_PREFLIGHT_HANG: "semgrep",
      HARVEY_PREFLIGHT_CANCEL_RECORD: record,
      HARVEY_PREFLIGHT_CANCEL_STAGED_WRITE: stagedWrite,
    });
    const invocation = [...activeInvocations][0];
    expect(invocation).toBeDefined();
    expect(await invocation!.firstByte).toBe(true);
    await waitForFile(record, invocation!);
    await waitForFile(stagedWrite, invocation!);
    const first = readFileSync(record, "utf8");
    const receipt = JSON.parse(first) as { version: number; toolPid: number; descendantPid: number; readinessNonce?: string; beat: number };
    expect(receipt.version).toBe(1);
    expect(receipt.beat).toBe(1);
    const { toolPid, descendantPid } = receipt;
    // Ordering, not just presence: the nonce exists only after the descendant is ready and is known
    // to the tool only once the readiness message arrives, so beat 1 carrying it was published after.
    const ready = JSON.parse(readFileSync(`${record}.descendant-ready`, "utf8")) as { pid: number; nonce: string };
    expect(ready.pid).toBe(descendantPid);
    expect(receipt.readinessNonce, "receipt beat 1 was published before the descendant's readiness message").toBe(ready.nonce);
    expect(Number.isSafeInteger(toolPid) && toolPid > 1).toBe(true);
    expect(Number.isSafeInteger(descendantPid) && descendantPid > 1).toBe(true);
    expect(toolPid).not.toBe(descendantPid);
    expect(toolPid).not.toBe(process.pid);
    expect(descendantPid).not.toBe(process.pid);
    expect(process.kill(toolPid, 0)).toBe(true);
    expect(process.kill(descendantPid, 0)).toBe(true);
    const staged = JSON.parse(readFileSync(stagedWrite, "utf8")) as { staged: string; beat: number };
    expect(staged).toEqual({ staged: `${record}.tmp`, beat: 2 });
    expect(() => JSON.parse(readFileSync(staged.staged, "utf8"))).toThrow(SyntaxError);
    await terminateAndReap(invocation!);
    const result = await pending;
    expect(result.status, result.output).not.toBe(0);
    expect(existsSync(join(cache, "shard1", "scoring-complete.json"))).toBe(false);
    expect(existsSync(join(cache, "shard1", "transport-provenance.json"))).toBe(false);
    expect(() => process.kill(toolPid, 0)).toThrow(expect.objectContaining({ code: "ESRCH" }));
    expect(() => process.kill(descendantPid, 0)).toThrow(expect.objectContaining({ code: "ESRCH" }));
    await wait(75);
    expect(readFileSync(record, "utf8")).toBe(first);
  }, WALL_BACKSTOP_MS);

  it.each(["phase", "scanner"])("compares %s semantic output rather than accepting a validated artifact alone", async (kind) => {
    const cache = copyCache();
    const row = artifacts(cache).find(({ value }) => kind === "phase" ? value.schema === 5 && value.phase === "configuration" : value.schema === 2 && value.scanner === "detect-static")!;
    (row.value.scope as { description: string }).description += " physically changed seed scope";
    row.value.payloadDigest = kind === "phase"
      ? mechanicalPhasePayloadDigest(row.value as unknown as Parameters<typeof mechanicalPhasePayloadDigest>[0])
      : createHash("sha256").update(stable({ findings: row.value.findings, scope: row.value.scope })).digest("hex");
    writeFileSync(row.path, JSON.stringify(row.value));
    const result = await invoke(cache, ["--force-cold-cache"]);
    expect(result.status, result.output).not.toBe(0);
    expect(result.output).toContain(`${kind === "phase" ? "configuration" : "detect-static"}: forced-cold result differs`);
    expect(targetScans(result.children).some((child) => child.binary === "semgrep")).toBe(true);
  }, WALL_BACKSTOP_MS);
});

it("does not turn an empty preflight or a missing comparison into success", () => {
  expect(() => assertCorpusCachePreflight("empty", [])).toThrow("no eligible cache comparisons were planned");
  expect(() => assertCorpusCachePreflight("missing", [{ component: "semgrep-family:auth", status: "missing", reason: "no seed" }])).toThrow("semgrep-family:auth: missing: no seed");
});

it("does not let a target scan borrow the registry-validator exemption", () => {
  const validation: ExternalInvocation = {
    binary: "semgrep",
    args: [
      "scan",
      ...registryValidationConfigNames.flatMap((name) => ["--config", `/receipt/${name}`]),
      "--json", "--strict", "--metrics", "off", "--disable-version-check", "/empty-validator-target",
    ],
    cwd: "/empty-validator-target",
    targetIsCwd: true,
    targetEntries: [],
  };
  expect(targetScans([validation])).toEqual([]);
  for (const illicit of [
    { ...validation, targetIsCwd: false },
    { ...validation, targetEntries: ["target-source.ts"] },
    { ...validation, args: validation.args.with(2, "/receipt/target-rule.yml") },
    { ...validation, args: validation.args.filter((arg) => arg !== "--strict") },
  ]) {
    expect(targetScans([illicit]), JSON.stringify(illicit)).toEqual([illicit]);
  }
});

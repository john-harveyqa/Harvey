// GitLab #3778: `test-deps plan`, `shard` and `merge` as the hosted jobs run them, over a repository of this test's own,
// so what the verdict accepts is what vitest ran and not what a helper was told.
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { buildManifest, emptyEdges, manifestJson, parseManifest } from "../test-deps.js";
import type { ShardPlan, ShardRecord } from "../test-shards.js";
import { cleanCiEnv } from "./ci-context-test-support.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const created: string[] = [];
afterEach(() => { for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const CONTROL = ["src/ci-liveness.test.ts", "src/scored-gates.test.ts"];
const TESTS = ["src/a.test.ts", "src/b.test.ts", "src/child.test.ts", ...CONTROL];
const SUCCESS = JSON.stringify({ "verify-plan": { result: "success" }, "verify-shard": { result: "success" }, "verify-static": { result: "success" } });

/** A repository whose trace meets the manifest's controls: two tests that read .gitlab-ci.yml, a read only a child makes, and a source read as data. */
function repository(): { root: string; git: (...args: string[]) => string; ran: () => string[]; pr: Record<string, string>; main: Record<string, string>; cli: (args: string[], env: Record<string, string>) => { code: number | null; stdout: string; stderr: string }; records: () => ShardRecord[]; plan: () => ShardPlan } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-test-deps-shards-")));
  created.push(root);
  symlinkSync(join(ROOT, "node_modules"), join(root, "node_modules"));
  const log = join(root, "ran.log");
  const write = (path: string, text: string): void => { mkdirSync(dirname(join(root, path)), { recursive: true }); writeFileSync(join(root, path), text); };
  const test = (path: string, body: string): void => write(path, `import { execFileSync } from "node:child_process";\nimport { appendFileSync, readFileSync } from "node:fs";\nimport { expect, it } from "vitest";\nit("runs", () => {\n  appendFileSync(${JSON.stringify(log)}, ${JSON.stringify(`${path}\n`)});\n  ${body}\n});\n`);
  write(".gitignore", "node_modules\nran.log\nevent-*.json\n.harvey-verify/\n");
  write("package.json", '{ "type": "module" }\n');
  write(".gitlab-ci.yml", "stages: [test]\n");
  write("vitest.config.ts", "export default { test: { include: [\"src/**/*.test.ts\"] } };\n");
  write("tools/test-deps.vitest.config.ts", `export default { test: { include: ["src/**/*.test.ts"], setupFiles: [${JSON.stringify(join(ROOT, "tools", "test-deps-trace-setup.ts"))}] } };\n`);
  for (const data of ["src/data.ts", "src/only-a-child.ts", "src/other.ts"]) write(data, "export const value = 1;\n");
  write("src/child.mjs", 'import { readFileSync } from "node:fs";\nreadFileSync(new URL("./only-a-child.ts", import.meta.url));\n');
  test("src/a.test.ts", 'expect(readFileSync("src/data.ts", "utf8")).toContain("value");');
  test("src/b.test.ts", 'expect(readFileSync("src/other.ts", "utf8")).toContain("value");');
  test("src/child.test.ts", 'execFileSync(process.execPath, ["src/child.mjs"]);');
  for (const path of CONTROL) test(path, 'readFileSync(".gitlab-ci.yml", "utf8");');
  const git = (...args: string[]): string => {
    const result = spawnSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", ...args], { cwd: root, encoding: "utf8" });
    if (result.status !== 0) throw new Error(`git ${args[0]} failed: ${result.stderr}`);
    return result.stdout.trim();
  };
  git("init", "-q");
  git("add", "-A");
  git("commit", "-q", "-m", "fixture");
  const event = (name: string, extra: Record<string, unknown>): string => {
    writeFileSync(join(root, `event-${name}.json`), JSON.stringify({ repository: { default_branch: "main" }, ...extra }));
    return join(root, `event-${name}.json`);
  };
  const pr = { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "pull_request", GITHUB_REF: "refs/pull/1/merge", GITHUB_EVENT_PATH: event("pr", { pull_request: { base: { sha: git("rev-parse", "HEAD") } } }) };
  const main = { CI: "true", GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "push", GITHUB_REF: "refs/heads/main", GITHUB_EVENT_PATH: event("push", {}) };
  const cli = (args: string[], env: Record<string, string>) => {
    const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "test-deps.ts"), ...args, "--root", root], { cwd: root, encoding: "utf8", env: cleanCiEnv(env) });
    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
  };
  const shards = join(root, ".harvey-verify", "shards");
  const plan = (): ShardPlan => JSON.parse(readFileSync(join(shards, "plan.json"), "utf8")) as ShardPlan;
  const records = (): ShardRecord[] => plan().shards.flatMap((_, i) => (existsSync(join(shards, `shard-${i + 1}.json`)) ? [JSON.parse(readFileSync(join(shards, `shard-${i + 1}.json`), "utf8")) as ShardRecord] : []));
  return { root, git, ran: () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean).sort() : []), pr, main, cli, records, plan };
}

/** The manifest a local selection reads: each test depends on the file it reads, and main timed two of them. */
function manifestOf(root: string, commit: string, git: (...args: string[]) => string): void {
  const reads: Record<string, string> = { "src/a.test.ts": "src/data.ts", "src/b.test.ts": "src/other.ts", "src/child.test.ts": "src/child.mjs", [CONTROL[0]!]: ".gitlab-ci.yml", [CONTROL[1]!]: ".gitlab-ci.yml" };
  const rows = Object.fromEntries(Object.entries(reads).map(([test, read]) => [test, { ...emptyEdges(), imports: [test], reads: [read], digest: "" }]));
  const universe = new Set(git("ls-files").split("\n"));
  mkdirSync(join(root, ".harvey-verify"), { recursive: true });
  writeFileSync(join(root, ".harvey-verify", "test-deps-manifest.json"), manifestJson({ ...buildManifest(rows, root, universe, "fixture", commit), seconds: { "src/a.test.ts": 90, "src/b.test.ts": 30 } }));
}

describe("the test step as shards (GitLab #3778)", () => {
  it("on a pull request runs what `run` selects, each file in one shard, and the verdict prints the selection once", () => {
    const f = repository();
    manifestOf(f.root, f.git("rev-parse", "HEAD"), f.git);
    for (const path of ["src/data.ts", "src/other.ts", "src/child.mjs"]) appendFileSync(join(f.root, path), "// changed\n");
    const selection = f.cli(["select"], f.pr).stdout;
    expect(selection).toContain("test selection: 3 of 5 light-suite files");
    const planned = f.cli(["plan", "--shards", "3"], f.pr);
    expect(planned.code, planned.stdout + planned.stderr).toBe(0);
    expect(planned.stdout).toContain("test-shards: planned 3 file(s) over 3 shard(s), 2 of them by a measured time and the rest by size (3 of 5 light-suite files");
    expect(planned.stdout).toContain("test-shards: shard 1: 1 file(s), about 90 s of test time");
    for (const shard of ["2", "3", "1"]) {
      const run = f.cli(["shard", shard], f.pr);
      expect(run.code, run.stdout + run.stderr).toBe(0);
    }
    expect(f.ran()).toEqual(["src/a.test.ts", "src/b.test.ts", "src/child.test.ts"]);
    const verdict = f.cli(["merge"], { ...f.pr, VERIFY_NEEDS: SUCCESS });
    expect(verdict.code, verdict.stdout + verdict.stderr).toBe(0);
    expect(verdict.stdout.split(selection.trimEnd())).toHaveLength(2);
    expect(verdict.stdout).toContain("test-shards: all 3 selected file(s) ran and passed, each in exactly one of 3 shard(s)");
  });

  it("is red, naming the file or the job, when a test fails, a shard leaves no record, or another job did not pass", () => {
    const f = repository();
    writeFileSync(join(f.root, "src/b.test.ts"), 'import { it } from "vitest";\nit("fails", () => { throw new Error("no"); });\n');
    expect(f.cli(["plan", "--shards", "2"], f.pr).stdout).toContain("FULL: ");
    const shardOf = f.plan().shards.findIndex((files) => files.includes("src/b.test.ts")) + 1;
    expect(f.cli(["shard", String(shardOf)], f.pr).code).toBe(1);
    const half = f.cli(["merge"], { ...f.pr, VERIFY_NEEDS: JSON.stringify({ "verify-shard": { result: "failure" } }) });
    expect(half.code).toBe(1);
    expect(half.stderr).toContain(`test-shards:   FAILED src/b.test.ts (shard ${shardOf})`);
    expect(half.stderr).toContain(`test-shards:   shard ${3 - shardOf} left no record: it was cancelled, ran into its time limit, or died`);
    expect(half.stderr).toContain("test-shards:   job verify-shard ended failure");

    writeFileSync(join(f.root, "src/b.test.ts"), 'import { it } from "vitest";\nit("passes", () => {});\n');
    for (const shard of ["1", "2"]) expect(f.cli(["shard", shard], f.pr).code).toBe(0);
    expect(f.cli(["merge"], { ...f.pr, VERIFY_NEEDS: SUCCESS }).code).toBe(0);
    const unjudged = f.cli(["merge"], { ...f.pr, VERIFY_NEEDS: SUCCESS.replace('"verify-static":{"result":"success"', '"verify-static":{"result":"failure"') });
    expect(unjudged.code).toBe(1);
    expect(unjudged.stderr).toContain("test-shards:   job verify-static ended failure");
    expect(unjudged.stderr).toContain("the tests passed but are NOT JUDGED");
    expect(f.cli(["merge"], f.pr)).toMatchObject({ code: 1, stderr: expect.stringContaining("were not handed over (VERIFY_NEEDS)") as string });
  });

  it("is red when a plan was never made, and a shard refuses one made at another commit or a number it does not have", () => {
    const f = repository();
    expect(f.cli(["merge"], { ...f.pr, VERIFY_NEEDS: SUCCESS })).toMatchObject({ code: 1, stderr: expect.stringContaining("the plan is missing, so which tests had to run is not known") as string });
    expect(f.cli(["shard", "1"], f.pr).stderr).toContain("plan.json is missing");
    f.cli(["plan", "--shards", "2"], f.pr);
    expect(f.cli(["shard", "3"], f.pr)).toMatchObject({ code: 1, stderr: "test-deps: the plan has 2 shard(s), so there is no shard 3\n" });
    f.git("commit", "-q", "--allow-empty", "-m", "moved");
    expect(f.cli(["shard", "1"], f.pr)).toMatchObject({ code: 1, stderr: expect.stringContaining("the plan was made at") as string });
    expect(f.ran()).toEqual([]);
  });

  it("on a push run of main publishes from the shards the manifest one traced job publishes", () => {
    const f = repository();
    const staged = join(f.root, ".harvey-verify", "test-deps-manifest.json.gz");
    const published = (): ReturnType<typeof parseManifest> => parseManifest(gunzipSync(readFileSync(staged)).toString("utf8"));
    const whole = f.cli(["run"], f.main);
    expect(whole.code, whole.stdout + whole.stderr).toBe(0);
    const one = published();
    expect(Object.keys(one.tests)).toEqual([...TESTS].sort());
    expect(one.tests["src/child.test.ts"]!.children).toContain("src/only-a-child.ts");
    rmSync(join(f.root, ".harvey-verify"), { recursive: true });
    rmSync(join(f.root, "ran.log"));

    expect(f.cli(["plan", "--shards", "3"], f.main).stdout).toContain("(FULL: pipeline on the default branch main)");
    for (const shard of ["1", "2", "3"]) {
      const run = f.cli(["shard", shard], f.main);
      expect(run.code, run.stdout + run.stderr).toBe(0);
    }
    expect(f.ran()).toEqual([...TESTS].sort());
    expect(existsSync(staged)).toBe(false);
    const refused = f.cli(["merge"], { ...f.main, VERIFY_NEEDS: SUCCESS.replace('"verify-static":{"result":"success"', '"verify-static":{"result":"failure"') });
    expect(refused.code).toBe(1);
    expect(existsSync(staged), "a red run publishes nothing").toBe(false);
    const merged = f.cli(["merge"], { ...f.main, VERIFY_NEEDS: SUCCESS });
    expect(merged.code, merged.stdout + merged.stderr).toBe(0);
    const { seconds, ...sharded } = published();
    const { seconds: _seconds, ...single } = one;
    expect(sharded).toEqual(single);
    for (const times of [seconds, _seconds]) {
      expect(Object.keys(times!)).toEqual([...TESTS].sort());
      expect(Math.min(...Object.values(times!))).toBeGreaterThan(0);
    }
  });

  it("refuses arguments its commands do not take", () => {
    const f = repository();
    for (const args of [["plan"], ["plan", "--shards", "0"], ["shard"], ["shard", "x"], ["merge", "--base", "HEAD"], ["run", "--shards", "2"]]) expect(f.cli(args, {}).code, args.join(" ")).toBe(1);
  });
});

// GitLab#4354: a traced run reruns its failed files alone. Those passing says nothing about whatever else made vitest
// exit non-zero, so the run is forgiven only when the failed files are the whole explanation.
describe("a traced run that reruns a flaky file alone (GitLab#4354)", () => {
  const FLAKE = 'if (!existsSync("flaked-once")) { writeFileSync("flaked-once", ""); throw new Error("fails once"); }';
  const REJECT = 'void Promise.reject(new Error("left unhandled by this file"));\n  await new Promise((done) => setTimeout(done, 100));';

  function fixture(bodies: Record<string, string>, config: { exclude?: string[]; globalSetup?: string } = {}): ReturnType<typeof repository> & { staged: string } {
    const f = repository();
    for (const [name, body] of Object.entries(bodies)) {
      writeFileSync(join(f.root, "src", `${name}.test.ts`), `import { existsSync, readFileSync, writeFileSync } from "node:fs";\nimport { expect, it } from "vitest";\nit("runs", async () => {\n  ${name === "a" ? 'expect(readFileSync("src/data.ts", "utf8")).toContain("value");' : 'expect(readFileSync("src/other.ts", "utf8")).toContain("value");'}\n  ${body}\n});\n`);
    }
    if (config.globalSetup) writeFileSync(join(f.root, "setup.mjs"), config.globalSetup);
    const trace = { include: ["src/**/*.test.ts"], exclude: config.exclude ?? [], setupFiles: [join(ROOT, "tools", "test-deps-trace-setup.ts")], ...(config.globalSetup ? { globalSetup: ["./setup.mjs"] } : {}) };
    writeFileSync(join(f.root, "tools", "test-deps.vitest.config.ts"), `export default { test: ${JSON.stringify(trace)} };\n`);
    appendFileSync(join(f.root, ".gitignore"), "flaked-once\nsetup-once\n");
    f.git("add", "-A");
    f.git("commit", "-q", "-m", "bodies");
    return { ...f, staged: join(f.root, ".harvey-verify", "test-deps-manifest.json.gz") };
  }

  /** Main's push run both ways: the one job, then the shards. One shard, so both bodies share one vitest run. */
  function bothPaths(make: () => ReturnType<typeof fixture>): { path: string; code: number | null; output: string; published: boolean }[] {
    const single = make();
    const run = single.cli(["run"], single.main);
    const sharded = make();
    sharded.cli(["plan", "--shards", "1"], sharded.main);
    const shard = sharded.cli(["shard", "1"], sharded.main);
    const merged = sharded.cli(["merge"], { ...sharded.main, VERIFY_NEEDS: SUCCESS });
    return [
      { path: "run", code: run.code, output: run.stdout + run.stderr, published: existsSync(single.staged) },
      { path: "shard", code: shard.code, output: shard.stdout + shard.stderr, published: false },
      { path: "merge", code: merged.code, output: merged.stdout + merged.stderr, published: existsSync(sharded.staged) },
    ];
  }

  it.each([
    { order: "the flaky file first", bodies: { a: FLAKE, b: REJECT }, erroring: "src/b.test.ts" },
    { order: "the erroring file first", bodies: { a: REJECT, b: FLAKE }, erroring: "src/a.test.ts" },
  ])("is red for an unhandled error in another file, with $order", ({ bodies, erroring }) => {
    for (const { path, code, output, published } of bothPaths(() => fixture(bodies))) {
      expect(code, `${path}\n${output}`).toBe(1);
      expect(published, path).toBe(false);
      if (path !== "merge") expect(output, path).toContain(`unhandled error: ${erroring}: left unhandled by this file`);
    }
  });

  it("still forgives a file that fails once and passes alone, and says so", () => {
    for (const { path, code, output, published } of bothPaths(() => fixture({ a: FLAKE }))) {
      expect(code, `${path}\n${output}`).toBe(0);
      expect(published, path).toBe(path !== "shard");
      if (path !== "merge") expect(output, path).toContain("forgiven as load flakes, each passed alone: src/a.test.ts");
    }
  });

  it("names twenty unhandled errors and counts the rest", () => {
    const f = fixture({ a: FLAKE, b: 'for (let i = 0; i < 23; i++) void Promise.reject(new Error(`left ${i}`));\n  await new Promise((done) => setTimeout(done, 100));' });
    const run = f.cli(["run"], f.main);
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(run.stderr.match(/^ {2}unhandled error: /gm)).toHaveLength(20);
    expect(run.stderr).toContain("\n  and 3 more");
  });

  it("is red when a file of the run has no final state beside the flaky one", () => {
    const f = fixture({ a: FLAKE }, { exclude: ["src/b.test.ts"] });
    const run = f.cli(["run"], f.main);
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(run.stderr).toContain("no final state: src/b.test.ts");
    expect(existsSync(f.staged)).toBe(false);
  });

  it.each([
    { how: "a rejection left unhandled", body: 'void Promise.reject(new Error("failed in teardown"));\n  await new Promise((done) => setTimeout(done, 200));' },
    { how: "a timer that throws", body: 'setTimeout(() => { throw new Error("failed in teardown"); });\n  await new Promise((done) => setTimeout(done, 200));' },
    { how: "a teardown that rejects", body: 'throw new Error("failed in teardown");' },
  ])("is red for $how after the run's end, beside the flaky file", ({ body }) => {
    const f = fixture({ a: FLAKE }, { globalSetup: `import { existsSync, writeFileSync } from "node:fs";\nexport default () => async () => {\n  if (existsSync("setup-once")) return;\n  writeFileSync("setup-once", "");\n  ${body}\n};\n` });
    const run = f.cli(["run"], f.main);
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(run.stderr).toContain("unhandled error: failed in teardown");
    expect(existsSync(f.staged)).toBe(false);
  });

  it("is red for a rejection raised once vitest has closed, with no file that failed (GitLab#4412)", () => {
    const f = fixture({ a: "" }, { globalSetup: 'export default () => () => { process.once("beforeExit", () => { setTimeout(() => { Promise.reject(new Error("rejected after close")); }, 10); }); };\n' });
    const run = f.cli(["run"], f.main);
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(run.stderr).toContain("without naming a failed file");
    expect(run.stderr).toContain("unhandled error: rejected after close");
    expect(existsSync(f.staged)).toBe(false);
  });

  it("does not retry a killed run that had already reported an unhandled error", () => {
    const f = fixture({ b: REJECT.replace("void", 'if (!existsSync("flaked-once")) void') + '\n  writeFileSync("flaked-once", "");' }, { globalSetup: 'import { existsSync, writeFileSync } from "node:fs";\nexport default () => () => {\n  if (existsSync("setup-once")) return;\n  writeFileSync("setup-once", "");\n  process.kill(process.pid, "SIGKILL");\n};\n' });
    const run = f.cli(["run"], f.main);
    expect(run.code, run.stdout + run.stderr).toBe(1);
    expect(run.stdout).not.toContain("retrying the whole run");
    expect(run.stderr).toContain("unhandled error: src/b.test.ts: left unhandled by this file");
    expect(existsSync(f.staged)).toBe(false);
  });
});

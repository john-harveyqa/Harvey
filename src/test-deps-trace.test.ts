import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// GitLab #1616. The tracer reaches a traced child through an `--import` URL in NODE_OPTIONS. tsx
// scans those specifiers for a TypeScript-looking tail, and a URL ending in `x.test.ts` made it drop
// its in-thread loader hooks for the loader-worker thread, where esbuild spawns a service process.
// run-audit-replay's tripwire (which forbids any child process) then fired on a cold tsx cache.
const repo = resolve(import.meta.dirname, "..");
const tracer = pathToFileURL(join(repo, "tools/test-deps-trace.mjs")).href;
let root: string, flag: string, cold: string;

const tripwire = `
const cp = require('node:child_process');
const trip = () => { throw new Error('REPLAY TRIPWIRE: child process spawn'); };
for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) cp[name] = trip;
require('node:module').syncBuiltinESMExports();
if (process.env.TRIP_OWN_CHILD) cp.spawnSync('mutation-scan', []);
`;

function loadTypeScript(env: Record<string, string>) {
  // A fresh TMPDIR per call is a cold tsx transform cache, whatever this machine has warmed.
  const dir = mkdtempSync(join(cold, "tmp-")) + "/";
  return spawnSync(process.execPath, ["--require", join(root, "tripwire.cjs"), "--import", "tsx", join(root, "probe.ts")], {
    cwd: repo, encoding: "utf8", timeout: 40_000, env: { ...process.env, TMPDIR: dir, NODE_OPTIONS: flag, ...env },
  });
}

describe("test-deps tracer import URL under a cold tsx cache", () => {
  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), "harvey-test-deps-trace-")); cold = join(root, "cold"); mkdirSync(cold);
    writeFileSync(join(root, "tripwire.cjs"), tripwire);
    writeFileSync(join(root, "package.json"), "{\"type\":\"module\"}\n");
    writeFileSync(join(root, "dep.ts"), "export const answer: number = 42;\n");
    writeFileSync(join(root, "probe.ts"), "import { answer } from \"./dep.ts\";\nconsole.log(`probe-ok ${answer}`);\n");
    // The flag the tracer really injects: ask a traced child to print the NODE_OPTIONS its own
    // launcher child receives, for a test file whose name ends in `.test.ts`.
    const config = `?out=${encodeURIComponent(join(root, "out.jsonl"))}&root=${encodeURIComponent(repo)}&test=${encodeURIComponent("src/some.test.ts")}`;
    const asked = spawnSync(process.execPath, ["--import", tracer + config, "-e", "require('node:child_process').execFileSync('/bin/sh', ['-c', 'printf %s \"$NODE_OPTIONS\"'], { stdio: 'inherit' })"], { cwd: repo, encoding: "utf8", timeout: 20_000 });
    expect(asked.status, asked.stderr).toBe(0);
    flag = asked.stdout;
    expect(flag).toContain("--import=");
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("transforms TypeScript with no child process, so the replay tripwire stays silent", () => {
    const result = loadTypeScript({});
    expect(result.stderr).not.toContain("REPLAY TRIPWIRE");
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("probe-ok 42");
  });

  it("the same tripwire still fails a child the program spawns itself", () => {
    const result = loadTypeScript({ TRIP_OWN_CHILD: "1" });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("REPLAY TRIPWIRE");
  });
});

// GitLab #1857. Main's full run traces the suite and injects this tracer into every child. A test
// that itself runs a traced vitest (src/cli/test-deps.test.ts on a fixture) starts children that
// carry the OUTER `--import` and the INNER trace file in HARVEY_TEST_DEPS_OUT. The outer tracer must
// stand down in those, or the inner setup file re-points the outer state's attribution at the
// fixture tests and their records reach main's manifest as rows (`a.test.ts`, `b.test.ts`).
describe("test-deps tracer in a child that carries its own trace target", () => {
  let dir: string;
  beforeAll(() => { dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-nested-")); });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const importFor = (out: string, test: string) => `${tracer}?out=${encodeURIComponent(out)}&root=${encodeURIComponent(repo)}&test=${encodeURIComponent(test)}&end=1`;
  // Every case names its own HARVEY_TEST_DEPS_OUT: under main's traced run the worker's environment
  // carries main's trace file, and a child that inherited it would count every other tracer as
  // nested. (A child whose environment lacks the variable is traced by whichever tracer loads first;
  // that case is only observable outside a traced run, so it is not asserted here.)
  const traced = (imports: string[], out: string) => spawnSync(process.execPath, [...imports.flatMap((i) => ["--import", i]), "-e", "require('node:fs').readFileSync(process.argv[1])", join(repo, "package.json")], {
    cwd: repo, encoding: "utf8", timeout: 20_000, env: { ...process.env, HARVEY_TEST_DEPS_OUT: out },
  });

  it("records into the outer trace when the environment names that same trace", () => {
    const outer = join(dir, "same.jsonl");
    writeFileSync(outer, "");
    const run = traced([importFor(outer, "src/outer.test.ts")], outer);
    expect(run.status, run.stderr).toBe(0);
    expect(readFileSync(outer, "utf8")).toContain('"path":"package.json"');
  });

  it("stands down when the environment names a different trace: nothing reaches the outer one, the inner one records", () => {
    const outer = join(dir, "outer.jsonl");
    const inner = join(dir, "inner.jsonl");
    writeFileSync(outer, "");
    writeFileSync(inner, "");
    const run = traced([importFor(outer, "src/outer.test.ts"), importFor(inner, "a.test.ts")], inner);
    expect(run.status, run.stderr).toBe(0);
    expect(readFileSync(outer, "utf8")).toBe("");
    expect(readFileSync(inner, "utf8")).toContain('"test":"a.test.ts","kind":"read","path":"package.json"');
  });
});

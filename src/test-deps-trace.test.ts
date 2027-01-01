import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { readNamesSafe } from "./fs-walk.js";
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

// GitLab #3248. A path that is absent when a test looks for it is recorded whichever way the test looked, so the manifest
// can select that test when the path is added.
describe("test-deps tracer records a look for an absent path", () => {
  let dir: string;
  beforeAll(() => { dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-absent-")); });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const looksFor = (program: string): string[] => {
    const tree = mkdtempSync(join(dir, "tree-"));
    const out = join(dir, "trace.jsonl");
    writeFileSync(out, "");
    writeFileSync(join(tree, "main.mjs"), program);
    const flag = `${tracer}?out=${encodeURIComponent(out)}&root=${encodeURIComponent(tree)}&test=x&end=1`;
    const run = spawnSync(process.execPath, ["--import", flag, join(tree, "main.mjs")], { cwd: tree, encoding: "utf8", timeout: 20_000, env: { ...process.env, HARVEY_TEST_DEPS_OUT: out } });
    expect(run.status, run.stderr).toBe(0);
    return readFileSync(out, "utf8").split("\n").filter(Boolean).map((line) => (JSON.parse(line) as { path: string }).path);
  };
  const fs = 'import fs from "node:fs"; import { createRequire } from "node:module"; const require = createRequire(import.meta.url);';

  it.each([
    ["existsSync", 'fs.existsSync("cfg/flag.json")', "cfg/flag.json"],
    ["statSync", 'try { fs.statSync("cfg/flag.json"); } catch {}', "cfg/flag.json"],
    ["promises.access", 'await fs.promises.access("cfg/flag.json").catch(() => {})', "cfg/flag.json"],
    ["readFileSync", 'try { fs.readFileSync("cfg/flag.json"); } catch {}', "cfg/flag.json"],
    ["readdirSync", 'try { fs.readdirSync("cfg"); } catch {}', "cfg"],
    ["globSync", 'fs.globSync("cfg/*.json")', "cfg/*.json"],
    ["globSync of several patterns with a cwd", 'fs.globSync(["a.x", "*.json"], { cwd: "cfg" })', "cfg/*.json"],
    ["a dynamic import", 'await import("./cfg/flag.mjs").catch(() => {})', "cfg/flag.mjs"],
    ["a dynamic import by file URL", 'await import(new URL("cfg/flag.js", import.meta.url).href).catch(() => {})', "cfg/flag.js"],
    ["require", 'try { require("./cfg/flag.cjs"); } catch {}', "cfg/flag.cjs"],
    ["require.resolve without an extension", 'try { require.resolve("./cfg/flag"); } catch {}', "cfg/flag"],
    ["an argument of a program that is not traced", 'const { spawnSync } = await import("node:child_process"); spawnSync("sh", ["cfg/flag.sh"])', "cfg/flag.sh"],
  ])("%s", (_how, statement, path) => {
    expect(looksFor(`${fs}\n${statement};`)).toContain(path);
  });

  // The trace file is what the manifest and main's log are written from, so such text must not reach it.
  it("records no argument that is not path-shaped, and still records an existing file with such a name", () => {
    const statement = [
      'fs.writeFileSync("a (b).txt", "");',
      'const { spawnSync } = await import("node:child_process");',
      'spawnSync("sh", ["-c", "exit 0", "secret text; x", "KEY=value one", "TOKEN=abc123", "--out=cfg/x.json", "--at=a,/home/someone/x", "x".repeat(5000), "f(\\"../y", "a (b).txt", "cfg/flag.sh"]);',
    ].join("\n");
    const paths = looksFor(`${fs}\n${statement}`);
    expect(paths).toContain("cfg/flag.sh");
    expect(paths).toContain("a (b).txt");
    expect(paths.filter((path) => !["main.mjs", "a (b).txt", "cfg/flag.sh"].includes(path))).toEqual([]);
  });

  // A bare word may be any value, and `git grep` takes its search text without `--`.
  it("records no bare word that names nothing on disk, and still records one that does", () => {
    const paths = looksFor(`${fs}\n${[
      'const { spawnSync } = await import("node:child_process");',
      'fs.mkdirSync("cfg"); fs.writeFileSync("Makefile", "");',
      'spawnSync("sh", ["abc123word", "--token", "S3cretValue", ".hidden", "Makefile", "flag.sh"]);',
      'spawnSync("git", ["grep", "searchedword", "cfg", "gone/dir"]);',
    ].join("\n")}`);
    expect(paths).toEqual(expect.arrayContaining(["Makefile", "flag.sh", "cfg", "gone/dir"]));
    expect(paths.filter((path) => /word|S3cret|hidden/.test(path))).toEqual([]);
  });

  // An input that is there keeps its edge, or a change to it selects fewer tests than before (367-S2-1).
  it.each([
    ["a symlink to a file", 'fs.writeFileSync("target.json", ""); fs.symlinkSync("target.json", "there");'],
    ["a symlink to a directory", 'fs.mkdirSync("target"); fs.symlinkSync("target", "there");'],
    ["a symlink to nothing", 'fs.symlinkSync("gone", "there");'],
    ["a FIFO", 'spawnSync("sh", ["-c", "mkfifo there"]);'],
    ["a socket", 'const server = (await import("node:net")).createServer(); await new Promise((done) => server.listen("there", done)); server.unref();'],
  ])("records %s passed after an equals sign, as an argument and as a bare word", (_what, make) => {
    const start = 'const { spawnSync } = await import("node:child_process");';
    // The path of a child argument only: nothing else in these programs looks at `there` once it is made.
    for (const argument of ["--config=there", "there"]) {
      const paths = looksFor(`${fs}\n${start}\n${make}\nspawnSync("sh", ["-c", "exit 0", "sh", "${argument}"]);`);
      expect(paths, argument).toContain("there");
    }
  });

  it("a package that is not installed is not a repository path", () => {
    expect(looksFor('await import("no-such-package").catch(() => {});').filter((path) => path.includes("no-such-package"))).toEqual([]);
  });

  // The vitest worker resolves modules in vitest's main process, so this case runs vitest itself on the trace config's setup file.
  it("an import that resolves to nothing in a vitest worker", () => {
    const tree = mkdtempSync(join(dir, "vitest-"));
    const out = join(dir, "vitest.jsonl");
    writeFileSync(out, "");
    writeFileSync(join(tree, "a.test.ts"), 'import { expect, it } from "vitest";\nit("looks", async () => { const name = "./cfg/flag.js"; await expect(import(name)).rejects.toThrow(); });\n');
    writeFileSync(join(tree, "vitest.config.mjs"), `export default { resolve: { alias: { vitest: ${JSON.stringify(join(repo, "node_modules/vitest"))} } }, server: { fs: { strict: false } }, test: { include: ["a.test.ts"], setupFiles: [${JSON.stringify(join(repo, "tools/test-deps-trace-setup.ts"))}] } };\n`);
    const env: NodeJS.ProcessEnv = { ...process.env, HARVEY_TEST_DEPS_ROOT: tree, HARVEY_TEST_DEPS_OUT: out };
    const run = spawnSync(process.execPath, [join(repo, "node_modules/vitest/vitest.mjs"), "run", "--root", tree, "--config", join(tree, "vitest.config.mjs")], { cwd: tree, encoding: "utf8", timeout: 40_000, env });
    expect(run.status, run.stdout + run.stderr).toBe(0);
    const paths = readFileSync(out, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line) as { test: string; path: string });
    expect(paths).toContainEqual({ test: "a.test.ts", kind: "probe", path: "cfg/flag.js" });
  });
});

// GitLab #2425. A test that asserts a child's exact environment passed every pull request and failed only in main's
// traced run, where the tracer added NODE_OPTIONS (GitLab #2321 Python, #2424 git, #2999 npm). An `env` object the
// caller passed now reaches the child as given, whatever the program. The tracer rides in the inherited environment: it
// is added to no `env` or `process.env` itself, and a vitest worker holds it in process.env for a copy to take along.
describe("test-deps tracer and the environment of a child", () => {
  let dir: string;
  beforeAll(() => { dir = mkdtempSync(join(tmpdir(), "harvey-test-deps-env-")); });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  /** Runs `program` in a traced Node process rooted at a fresh tree holding `files`; returns its JSON and the paths traced. */
  const traced = (program: string, files: Record<string, string> = {}) => {
    const tree = mkdtempSync(join(dir, "tree-"));
    for (const [name, text] of Object.entries(files)) writeFileSync(join(tree, name), text, { mode: 0o755 });
    const out = join(tree, "trace.jsonl");
    writeFileSync(out, "");
    const flag = `${tracer}?out=${encodeURIComponent(out)}&root=${encodeURIComponent(tree)}&test=x&end=1`;
    const run = spawnSync(process.execPath, ["--import", flag, "-e", program], { cwd: tree, encoding: "utf8", timeout: 40_000, env: { ...process.env, NODE_OPTIONS: "", HARVEY_TEST_DEPS_OUT: out } });
    expect(run.status, run.stderr).toBe(0);
    const paths = readFileSync(out, "utf8").split("\n").filter(Boolean).map((line) => (JSON.parse(line) as { path: string }).path);
    return { seen: JSON.parse(run.stdout || "null") as Record<string, string[] | string>, paths };
  };
  const start = [
    "const cp = require('node:child_process');",
    "const built = { PATH: require('node:path').resolve('.') + ':' + process.env.PATH, MARK: '1' };",
    // macOS adds __CF_USER_TEXT_ENCODING to a process it starts; `_`, PWD and SHLVL are the shell's own.
    "const names = (text) => text.split('\\n').filter((l) => l.includes('=')).map((l) => l.slice(0, l.indexOf('='))).filter((n) => !['_', 'PWD', 'SHLVL', 'OLDPWD', '__CF_USER_TEXT_ENCODING'].includes(n)).sort();",
  ].join("\n");

  it("hands an env the caller built to every kind of child with exactly the names it holds", () => {
    const { seen } = traced([
      start,
      "const read = { encoding: 'utf8', env: built };",
      "(async () => {",
      "  const seen = {",
      "    env: cp.execFileSync('env', [], read),",
      // A launcher written in Node and started by name: the shape of the npm stand-in that turned main red (#2999).
      "    nodeLauncher: cp.spawnSync('npm', [], read).stdout,",
      "    shellLine: cp.execSync('env', read),",
      "    shellOption: cp.spawnSync('env', [], { ...read, shell: true }).stdout,",
      "    git: cp.execFileSync('git', ['-c', 'alias.probe=!env', 'probe'], { ...read, env: built, cwd: '/' }),",
      "    python: cp.execFileSync('python3', ['-I', '-c', 'import os; print(*[k + \"=\" for k in os.environ if k != \"LC_CTYPE\"], sep=chr(10))'], read),",
      "    async: await new Promise((done) => cp.execFile('env', [], read, (_error, stdout) => done(stdout))),",
      "    promisified: (await require('node:util').promisify(cp.execFile)('env', [], read)).stdout,",
      "  };",
      "  for (const key of Object.keys(seen)) seen[key] = names(seen[key]);",
      // Git adds its own GIT_* variables to what an alias sees.
      "  seen.git = seen.git.filter((n) => !n.startsWith('GIT_'));",
      "  process.stdout.write(JSON.stringify(seen));",
      "})();",
    ].join("\n"), { npm: `#!${process.execPath}\nfor (const name of Object.keys(process.env)) console.log(name + "=");\n` });
    expect(Object.keys(seen)).toHaveLength(8);
    for (const [kind, received] of Object.entries(seen)) expect(received, `${kind}: the tracer changed an environment the caller built`).toEqual(["MARK", "PATH"]);
  });

  it("adds the tracer to an inherited environment, and edits no object the caller passed", () => {
    const { seen } = traced([
      start,
      "const show = 'printf %s \"$NODE_OPTIONS\"';",
      "const sh = (options) => cp.execFileSync('/bin/sh', ['-c', show], { encoding: 'utf8', ...options });",
      "const seen = { none: sh({}), undefinedEnv: sh({ env: undefined }), processEnv: sh({ env: process.env }),",
      "  shellLine: cp.execSync(show, { encoding: 'utf8' }), copy: sh({ env: { ...process.env } }) };",
      "process.stdout.write(JSON.stringify(seen));",
    ].join("\n"));
    for (const kind of ["none", "undefinedEnv", "processEnv", "shellLine"]) expect(seen[kind], `${kind}: inherited, so it carries the tracer`).toContain("test-deps-trace.mjs");
    // This traced process holds no flag in its own environment, so anything in the copy's would be the tracer's edit.
    expect(seen.copy, "a copy is the caller's own object").not.toContain("test-deps-trace.mjs");
  });

  // What the rule above gives up: the reads of a Node process behind a shell that was handed its own env.
  it("loses the reads of a Node process behind a child with its own env, and keeps the files that child was handed", () => {
    const read = (name: string, options: string) => `cp.execFileSync('/bin/sh', ['run.sh', ${JSON.stringify(process.execPath)}, '${name}'], ${options});`;
    const { paths } = traced([start, read("behind-own-env", "{ env: built }"), read("behind-inherited", "{}")].join("\n"), {
      // The file name is assembled by the shell, so no argument of any child names the file that is read.
      "run.sh": '"$1" -e "require(\'node:fs\').readFileSync(process.argv[1])" "$2".json\n',
      "behind-own-env.json": "{}",
      "behind-inherited.json": "{}",
    });
    expect(paths).toContain("run.sh");
    expect(paths).toContain("behind-inherited.json");
    expect(paths).not.toContain("behind-own-env.json");
  });

  // GitLab #4151: production code starts Harvey's own CLIs with tsx under an env it builds (the corpus quality scan), so
  // no test can hand the tracer on. tsx takes it as an argument, as node does.
  it("traces a tsx child that has its own env, through its arguments, and leaves that env exact", () => {
    const tsx = JSON.stringify(join(repo, "node_modules/.bin/tsx"));
    const show = "require('node:fs').readFileSync(require('node:path').resolve('behind-tsx.json')); console.log(JSON.stringify(Object.keys(process.env).filter((n) => ['MARK', 'NODE_OPTIONS'].includes(n))))";
    const { seen, paths } = traced([
      start,
      `process.stdout.write(cp.execFileSync(${tsx}, ['child.cjs'], { encoding: 'utf8', env: built }));`,
    ].join("\n"), { "child.cjs": show, "behind-tsx.json": "{}" });
    expect(paths).toContain("behind-tsx.json");
    expect(seen).toEqual(["MARK"]);
  });

  // Inside a vitest worker, where the setup file of the traced run loads the tracer: the planted case (a test asserting
  // its child's exact environment passes under the tracer) beside what keeps the edges (a copy of process.env).
  it("in a traced vitest worker, leaves a built env exact and traces the Node process behind a copy of process.env", () => {
    const tree = mkdtempSync(join(dir, "vitest-"));
    const out = join(dir, "vitest.jsonl");
    writeFileSync(out, "");
    writeFileSync(join(tree, "run.sh"), '"$1" -e "require(\'node:fs\').readFileSync(process.argv[1])" "$2".json\n');
    for (const name of ["behind-own-env", "behind-copy"]) writeFileSync(join(tree, `${name}.json`), "{}");
    writeFileSync(join(tree, "a.test.ts"), [
      'import { execFileSync } from "node:child_process";',
      'import { expect, it } from "vitest";',
      'const run = (name: string, env: NodeJS.ProcessEnv) => execFileSync("/bin/sh", ["run.sh", process.execPath, name], { cwd: import.meta.dirname, env });',
      'it("sees exactly what it passed", () => {',
      '  const env = { PATH: process.env.PATH ?? "", MARK: "1" };',
      '  expect(execFileSync("env", [], { env, encoding: "utf8" }).split("\\n").filter(Boolean).sort()).toEqual([`MARK=1`, `PATH=${env.PATH}`]);',
      '  run("behind-own-env", env);',
      '  run("behind-copy", { ...process.env, MARK: "1" });',
      "});",
    ].join("\n"));
    writeFileSync(join(tree, "vitest.config.mjs"), `export default { resolve: { alias: { vitest: ${JSON.stringify(join(repo, "node_modules/vitest"))} } }, server: { fs: { strict: false } }, test: { include: ["a.test.ts"], setupFiles: [${JSON.stringify(join(repo, "tools/test-deps-trace-setup.ts"))}] } };\n`);
    const env: NodeJS.ProcessEnv = { ...process.env, HARVEY_TEST_DEPS_ROOT: tree, HARVEY_TEST_DEPS_OUT: out };
    const run = spawnSync(process.execPath, [join(repo, "node_modules/vitest/vitest.mjs"), "run", "--root", tree, "--config", join(tree, "vitest.config.mjs")], { cwd: tree, encoding: "utf8", timeout: 40_000, env });
    expect(run.status, run.stdout + run.stderr).toBe(0);
    const paths = readFileSync(out, "utf8").split("\n").filter(Boolean).map((line) => (JSON.parse(line) as { path: string }).path);
    expect(paths).toContain("behind-copy.json");
    expect(paths).not.toContain("behind-own-env.json");
  });
});

// GitLab #1670 criterion 3. tsx's own test, read from the installed distribution (`isTypeScriptImport` in
// node_modules/tsx/dist/register-*.mjs) so a tsx upgrade that changes it changes this test with it: the
// NODE_OPTIONS path scans every `--import` specifier with it, and `hasCliTypeScriptPreload` applies it to the
// execArgv entries ahead of tsx's own `--import`, which is the path the tracer's argv prepend takes. A flag that
// matches either makes tsx abandon in-thread hooks.
function installedTsxTypeScriptImport(): RegExp {
  const dist = join(repo, "node_modules", "tsx", "dist");
  for (const name of readNamesSafe(dist)) {
    if (!/^register-.*\.mjs$/.test(name)) continue;
    const found = /=>(\/(?:[^/\\\n]|\\.)+\/)\.test\(\w+\),"isTypeScriptImport"/.exec(readFileSync(join(dist, name), "utf8"));
    if (found) return new RegExp(found[1]!.slice(1, -1));
  }
  throw new Error("tsx's isTypeScriptImport was not found in node_modules/tsx/dist/register-*.mjs: the installed tsx changed shape, so re-read how it detects a TypeScript preload");
}
const TSX_TYPESCRIPT_IMPORT = installedTsxTypeScriptImport();

describe("tracerImportFlag never looks like a TypeScript preload to tsx (#1670)", () => {
  const suiteNames = spawnSync("git", ["ls-files", "--", "*.test.ts", "*.test.tsx", "*.test.mts"], { cwd: repo, encoding: "utf8" }).stdout.split("\n").filter(Boolean);

  it("holds for every tracked test file name, and for every TypeScript suffix", async () => {
    const { tracerImportFlag } = (await import(pathToFileURL(join(repo, "tools/test-deps-trace.mjs")).href)) as { tracerImportFlag: (config: { out: string; root: string; test: string }) => string };
    expect(suiteNames.length).toBeGreaterThan(100);
    const names = [...suiteNames, "a.ts", "a.mts", "a.cts", "a.tsx", "a.test.cts", "dir/b.ts?x=1"];
    const matching = names.filter((test) => TSX_TYPESCRIPT_IMPORT.test(tracerImportFlag({ out: "/tmp/out.jsonl", root: repo, test })));
    expect(matching).toEqual([]);
    // The regex is not vacuous: it does match a flag whose query ends in the test name.
    expect(TSX_TYPESCRIPT_IMPORT.test("--import=file:///t.mjs?out=o&root=r&test=src/a.test.ts")).toBe(true);
  });

  it("holds on the argv-prepend path too: the flag a traced `node` child is really handed", () => {
    const out = mkdtempSync(join(tmpdir(), "harvey-test-deps-trace-argv-"));
    try {
      const config = `?out=${encodeURIComponent(join(out, "out.jsonl"))}&root=${encodeURIComponent(repo)}&test=${encodeURIComponent("src/some.test.ts")}`;
      // The traced parent runs a plain `node` child; the tracer prepends its flag to that child's argv, so the child
      // reports it in its own execArgv.
      const asked = spawnSync(process.execPath, ["--import", tracer + config, "-e", "process.stdout.write(require('node:child_process').execFileSync(process.execPath, ['-e', 'process.stdout.write(JSON.stringify(process.execArgv))'], { encoding: 'utf8' }))"], { cwd: repo, encoding: "utf8", timeout: 20_000 });
      expect(asked.status, asked.stderr).toBe(0);
      const execArgv = JSON.parse(asked.stdout) as string[];
      const injected = execArgv.filter((entry) => entry.startsWith("--import=") && entry.includes("test-deps-trace.mjs"));
      expect(injected, asked.stdout).toHaveLength(1);
      expect(injected.filter((entry) => TSX_TYPESCRIPT_IMPORT.test(entry))).toEqual([]);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });
});

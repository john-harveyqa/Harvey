// GitLab #4049 — M8's Stryker, line-coverage, native-comparison and workspace runs end what the client's code leaves in
// their process groups, and the record says so. Each case drives the real CLI with stand-in tools and no sandbox, so it
// runs on every host.
//
// Signals: this file signals only the CLI it started itself, through its own ChildProcess. The processes the stand-ins
// leave are read with `ps`, and each ends by itself.
import { type ChildProcess, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { type OwnedPid, ownedNow } from "./process-start-test-support.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "mutation-scan.ts");
const LIFE_MS = 25_000;
const LIMIT = "A process that moved to a process group of its own is not found or ended";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function folder(): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-leftovers-")));
  dirs.push(dir);
  return dir;
}

const location = { start: { line: 2, column: 10 }, end: { line: 2, column: 15 } };
const REPORT = JSON.stringify({
  schemaVersion: "1",
  config: { testRunner: "vitest" },
  testFiles: { "src/add.test.ts": { tests: [{ id: "t1", name: "adds" }] } },
  files: { "src/add.ts": { mutants: [{ id: "1", mutatorName: "ArithmeticOperator", replacement: "a - b", status: "Survived", testsCompleted: 0, coveredBy: ["t1"], location }] } },
});

/** A repo whose stand-in tools each leave a process and add `<name> <pid>` to `log`; with `stays`, Stryker does not end. */
function fixture(args: readonly string[], stays = false): { repo: string; log: string } {
  const repo = folder();
  const log = join(folder(), "left.txt");
  const put = (path: string, text: string): void => {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  };
  const leave = (name: string): string => `const fs = require("node:fs"), path = require("node:path");
const left = require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, ${LIFE_MS})"], { stdio: "ignore" });
left.unref();
fs.appendFileSync(${JSON.stringify(log)}, ${JSON.stringify(name)} + " " + left.pid + "\\n");
`;
  put("package.json", JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }));
  // The workspace runner writes a configuration of its own.
  if (!args.includes("--workspaces")) put("stryker.config.json", JSON.stringify({ testRunner: "vitest", mutate: ["src/add.ts"] }));
  put("src/add.ts", "export function add(a, b) {\n  return a + b;\n}\n");
  put("src/add.test.ts", 'import { it, expect } from "vitest";\nimport { add } from "./add";\nit("adds", () => { expect(add(1, 2)).toBe(3); });\n');
  put("node_modules/.bin/stryker", `#!/usr/bin/env node
${leave("stryker")}fs.appendFileSync(${JSON.stringify(log)}, "stryker " + process.pid + "\\n");
${stays ? `setTimeout(() => {}, ${LIFE_MS});` : `const file = path.resolve(JSON.parse(fs.readFileSync(process.argv[3], "utf8")).jsonReporter.fileName);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, ${JSON.stringify(REPORT)});`}
`);
  put("node_modules/.bin/vitest", `#!/usr/bin/env node
const coverage = process.argv.find((arg) => arg.includes("Directory="));
${leave("vitest")}if (coverage) {
  const dir = coverage.split("=")[1];
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "coverage-summary.json"), JSON.stringify({ total: { lines: { total: 1, covered: 1, pct: 100 } } }));
}
`);
  // What the workspace runner starts, as its own vitest runs.
  put("node_modules/vitest/package.json", JSON.stringify({ name: "vitest", version: "3.2.6" }));
  put("node_modules/vitest/vitest.mjs", `import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
${leave("workspace-vitest")}const args = process.argv.slice(2);
const config = args[args.indexOf("--config") + 1];
fs.writeFileSync(config + ".native.json", JSON.stringify({ root: process.cwd(), dir: process.cwd() }));
if (args[0] === "list") fs.writeFileSync(args.find((arg) => arg.startsWith("--json=")).slice(7), JSON.stringify([{ file: path.resolve("src/add.test.ts"), name: "adds" }]));
else fs.writeFileSync(args[args.indexOf("--outputFile") + 1], JSON.stringify({ numPassedTests: 1, success: true }));
`);
  for (const name of ["stryker", "vitest"]) chmodSync(join(repo, "node_modules", ".bin", name), 0o755);
  return { repo, log };
}

function start(repo: string, args: string[]): { cli: ChildProcess; out: string; ended: Promise<number | null> } {
  const out = join(folder(), "m8-out.json");
  const cli = spawn(process.execPath, ["--import", "tsx", CLI, repo, ...args, "--out", out], {
    cwd: REPO_ROOT,
    stdio: "ignore",
    env: { ...process.env, PATH: `${dirname(process.execPath)}:/usr/bin:/bin`, HARVEY_CLIENT_SANDBOX: "unavailable" },
  });
  return { cli, out, ended: new Promise((done, failed) => { cli.once("error", failed); cli.once("exit", done); }) };
}

const logged = (log: string): { name: string; pid: number }[] => (existsSync(log) ? readFileSync(log, "utf8") : "").trim().split("\n").filter(Boolean).map((line) => ({ name: line.split(" ")[0]!, pid: Number(line.split(" ")[1]) }));
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

interface Artifact { clientSandbox: { note: string } }

describe("what M8's runs leave running (GitLab #4049)", () => {
  it("is ended, and named for each run in the record", async () => {
    const { repo, log } = fixture([]);
    const { out, ended } = start(repo, []);
    expect(await ended).toBe(0);
    const left = logged(log);
    expect(left.map(({ name }) => name)).toEqual(["stryker", "stryker", "workspace-vitest", "vitest", "vitest"]);
    expect(left.filter(({ pid }) => ownedNow(pid) !== undefined)).toEqual([]);
    const { note } = (JSON.parse(readFileSync(out, "utf8")) as Artifact).clientSandbox;
    for (const run of ["Stryker", "M8's test file listing", "the line-coverage run", "the native vitest comparison"]) expect(note).toContain(`Harvey ended 1 process ${run} left running`);
    expect(note.split(LIMIT)).toHaveLength(2);
  });

  it("is ended in a workspace run, whose one record adds up its own runs and the nested ones", async () => {
    const { repo, log } = fixture(["--workspaces"]);
    const { out, ended } = start(repo, ["--workspaces"]);
    expect(await ended).toBe(0);
    const left = logged(log);
    expect(left.filter(({ name }) => name === "workspace-vitest")).toHaveLength(2);
    expect(left.filter(({ name }) => name === "stryker")).toHaveLength(2);
    expect(left.filter(({ pid }) => ownedNow(pid) !== undefined)).toEqual([]);
    const { note } = (JSON.parse(readFileSync(out, "utf8")) as Artifact).clientSandbox;
    expect(note).toContain("Harvey ended 2 processes the workspaces' own vitest runs left running");
    expect(note).toContain("Harvey ended 1 process Stryker left running");
    expect(note.split(LIMIT)).toHaveLength(2);
  });

  // A workspace run starts a second mutation-scan, whose Stryker leads a process group two levels below the one stopped.
  it.each([["a run", [], "SIGTERM"], ["a run", [], "SIGKILL"], ["a workspace run", ["--workspaces"], "SIGTERM"], ["a workspace run", ["--workspaces"], "SIGKILL"]] as const)("is ended with Stryker when %s (%j) is stopped by %s", async (_what, args, signal) => {
    const { repo, log } = fixture(args, true);
    const { cli, ended } = start(repo, [...args]);
    try {
      const stryker = () => logged(log).filter(({ name }) => name === "stryker");
      for (const by = Date.now() + 15_000; stryker().length < 2 && cli.exitCode === null && Date.now() < by;) await sleep(50);
      const run = stryker().map(({ pid }) => ownedNow(pid));
      expect(run.map((one) => one !== undefined), "Stryker and the process it started are running").toEqual([true, true]);
      // The run is watched once its group is recorded, which takes two reads of the process table.
      await sleep(1_000);
      cli.kill(signal);
      await ended;
      const running = (one: OwnedPid | undefined): boolean => ownedNow(one!.pid)?.started === one!.started;
      for (const by = Date.now() + 8_000; run.some(running) && Date.now() < by;) await sleep(50);
      expect(run.map(running)).toEqual([false, false]);
    } finally {
      cli.kill("SIGKILL");
    }
  });
});

// GitLab #4029, #4030, #4036, #4020, #4041: the reads run-audit makes by name, over a tree where the name is a FIFO, a socket
// or a link to a device. Each step runs in a process group of its own with a kill deadline, so a read that waits fails on the
// child's status and the git children it started go with it, and
// a preload that logs every open of an entry that is not a regular file, blocking or not.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const CHILD_DEADLINE_MS = 25_000;

const LOG_OPENS = `
const fs = require("node:fs"), Module = require("node:module");
const statSync = fs.statSync, append = fs.appendFileSync;
for (const name of ["openSync", "readFileSync"]) {
  const real = fs[name];
  fs[name] = function (path, ...rest) {
    let stat;
    try { stat = typeof path === "string" || Buffer.isBuffer(path) ? statSync(path) : undefined; } catch {}
    if (stat && !stat.isFile() && !stat.isDirectory() && String(path) !== "/dev/null") append(process.env.SPECIAL_OPEN_LOG, name + " " + String(path) + "\\\\n");
    return real.call(this, path, ...rest);
  };
}
Module.syncBuiltinESMExports();
`;

let work: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "h4029-"));
  writeFileSync(join(work, "log.cjs"), LOG_OPENS);
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

/** A fresh tree of `files`, named pipes at `pipes` and links to /dev/zero at `devices`. */
function tree(files: Record<string, string>, pipes: readonly string[] = [], devices: readonly string[] = [], root = mkdtempSync(join(work, "t-"))): string {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  for (const path of [...pipes, ...devices]) mkdirSync(dirname(join(root, path)), { recursive: true });
  if (pipes.length) execFileSync("mkfifo", pipes.map((path) => join(root, path)), { timeout: 10_000 });
  for (const path of devices) symlinkSync("/dev/zero", join(root, path));
  return root;
}

function step(args: string[]): { status: number | null; stdout: string; stderr: string; opens: string } {
  const log = join(mkdtempSync(join(work, "log-")), "opens");
  // spawnSync honours `detached`; its type does not list it, so the options are not written in the call.
  const options = {
    cwd: REPO, encoding: "utf8" as const, timeout: CHILD_DEADLINE_MS, killSignal: "SIGKILL" as const, maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, SPECIAL_OPEN_LOG: log }, detached: true,
  };
  const run = spawnSync(process.execPath, ["--require", join(work, "log.cjs"), "--import", "tsx", ...args], options);
  // The deadline kills the child alone: a git it started is still waiting on the pipe. ESRCH when nothing is left.
  if (run.pid) {
    try { process.kill(-run.pid, "SIGKILL"); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
  }
  return { status: run.status, stdout: run.stdout, stderr: run.stderr, opens: existsSync(log) ? readFileSync(log, "utf8") : "" };
}

/** A repository of one commit at `root`. */
function repository(root: string): string {
  const git = (...args: string[]) => execFileSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { timeout: 10_000 });
  git("init", "-q");
  git("commit", "-q", "--allow-empty", "-m", "one");
  return root;
}

/** A pipe in place of `name` in the Git directory `gitDir`. */
function plantPipe(gitDir: string, name: string): void {
  rmSync(join(gitDir, name), { force: true });
  tree({}, [name], [], gitDir);
}

/** `body` as a module run from the repository root; it sends its result with `send(value)`. */
function evaluate<T>(body: string): { result: T; opens: string } {
  const run = step(["--input-type=module", "-e", `const send = (value) => process.stdout.write(JSON.stringify(value));\n${body}`]);
  expect(run.status, run.stderr.slice(-2000)).toBe(0);
  return { result: JSON.parse(run.stdout) as T, opens: run.opens };
}

describe("the shared reader refuses a special file without opening it (GitLab #4036)", () => {
  it("opens neither a pipe nor a device link", () => {
    const root = tree({}, ["pipe"], ["zero"]);
    const { result, opens } = evaluate<string[]>(`
      import { readRegularFileText, readFileInside } from "./src/fs-walk.ts";
      const messages = [];
      for (const read of [() => readRegularFileText(${JSON.stringify(join(root, "pipe"))}), () => readRegularFileText(${JSON.stringify(join(root, "zero"))}), () => readFileInside(${JSON.stringify(root)}, ${JSON.stringify(join(root, "pipe"))})]) {
        try { read(); } catch (error) { messages.push(error.message); }
      }
      send(messages);
    `);
    expect(result).toHaveLength(3);
    expect(result[0]).toContain("not a regular file");
    expect(opens).toBe("");
  });
});

// .git itself, or what git opens inside it.
const GIT_ENTRIES: [string, (root: string) => void, string][] = [
  ["a pipe at .git", (root) => tree({}, [".git"], [], root), ".git"],
  ["a device link at .git", (root) => tree({}, [], [".git"], root), ".git"],
  ["a pipe at .git/HEAD", (root) => tree({}, [".git/HEAD"], [], root), ".git/HEAD"],
  ["a device link at .git/HEAD", (root) => tree({}, [], [".git/HEAD"], root), ".git/HEAD"],
];

describe("a special file in the git metadata stops no step (GitLab #4029)", () => {
  it.each(GIT_ENTRIES)("the audit context and the history probe finish on %s and name it", (_title, plant, named) => {
    const root = mkdtempSync(join(work, "git-"));
    tree({ "a.ts": "export const a = 1;\n" }, [], [], root);
    plant(root);
    const { result, opens } = evaluate<{ limitations: string[]; history: { state: string; reason?: string } }>(`
      import { beginFreshAuditContext } from "./src/audit-context.ts";
      import { gitHistoryInput } from "./src/scan/git-probe.ts";
      const capture = beginFreshAuditContext({ target: ${JSON.stringify(root)}, configuration: {}, engineRoot: ${JSON.stringify(mkdtempSync(join(work, "engine-")))} });
      send({ limitations: capture.finish([]).limitations, history: gitHistoryInput(${JSON.stringify(root)}) });
    `);
    expect(result.limitations).toContain(`The Git revision was not read: ${named} is not a regular file (a FIFO, socket or device).`);
    // git reads `.git` itself without waiting and answers that there is no repository; the walk then reports the entry.
    expect(result.history.state).toBe(named === ".git" ? "unusable" : "refused");
    expect(result.history.reason).toContain(named);
    expect(opens).toBe("");
  });

  // Each entry with a command that waits on it and, where there is one, a command that does not and so still runs.
  it.each<[string, string[], string[] | undefined]>([
    ["config", ["ls-files"], undefined],
    ["commondir", ["rev-parse", "--show-toplevel"], undefined],
    ["objects/info/alternates", ["ls-files"], undefined],
    ["index", ["ls-files"], ["log", "-n1", "--format=%H"]],
    ["packed-refs", ["rev-parse", "HEAD"], ["rev-parse", "--show-toplevel"]],
    ["shallow", ["rev-parse", "--is-shallow-repository"], ["rev-parse", "HEAD"]],
    ["info/exclude", ["ls-files", "--others", "--exclude-standard"], ["ls-files"]],
    ["info/attributes", ["status", "--porcelain"], ["log", "-n1", "--format=%H"]],
    ["info/grafts", ["log", "-n1", "--format=%H"], ["ls-files"]],
  ])("where .git/%s is a pipe, Harvey does not run the command that would wait and runs the one that would not", (name, waits, returns) => {
    const root = repository(mkdtempSync(join(work, "repo-")));
    plantPipe(join(root, ".git"), name);
    const { result } = evaluate<string[]>(`
      import { runClientGit } from "./src/client-git.ts";
      send(${JSON.stringify([waits, ...(returns ? [returns] : [])])}.map((args) => { try { runClientGit(${JSON.stringify(root)}, args); return "ran"; } catch (error) { return error.message; } }));
    `);
    expect(result).toEqual([`client-git: .git/${name} is not a regular file (a FIFO, socket or device), so Harvey does not run \`git ${waits[0]}\` in this checkout`, ...(returns ? ["ran"] : [])]);
  });

  it("does not clone a repository whose packed-refs is a pipe", () => {
    const root = repository(mkdtempSync(join(work, "repo-")));
    plantPipe(join(root, ".git"), "packed-refs");
    const { result } = evaluate<string>(`
      import { cloneClientRepository } from "./src/client-git.ts";
      try { cloneClientRepository(${JSON.stringify(root)}, ${JSON.stringify(join(work, "clone-4029"))}); send("cloned"); } catch (error) { send(error.message); }
    `);
    expect(result).toContain(".git/packed-refs is not a regular file");
  });

  // What git finds where the first `.git` on the way up is not the one it uses.
  it.each<[string, (outer: string) => [string, string]]>([
    ["a bare repository at the target", (outer) => {
      execFileSync("git", ["init", "-q", "--bare", outer], { timeout: 10_000 });
      plantPipe(outer, "config");
      return [outer, "config"];
    }],
    ["a repository above an empty .git folder", (outer) => {
      plantPipe(join(repository(outer), ".git"), "config");
      mkdirSync(join(outer, "inner/.git"), { recursive: true });
      return [join(outer, "inner"), ".git/config"];
    }],
    ["a .git file naming a folder whose name ends in a space", (outer) => {
      mkdirSync(join(outer, "meta "));
      plantPipe(join(outer, "meta "), "HEAD");
      tree({ "work/.git": `gitdir: ${join(outer, "meta ")}\n` }, [], [], outer);
      return [join(outer, "work"), "HEAD in the Git directory that .git names"];
    }],
  ])("finds the pipe in %s", (_title, plant) => {
    const [root, named] = plant(mkdtempSync(join(work, "find-")));
    const { result } = evaluate<string>(`
      import { runClientGit } from "./src/client-git.ts";
      try { runClientGit(${JSON.stringify(root)}, ["rev-parse", "--show-toplevel"]); send("ran"); } catch (error) { send(error.message); }
    `);
    expect(result).toContain(`client-git: ${named} is not a regular file`);
  });

  it("the M3 row of a run whose history Harvey does not read names the entry", () => {
    const root = repository(mkdtempSync(join(work, "repo-")));
    plantPipe(join(root, ".git"), "packed-refs");
    const { result } = evaluate<{ kind: string; reason: string }>(`
      import { AUDIT_RUNNERS } from "./src/audit-runners.ts";
      import { probeExec } from "./src/probe-exec.ts";
      const row = await AUDIT_RUNNERS.find((runner) => runner.module === "M3").run({
        targetDir: ${JSON.stringify(root)}, env: {}, readFindings: () => [], readArtifact: () => undefined,
        exec: () => probeExec(process.execPath, ["--import", "tsx", "src/cli/hotspot-scan.ts", ${JSON.stringify(root)}]),
      });
      send(row);
    `);
    expect(result.kind).toBe("not-assessed");
    expect(result.reason).toContain(".git/packed-refs is not a regular file");
    expect(result.reason).not.toContain("run against a git checkout");
  });

  it("the Lighthouse target identity finishes on pipes at .git/HEAD and .git/config, and says the commit is unknown", () => {
    const root = tree({ "package.json": "{}" }, [".git/HEAD", ".git/config"]);
    const { result, opens } = evaluate<{ gitNote?: string; gitCommit?: string }>(`
      import { readTargetIdentity } from "./src/lighthouse-provenance.ts";
      send(readTargetIdentity(${JSON.stringify(root)}));
    `);
    expect(result.gitCommit).toBeUndefined();
    expect(result.gitNote).toContain("HEAD did not resolve");
    expect(opens).toBe("");
  });

  it("the revision reader of the effectiveness CLI refuses a pipe at .git/HEAD instead of waiting", () => {
    const root = tree({}, [".git/HEAD"]);
    const { result, opens } = evaluate<string>(`
      import { readSourceRevision } from "./src/source-revision.ts";
      try { readSourceRevision(${JSON.stringify(root)}); send("read"); } catch (error) { send(error.message); }
    `);
    expect(result).toContain("not a regular file");
    expect(opens).toBe("");
  });
});

interface Row { id: string; evidence: string }

/** detect-static, the step run-audit starts for the bundle tier. */
function detectStatic(target: string): { rows: Row[]; opens: string } {
  const out = join(mkdtempSync(join(work, "out-")), "out.json");
  const run = step(["src/cli/static-detect.ts", target, "--out", out]);
  expect(run.status, run.stderr.slice(-2000)).toBe(0);
  return { rows: JSON.parse(readFileSync(out, "utf8")) as Row[], opens: run.opens };
}

const NEXT = { "package.json": JSON.stringify({ name: "n", dependencies: { next: "15.0.0" } }), "app/page.tsx": "export default function P() { return null; }\n" };
const VITE = { "package.json": JSON.stringify({ name: "v", dependencies: { vite: "5.0.0" } }), "vite.config.ts": "export default {};\n" };
const ROUTES = JSON.stringify({ pages: { "/": ["static/chunks/a.js", "static/chunks/b.js"] } });
const BUILDS: [string, Record<string, string>, string[], string[]][] = [
  ["the build manifest", NEXT, [".next/build-manifest.json"], []],
  ["the app manifest and two chunks", { ...NEXT, ".next/build-manifest.json": ROUTES }, [".next/app-build-manifest.json", ".next/static/chunks/a.js"], [".next/static/chunks/b.js"]],
  ["a client reference manifest and the app routes manifest", { ...NEXT, ".next/build-manifest.json": "{\"pages\":{}}" }, [".next/server/app/page_client-reference-manifest.js", ".next/app-path-routes-manifest.json"], []],
  ["dist/index.html", VITE, ["dist/index.html"], []],
  ["the entry script dist/index.html names", { ...VITE, "dist/index.html": "<script type=\"module\" src=\"/assets/i.js\"></script>\n" }, ["dist/assets/i.js"], []],
];

describe("a special file in the build output stops no bundle check (GitLab #4030)", () => {
  it.each(BUILDS)("detect-static finishes and names %s", (_title, files, pipes, devices) => {
    const { rows, opens } = detectStatic(tree(files, pipes, devices));
    const row = rows.filter((finding) => finding.id === "M7-SPECIAL-00");
    expect(row).toHaveLength(1);
    for (const path of [...pipes, ...devices]) expect(row[0]!.evidence).toContain(path);
    expect(opens).toBe("");
  });

  it("reads the assets of a dist with no index.html, and a stats file, the same way", () => {
    const root = tree({ "dist/assets/j.js": "export const j = 1;\n" }, ["dist/assets/i.js", "stats.json"]);
    const { result, opens } = evaluate<Row[]>(`
      import { parseBundleAnalyzerStats, parseViteBundleStats, unreadBuildFileRows } from "./src/detectors/bundle-stats.ts";
      const unread = new Set();
      const findings = [...parseViteBundleStats(${JSON.stringify(join(root, "dist"))}, { unread }), ...parseBundleAnalyzerStats(${JSON.stringify(join(root, "stats.json"))}, { unread })];
      send([...findings, ...unreadBuildFileRows(${JSON.stringify(root)}, unread, [])]);
    `);
    expect(result.find((finding) => finding.id === "M7B-V0")?.evidence).toContain("(1 chunks");
    expect(result.find((finding) => finding.id === "M7-SPECIAL-00")?.evidence).toMatch(/dist\/assets\/i\.js; stats\.json\./);
    expect(opens).toBe("");
  });
});

describe("the readiness line names the entry that stopped the source binding (GitLab #4020)", () => {
  it.each([["build/p.mts", false], [".git/HEAD", true]] as const)("names %s from the source root", (path, repository) => {
    const root = tree({ "a.ts": "export const a = 1;\n" });
    if (repository) {
      execFileSync("git", ["init", "-q", root], { timeout: 10_000 });
      rmSync(join(root, path));
    }
    tree({}, [path], [], root);
    const { result } = evaluate<string>(`
      import { captureSourceSentinel, refusedSpecialEntry } from "./src/disposable-target.ts";
      import { readinessNotAssessedLine } from "./src/audit-readiness-cli-boundary.ts";
      try { await captureSourceSentinel(${JSON.stringify(root)}); send("bound"); } catch (error) { send(readinessNotAssessedLine(refusedSpecialEntry(error), [])); }
    `);
    expect(result).toContain(`READINESS NOT ASSESSED — ${path} is not a regular file (a FIFO, socket or device)`);
    expect(result).not.toContain(root);
    // run-audit prints this line: its own run is too long for this suite.
    const cli = readFileSync(join(REPO, "src/cli/run-audit.ts"), "utf8");
    expect(cli).toContain("readinessSpecialEntry = refusedSpecialEntry(error);");
    expect(cli).toContain("console.error(readinessNotAssessedLine(readinessSpecialEntry, heldCredentials()))");
  });
});

describe("the readiness line for an entry outside the source (GitLab #4020)", () => {
  it("names no folder outside the source", () => {
    const outer = mkdtempSync(join(work, "outer-"));
    tree({ "source/a.ts": "export const a = 1;\n", "source/.git": `gitdir: ${join(outer, "private-client-folder")}\n`, "private-client-folder/objects/.keep": "" }, ["private-client-folder/HEAD"], [], outer);
    const { result } = evaluate<string>(`
      import { captureSourceSentinel, refusedSpecialEntry } from "./src/disposable-target.ts";
      import { readinessNotAssessedLine } from "./src/audit-readiness-cli-boundary.ts";
      try { await captureSourceSentinel(${JSON.stringify(join(outer, "source"))}); send("bound"); } catch (error) { send(readinessNotAssessedLine(refusedSpecialEntry(error), [])); }
    `);
    expect(result).toContain("READINESS NOT ASSESSED — an entry outside the source, which its Git metadata leads to, is not a regular file");
    expect(result).not.toContain("private-client-folder");
    expect(result).not.toContain("..");
  });
});

describe("a manifest in a linked package outside the target (GitLab #4041)", () => {
  it("is named without the outside package's folder names", () => {
    const outer = mkdtempSync(join(work, "out4041-"));
    const core = "outside/node_modules/@stryker-mutator/core";
    tree({
      "member/package.json": JSON.stringify({ name: "m", version: "1.0.0" }),
      "member/stryker.config.json": "{\"testRunner\":\"vitest\",\"mutate\":[\"src/a.ts\"]}\n",
      "member/src/a.ts": "export const a = 1;\n",
      "member/src/a.test.ts": "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n",
      [`${core}/package.json`]: JSON.stringify({ name: "@stryker-mutator/core", version: "1.0.0", main: "private-folder/i.js" }),
      [`${core}/private-folder/i.js`]: "",
    }, [`${core}/private-folder/package.json`], [], outer);
    mkdirSync(join(outer, "member/node_modules/@stryker-mutator"), { recursive: true });
    symlinkSync(join(outer, core), join(outer, "member/node_modules/@stryker-mutator/core"));
    const out = join(mkdtempSync(join(work, "out-")), "out.json");
    const run = step(["src/cli/mutation-scan.ts", join(outer, "member"), "--out", out]);
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    const row = (JSON.parse(readFileSync(out, "utf8")) as { findings: Row[] }).findings.find((finding) => finding.id === "M8-SPECIAL-00");
    expect(row?.evidence).toContain("a folder over it holds `package.json`");
    expect(row?.evidence).not.toContain("private-folder");
  });
});

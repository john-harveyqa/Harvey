// GitLab #4029, #4030, #4036, #4020, #4041: the reads run-audit makes by name, over a tree where the name is a FIFO, a socket
// or a link to a device. Each step runs in a process group of its own with a kill deadline, so a read that waits fails on the
// child's status and the git children it started go with it, and
// a preload that logs every open of an entry that is not a regular file, blocking or not.

import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { readEntriesSafe, statSafe } from "./fs-walk.js";
import { signalOwnedGroup } from "./process-group-signal.js";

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

/** A repository whose history holds a merge-free rename with an edit, then another edit, so `src/b.ts` has churn. */
function history(root: string): string {
  const git = (...args: string[]) => execFileSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { timeout: 10_000 });
  const body = (mark: string) => Array.from({ length: 30 }, (_, at) => `export const v${at} = ${at};`).join("\n") + `\n// ${mark}\n`;
  git("init", "-q");
  tree({ "src/a.ts": body("one"), ".gitignore": "ignored.txt\n", "ignored.txt": "x" }, [], [], root);
  git("add", "-A");
  git("commit", "-q", "-m", "one");
  git("mv", "src/a.ts", "src/b.ts");
  writeFileSync(join(root, "src/b.ts"), body("two"));
  git("commit", "-q", "-am", "rename with an edit");
  git("tag", "-a", "v1", "-m", "v1");
  writeFileSync(join(root, "src/b.ts"), body("three"));
  git("commit", "-q", "-am", "edit");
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

// Each launcher call's arguments as written, and the SHAPES name it is measured under, or why it needs none.
const CALL_SITES: Record<string, string> = {
  "src/ai-authorship-history.ts: log --no-walk --stdin --name-only --format=tformat:%x00%H *": "logWindow logWindowHere",
  "src/ai-authorship-history.ts: log -n* --format=tformat:%H%x00%ct%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00 HEAD *": "logCommits logCommitsHere",
  "src/ai-authorship-history.ts: rev-list --count HEAD *": "count countHere",
  "src/ai-authorship-history.ts: rev-parse --is-shallow-repository": "shallow",
  "src/ai-authorship-history.ts: rev-parse --show-prefix": "prefix",
  "src/ai-authorship-history.ts: rev-parse --verify --quiet HEAD": "verify",
  "src/cli/genai-admission-census.ts: log --no-merges --name-only --format=*": "refused beside any pipe: a corpus census tool, not part of an audit",
  "src/cli/hotspot-scan.ts: log --since=90 days ago --name-only --pretty=format:": "logSince",
  "src/cli/review-scope.ts: log --first-parent --merges -n* --format=%H%x09%s *": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: rev-list --first-parent *": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: rev-parse --show-toplevel": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: rev-parse --symbolic-full-name --verify --quiet *": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: rev-parse --verify *": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: rev-parse --verify --quiet *": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: rev-parse --verify HEAD^{commit}": "Harvey's own repository or clone",
  "src/cli/review-scope.ts: status --porcelain --untracked-files=all --ignored -- *": "Harvey's own repository or clone",
  "src/cli/spawn-policy-layout.ts: rev-parse --verify --quiet *": "Harvey's own repository or clone",
  "src/cli/simplify-scan.ts: ls-files -z": "files",
  "src/cli/verified-source-policy.ts: ls-files -z": "files",
  "src/cli/verified-source-policy.ts: rev-parse --is-inside-work-tree": "inside",
  "src/cli/verified-source-policy.ts: rev-parse --show-toplevel": "toplevel",
  "src/client-git.ts: rev-list --objects --no-walk --missing=print *": "Harvey's own repository or clone",
  "src/client-git.ts: rev-parse --absolute-git-dir --is-inside-git-dir": "gitdir",
  "src/client-git.ts: rev-parse --path-format=absolute --git-path objects": "Harvey's own repository or clone",
  "src/client-git.ts: rev-parse --path-format=absolute --git-path shallow": "Harvey's own repository or clone",
  "src/client-git.ts: rev-parse --show-cdup": "cdup",
  "src/client-git.ts: rev-parse --verify --quiet *": "refused beside any pipe: the fix tier's baseline commit",
  "src/client-git.ts: rev-parse --verify --quiet HEAD^{commit}": "Harvey's own repository or clone",
  "src/fix/execute.ts: rev-parse --git-common-dir": "common",
  "src/fix/execute.ts: rev-parse --verify *": "peel",
  "src/fix/gate.ts: rev-parse HEAD": "head",
  "src/fix/transport.ts: rev-parse --git-common-dir": "common",
  "src/own-fixture-history.ts: log -1 --format=%H": "logLast",
  "src/pentest/live-standup.ts: rev-parse HEAD": "head",
  "src/pentest/live-standup.ts: status --workdir * -o env": "not git: the supabase CLI",
  "src/review-policy-merge.ts: rev-list --first-parent *": "Harvey's own repository or clone",
  "src/review-policy-merge.ts: rev-list --first-parent --parents * ^*": "Harvey's own repository or clone",
  "src/scan/duplication.ts: ls-files -z --others --ignored --exclude-standard -- *": "ignored",
  "src/scan/duplication.ts: rev-parse --show-toplevel": "toplevel",
  "src/scan/git-probe.ts: rev-parse --show-toplevel": "toplevel",
  "src/scan/scan-scope.ts: ls-files -z": "files",
  "src/scan/scan-scope.ts: rev-parse --is-inside-work-tree": "inside",
  "src/vitals-history.ts: check-attr -z --stdin filter": "attr",
  "src/vitals-history.ts: diff-index --name-only --no-renames --diff-filter=D -z HEAD --": "deleted",
  "src/vitals-history.ts: log --format= --name-only --no-merges --no-renames --since=2.years.ago -- *": "logPaths",
  "src/vitals-history.ts: ls-files -z": "files",
  "src/vitals-history.ts: ls-files -z -- :(literal)*": "Harvey's own repository or clone",
  "src/vitals-history.ts: rev-parse --show-object-format": "Harvey's own repository or clone",
  "src/vitals-history.ts: rev-parse --show-toplevel": "toplevel",
  "src/vitals-history.ts: rev-parse HEAD": "head",
  "src/vitals-history.ts: status --porcelain -z --untracked-files=normal": "status",
};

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

  // Every command shape Harvey runs in a client checkout, by the name the table below uses.
  const COMMIT_FORMAT = "--format=tformat:%H%x00%ct%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00";
  const WINDOW = ["log", "--no-walk", "--stdin", "--name-only", "--format=tformat:%x00%H"];
  const SHAPES: Record<string, string[]> = {
    toplevel: ["rev-parse", "--show-toplevel"], cdup: ["rev-parse", "--show-cdup"], prefix: ["rev-parse", "--show-prefix"],
    inside: ["rev-parse", "--is-inside-work-tree"], common: ["rev-parse", "--git-common-dir"], gitdir: ["rev-parse", "--absolute-git-dir", "--is-inside-git-dir"],
    shallow: ["rev-parse", "--is-shallow-repository"], head: ["rev-parse", "HEAD"], verify: ["rev-parse", "--verify", "--quiet", "HEAD"],
    count: ["rev-list", "--count", "HEAD"], countHere: ["rev-list", "--count", "HEAD", "--", "."],
    files: ["ls-files", "-z"],
    // The second path is inside the folder the sparse layout collapses.
    ignored: ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", ":(literal)ignored.txt", ":(literal)out/ignored.txt"],
    logSince: ["log", "--since=90 days ago", "--name-only", "--pretty=format:"],
    logCommits: ["log", "-n5", COMMIT_FORMAT, "HEAD"], logCommitsHere: ["log", "-n5", COMMIT_FORMAT, "HEAD", "--", "."],
    logLast: ["log", "-1", "--format=%H"], logWindow: WINDOW, logWindowHere: [...WINDOW, "--", "."],
    clone: ["clone"], scannerClone: ["clone", "file://"],
    // In no entry's list: these are started beside none of them.
    peel: ["rev-parse", "--verify", "HEAD^{commit}"], status: ["status", "--porcelain", "-z", "--untracked-files=normal"],
    attr: ["check-attr", "-z", "--stdin", "filter"], deleted: ["diff-index", "--name-only", "-z", "HEAD", "--"],
    logPaths: ["log", "--format=", "--name-only", "--no-renames", "--", "b.ts"], logBare: ["log"], logOther: ["log", "-n5", "--format=%d", "HEAD"],
    revAll: ["rev-parse", "--all"], filesWith: ["ls-files", "--with-tree=HEAD"],
  };
  const PLACE = ["toplevel", "cdup", "prefix", "inside", "common", "gitdir"];
  const IDS = ["head", "verify"];
  const COUNTS = ["count", "countHere"];
  const NAME_LOGS = ["logSince", "logWindow", "logWindowHere"];
  const COMMIT_LOGS = ["logCommits", "logCommitsHere", "logLast"];
  const STARTED: [string, string[]][] = [
    ["HEAD", []], ["commondir", []], ["config", []], ["objects/info/alternates", []],
    ["packed-refs", []],
    ["index", [...PLACE, "shallow", ...IDS, ...COUNTS, ...COMMIT_LOGS, "clone"]],
    ["shallow", [...PLACE, ...IDS, "files", "ignored"]],
    ["info/exclude", [...PLACE, "shallow", ...IDS, ...COUNTS, "files", ...NAME_LOGS, ...COMMIT_LOGS, "clone", "scannerClone"]],
    ["info/attributes", [...PLACE, "shallow", ...IDS, ...COUNTS, "files", "ignored"]],
    ["info/grafts", [...PLACE, "shallow", ...IDS, "files", "ignored"]],
  ];

  /** Runs every shape through the launcher in `root` and really starts each one it accepts, so a listed shape that waits fails the deadline. */
  function runShapes({ root, head }: { root: string; head: string }): Record<string, string> {
    return evaluate<Record<string, string>>(`
      import { execFileSync } from "node:child_process";
      import { cloneClientRepository, gitMetadataRefusal, runClientGit } from "./src/client-git.ts";
      const root = ${JSON.stringify(root)}, out = {};
      const head = ${JSON.stringify(head)};
      for (const [name, args] of Object.entries(${JSON.stringify(SHAPES)})) {
        try {
          if (name === "scannerClone") {
            const refused = gitMetadataRefusal(root, args);
            if (refused !== undefined) throw new Error(refused);
            execFileSync("git", ["clone", "--quiet", "file://" + root, root + "-scanner"], { stdio: "ignore" });
          } else if (name === "clone") cloneClientRepository(root, root + "-clone");
          else runClientGit(root, args, args.includes("--stdin") ? { input: name === "attr" ? "src/b.ts\\0" : head + "\\n" } : {});
          out[name] = "ran";
        } catch (error) { out[name] = error.message; }
      }
      send(out);
    `).result;
  }

  const at = (root: string) => (...args: string[]) => execFileSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { encoding: "utf8", timeout: 10_000 }).trim();

  /** Settings that make git read more; the conditional include makes it resolve the branch, here held only in packed-refs. */
  function configured(root: string): { root: string; head: string } {
    const git = at(root);
    for (const [key, value] of [["attr.tree", "HEAD"], ["log.decorate", "full"], ["diff.renames", "copies"], ["core.commitGraph", "true"], ["includeIf.onbranch:nowhere.path", "extra"]]) git("config", key!, value!);
    git("pack-refs", "--all", "--prune");
    return { root, head: git("rev-parse", "HEAD") };
  }

  /** The layouts every shape is run on. */
  const LAYOUTS: Record<string, () => { root: string; head: string }> = {
    // A merge, a tag, a file renamed and edited in one commit, and a submodule added inside the logs' window.
    "history with a submodule": () => {
      const root = history(mkdtempSync(join(work, "rich-")));
      at(root)("checkout", "-q", "-b", "side");
      tree({ "src/side.ts": "export const side = 1;\n" }, [], [], root);
      at(root)("add", "-A");
      at(root)("commit", "-q", "-m", "on a side branch");
      at(root)("checkout", "-q", "-");
      at(root)("merge", "-q", "--no-ff", "-m", "merge the side branch", "side");
      expect(Number(at(root)("rev-list", "--merges", "--count", "HEAD"))).toBeGreaterThan(0);
      at(root)("-c", "protocol.file.allow=always", "submodule", "add", "-q", repository(mkdtempSync(join(work, "sub-"))), "sub");
      at(root)("commit", "-q", "-m", "add a submodule");
      return configured(root);
    },
    "sparse index": () => {
      const root = history(mkdtempSync(join(work, "sparse-")));
      tree({ "out/deep/c.ts": "export const c = 1;\n" }, [], [], root);
      at(root)("add", "-A");
      at(root)("commit", "-q", "-m", "a folder to leave out");
      at(root)("sparse-checkout", "set", "--cone", "--sparse-index", "src");
      expect(at(root)("ls-files", "--sparse")).toContain("out/\n");
      return configured(root);
    },
  };

  it.each(Object.keys(LAYOUTS))("runs every shape where nothing is a pipe: %s", (layout) => {
    const result = runShapes(LAYOUTS[layout]!());
    for (const name of Object.keys(SHAPES)) expect(result[name], name).not.toContain("is not a regular file");
  });

  it.each(Object.keys(LAYOUTS).flatMap((layout) => STARTED.map(([name, started]) => [name, layout, started] as const)))("where .git/%s is a pipe (%s), starts only the shapes listed for it, and each of them returns", (name, layout, started) => {
    const repo = LAYOUTS[layout]!();
    plantPipe(join(repo.root, ".git"), name);
    const result = runShapes(repo);
    for (const shape of Object.keys(SHAPES)) {
      if (started.includes(shape)) expect(result[shape], shape).toBe("ran");
      else expect(result[shape], shape).toContain(`client-git: .git/${name} is not a regular file`);
    }
  });

  it("starts nothing for a caller that names no command", () => {
    const { root } = LAYOUTS["history with a submodule"]!();
    plantPipe(join(root, ".git"), "info/exclude");
    expect(evaluate<string>(`
      import { gitMetadataRefusal } from "./src/client-git.ts";
      send(gitMetadataRefusal(${JSON.stringify(root)}, []));
    `).result).toContain(".git/info/exclude is not a regular file");
  });

  it("asks for each command of the stored-objects runner, not once", () => {
    const { root } = LAYOUTS["history with a submodule"]!();
    plantPipe(join(root, ".git"), "shallow");
    const { result } = evaluate<string[]>(`
      import { storedObjectsGit } from "./src/client-git.ts";
      const git = storedObjectsGit(${JSON.stringify(root)});
      send([["rev-parse", "--show-toplevel"], ["rev-parse", "--is-shallow-repository"]].map((args) => { try { git(args); return "ran"; } catch (error) { return error.message; } }));
    `);
    expect(result[0]).toBe("ran");
    expect(result[1]).toContain(".git/shallow is not a regular file");
  });

  // A new or changed call fails here until CALL_SITES names its shape among SHAPES above,
  // or a note of why it needs none. A shape left out of every list is refused beside a pipe.
  it("every git command written beside the launcher is a known shape", () => {
    const { result } = evaluate<string[]>(`
      import { execFileSync } from "node:child_process";
      import { readFileSync } from "node:fs";
      import ts from "typescript";
      const reads = new Set(["rev-parse", "ls-files", "status", "diff-index", "log", "check-attr", "rev-list"]);
      const files = execFileSync("git", ["grep", "-lE", "client-git(\\\\.js)?\\"", "--", "src/*.ts", ":!*.test.ts"], { encoding: "utf8" }).split("\\n").filter(Boolean);
      const found = new Set();
      for (const file of [...files, "src/client-git.ts"]) {
        const walk = (node) => {
          // The launcher's own tables of shapes are not call sites.
          if (file === "src/client-git.ts" && ts.isVariableDeclaration(node) && /^[A-Z_]+$/.test(node.name.text)) return;
          if (ts.isArrayLiteralExpression(node) && node.elements[0] && ts.isStringLiteral(node.elements[0]) && reads.has(node.elements[0].text)) {
            const written = node.elements.map((part) => ts.isStringLiteralLike(part) ? part.text : ts.isTemplateExpression(part) ? part.head.text + "*" : "*");
            found.add(file + ": " + written.join(" "));
          }
          ts.forEachChild(node, walk);
        };
        walk(ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true));
      }
      send([...found].sort());
    `);
    expect(result).toEqual(Object.keys(CALL_SITES).sort());
    for (const [site, named] of Object.entries(CALL_SITES)) {
      if (/^(refused beside any pipe: |not git: |Harvey's own )/.test(named)) continue;
      for (const shape of named.split(" ")) expect(Object.keys(SHAPES), site).toContain(shape);
    }
  });

  // git reads a path in `.git` or `commondir` only as far as its first NUL, and Node's refusal of such a path quotes it.
  const AFTER_NUL = "\0plainword-marker /made/up/folder\n";
  it.each<[string, (root: string) => void]>([
    [".git/commondir", (root) => writeFileSync(join(root, ".git/commondir"), `.${AFTER_NUL}`)],
    ["the .git pointer file", (root) => { renameSync(join(root, ".git"), join(root, "meta")); writeFileSync(join(root, ".git"), `gitdir: meta${AFTER_NUL}`); }],
  ])("reads the history where %s holds a NUL, as git does, and prints nothing after it", (_file, plant) => {
    const root = history(mkdtempSync(join(work, "nul-")));
    plant(root);
    const { result } = evaluate<{ refusal?: string; history: { state: string }; availability: string }>(`
      import { readAiAuthorshipHistory } from "./src/ai-authorship-history.ts";
      import { gitHistoryInput, gitRefusalOf } from "./src/scan/git-probe.ts";
      import { prepareVitalsRun, vitalsAvailability, vitalsAvailabilityFinding } from "./src/vitals-history.ts";
      const root = ${JSON.stringify(root)};
      const run = prepareVitalsRun({ targetDir: root, toolVersion: "0.2.0", cacheRoot: ${JSON.stringify(mkdtempSync(join(work, "cache-")))} });
      const availability = vitalsAvailability({ files_analyzed: 0 }, run.binding, false, undefined, readAiAuthorshipHistory(root));
      send({ refusal: gitRefusalOf(root), history: gitHistoryInput(root), availability: vitalsAvailabilityFinding(availability).evidence });
      run.cleanup();
    `);
    const said = JSON.stringify(result);
    expect(said).not.toContain("plainword-marker");
    expect(said).not.toContain("made/up");
    expect(result.refusal).toBeUndefined();
    expect(result.history.state).toBe("root");
  });

  it("refuses in fixed words where the check of an entry throws, and repeats nothing of the error", async () => {
    const root = tree({ ".git/HEAD": "ref: refs/heads/main\n" });
    vi.resetModules();
    vi.doMock("./fs-walk.js", async (original) => ({ ...(await original<Record<string, unknown>>()), isSpecialFile: () => { throw new Error("plainword-marker /made/up/folder"); } }));
    try {
      const { gitMetadataRefusal } = await import("./client-git.js");
      expect(gitMetadataRefusal(root, [])).toBe("client-git: .git/HEAD could not be checked, so Harvey runs no git command in this checkout");
    } finally {
      vi.doUnmock("./fs-walk.js");
      vi.resetModules();
    }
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
    ["a repository whose HEAD is a link to a branch only packed-refs holds", (outer) => {
      repository(outer);
      execFileSync("git", ["-C", outer, "pack-refs", "--all"], { timeout: 10_000 });
      const branch = execFileSync("git", ["-C", outer, "symbolic-ref", "HEAD"], { encoding: "utf8", timeout: 10_000 }).trim();
      rmSync(join(outer, ".git/HEAD"));
      symlinkSync(branch, join(outer, ".git/HEAD"));
      plantPipe(join(outer, ".git"), "config");
      return [outer, ".git/config"];
    }],
    ["a bare repository that also holds an empty .git folder", (outer) => {
      execFileSync("git", ["init", "-q", "--bare", outer], { timeout: 10_000 });
      mkdirSync(join(outer, ".git"));
      plantPipe(outer, "config");
      return [outer, "config"];
    }],
    ["a repository above a .git that is a pipe", (outer) => {
      plantPipe(join(repository(outer), ".git"), "config");
      tree({}, ["inner/.git"], [], outer);
      return [join(outer, "inner"), ".git/config"];
    }],
    ["the repository a linked target really lies in", (outer) => {
      mkdirSync(join(outer, "real"));
      plantPipe(join(repository(join(outer, "real")), ".git"), "config");
      mkdirSync(join(outer, "real/sub"));
      symlinkSync(join(outer, "real/sub"), join(outer, "linked"));
      return [join(outer, "linked"), ".git/config"];
    }],
  ])("finds the pipe in %s", (_title, plant) => {
    const [root, named] = plant(mkdtempSync(join(work, "find-")));
    const { result } = evaluate<string>(`
      import { runClientGit } from "./src/client-git.ts";
      try { runClientGit(${JSON.stringify(root)}, ["rev-parse", "--show-toplevel"]); send("ran"); } catch (error) { send(error.message); }
    `);
    expect(result).toContain(`client-git: ${named} is not a regular file`);
  });

  const m3Row = (root: string) => evaluate<{ kind: string; reason?: string; unitsExamined?: number; findings?: { id: string }[] }>(`
    import { AUDIT_RUNNERS } from "./src/audit-runners.ts";
    import { probeExec } from "./src/probe-exec.ts";
    send(await AUDIT_RUNNERS.find((runner) => runner.module === "M3").run({
      targetDir: ${JSON.stringify(root)}, env: {}, readFindings: () => [], readArtifact: () => undefined,
      exec: () => probeExec(process.execPath, ["--import", "tsx", "src/cli/hotspot-scan.ts", ${JSON.stringify(root)}]),
    }));
  `).result;

  it.each(["info/exclude"])("M3 reads a history with a rename where .git/%s is a pipe", (name) => {
    const root = history(mkdtempSync(join(work, "m3-")));
    plantPipe(join(root, ".git"), name);
    const row = m3Row(root);
    expect(row.kind, row.reason).toBe("examined");
    expect(row.unitsExamined).toBeGreaterThan(0);
  });

  it.each(["index", "packed-refs", "shallow", "info/attributes", "info/grafts"])("M3 is not assessed, naming .git/%s, where that is a pipe", (name) => {
    const root = history(mkdtempSync(join(work, "m3-")));
    plantPipe(join(root, ".git"), name);
    const row = m3Row(root);
    expect(row.kind).toBe("not-assessed");
    expect(row.reason).toContain(`client-git: .git/${name} is not a regular file`);
    expect(row.reason).not.toContain("run against a git checkout");
    expect(row.reason).not.toContain("characters elided");
  });

  // The pass starts TruffleHog, which clones the target itself: a stand-in that does only that.
  it.each(["index", "packed-refs", "shallow", "info/attributes", "info/grafts"])("starts no scanner clone where .git/%s is a pipe, and SEC-TH-GH-00 names it", (name) => {
    const root = history(mkdtempSync(join(work, "th-")));
    plantPipe(join(root, ".git"), name);
    const bin = mkdtempSync(join(work, "bin-"));
    writeFileSync(join(bin, "trufflehog"), '#!/bin/sh\nfor arg in "$@"; do case "$arg" in file://*) git clone -q "$arg" "$(mktemp -d)/c" ;; esac; done\n', { mode: 0o755 });
    const { result } = evaluate<Row[]>(`
      process.env.PATH = ${JSON.stringify(bin)} + ":" + process.env.PATH;
      import("./src/scan/secrets.ts").then(({ scanSecrets }) => send(scanSecrets(${JSON.stringify(root)}, ${JSON.stringify(root)}, undefined, {})));
    `);
    const row = result.filter((finding) => finding.id === "SEC-TH-GH-00");
    expect(row).toHaveLength(1);
    expect(row[0]!.evidence).toContain(`.git/${name} is not a regular file`);
  });

  it("the scan scope falls back to the working tree where the index is a pipe, and carries the entry's name", () => {
    const root = history(mkdtempSync(join(work, "scope-")));
    plantPipe(join(root, ".git"), "index");
    const { result } = evaluate<{ refusal?: string; copied: boolean }>(`
      import { existsSync } from "node:fs";
      import { resolveScanScope } from "./src/scan/scan-scope.ts";
      const scope = resolveScanScope(${JSON.stringify(root)});
      send({ refusal: scope.gitRefusal, copied: existsSync(scope.scanDir + "/src/b.ts") });
      scope.cleanup();
    `);
    expect(result.copied).toBe(true);
    expect(result.refusal).toContain(".git/index is not a regular file");
  });

  // Vitals needs the history, a clone and the work tree's state, and every listed entry stops one of them.
  it("the Vitals tier takes a checkout with a listed pipe as one without history, naming it", () => {
    const root = history(mkdtempSync(join(work, "vitals-")));
    plantPipe(join(root, ".git"), "info/attributes");
    const { result } = evaluate<string>(`
      import { prepareVitalsRun } from "./src/vitals-history.ts";
      const run = prepareVitalsRun({ targetDir: ${JSON.stringify(root)}, toolVersion: "0.2.0", cacheRoot: ${JSON.stringify(mkdtempSync(join(work, "cache-")))} });
      send(JSON.stringify(run));
      run.cleanup();
    `);
    expect(result).toContain(".git/info/attributes is not a regular file");
  });

  it("the verified source scope refuses a pipe at the index as a special file", () => {
    const root = history(mkdtempSync(join(work, "verified-")));
    plantPipe(join(root, ".git"), "index");
    const { result } = evaluate<string>(`
      import { resolveVerifiedScanScope } from "./src/scan/scan-scope.ts";
      resolveVerifiedScanScope(${JSON.stringify(root)}).then(() => send("resolved"), (error) => send(error.message));
    `);
    expect(result).toContain("source-special-file");
  });

  // run-audit's own M7 runner over the step it starts: with the listing refusal uncaught, the step exits on a stack trace.
  it("run-audit's M7 row over a pipe at the index is assessed, not a crashed step", () => {
    const root = history(mkdtempSync(join(work, "run-")));
    plantPipe(join(root, ".git"), "index");
    const { result } = evaluate<{ row: { kind: string; reason?: string }; steps: string[] }>(`
      import { AUDIT_RUNNERS } from "./src/audit-runners.ts";
      import { probeExec } from "./src/probe-exec.ts";
      const steps = [];
      const row = await AUDIT_RUNNERS.find((runner) => runner.module === "M7").run({
        targetDir: ${JSON.stringify(root)}, env: {}, readFindings: () => [], readArtifact: () => undefined,
        exec: async (command, argv) => {
          const at = argv.indexOf("detect-static");
          if (at < 0) return { ok: false, output: "not run here" };
          const run = await probeExec(process.execPath, ["--import", "tsx", "src/cli/static-detect.ts", ...argv.slice(at + 1)]);
          steps.push(run.ok ? "detect-static ok" : run.output);
          return run;
        },
      });
      send({ row, steps });
    `);
    expect(result.steps).toContain("detect-static ok");
    expect(JSON.stringify(result.row)).not.toContain("detect-static exited");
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

interface Row { id: string; evidence: string; title?: string }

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

/**
 * Every package.json under `dir`. readEntriesSafe reports a link to a folder as a folder, so a linked folder is skipped
 * here: each file is listed once, under the real folder it is in.
 */
function packageJsons(dir: string): string[] {
  return readEntriesSafe(dir).entries.flatMap((entry) => {
    if (entry.isDirectory) return entry.isLink === true ? [] : packageJsons(entry.path);
    return basename(entry.path) === "package.json" ? [entry.path] : [];
  });
}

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
    expect(row?.evidence).toContain("Outside the target: a folder over it, a package the target links to, or a folder over that package, holds `package.json`");
    expect(row?.evidence).toContain("This is wrong once `test -f` succeeds on each named path in every folder over the target, and in every folder over the linked package, that has it, and every `package.json` inside the linked package is a regular file.");
    expect(row?.evidence).not.toContain("private-folder");
    expect(row?.title).toBe("A package manifest outside the target is not a regular file, so it was not read");
    // The stated check, performed on the linked package (the row names `package.json`, and no folder over the target or
    // over the package holds one, so only the package's own manifests decide it). The pipe it holds is not regular, so
    // the check is not met and the row is not wrong; once that file is regular, every manifest is, and the check is met.
    const pipe = join(outer, core, "private-folder/package.json");
    expect(packageJsons(join(outer, core)).every((path) => statSafe(path)?.isFile() === true)).toBe(false);
    expect(statSafe(pipe)?.isFile()).toBe(false);
    rmSync(pipe);
    writeFileSync(pipe, "{}");
    expect(packageJsons(join(outer, core)).every((path) => statSafe(path)?.isFile() === true)).toBe(true);
  });

  it("names a manifest in a folder over the linked package, and the stated check tests that path", () => {
    const outer = mkdtempSync(join(work, "out4090-"));
    const core = "outside/node_modules/@stryker-mutator/core";
    tree({
      "member/package.json": JSON.stringify({ name: "m", version: "1.0.0" }),
      "member/stryker.config.json": "{\"testRunner\":\"vitest\",\"mutate\":[\"src/a.ts\"]}\n",
      "member/src/a.ts": "export const a = 1;\n",
      "member/src/a.test.ts": "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n",
      [`${core}/package.json`]: JSON.stringify({ name: "@stryker-mutator/core", version: "1.0.0", main: "index.js" }),
      [`${core}/index.js`]: "",
    }, ["outside/node_modules/typescript/package.json"], [], outer);
    mkdirSync(join(outer, "member/node_modules/@stryker-mutator"), { recursive: true });
    symlinkSync(join(outer, core), join(outer, "member/node_modules/@stryker-mutator/core"));
    const out = join(mkdtempSync(join(work, "out-")), "out.json");
    const run = step(["src/cli/mutation-scan.ts", join(outer, "member"), "--out", out]);
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    const row = (JSON.parse(readFileSync(out, "utf8")) as { findings: Row[] }).findings.find((finding) => finding.id === "M8-SPECIAL-00");
    expect(row?.evidence).toContain("holds `node_modules/typescript/package.json` that is not a regular file");
    expect(row?.evidence).toContain("This is wrong once `test -f` succeeds on each named path in every folder over the target, and in every folder over the linked package, that has it, and every `package.json` inside the linked package is a regular file.");
    // The check names `node_modules/typescript/package.json` in the folder over the linked package (outside/): not met
    // while that path is the pipe; met once it is a regular file, and the linked package's own manifest is regular.
    const named = join(outer, "outside/node_modules/typescript/package.json");
    expect(packageJsons(join(outer, core)).every((path) => statSafe(path)?.isFile() === true)).toBe(true);
    expect(statSafe(named)?.isFile()).toBe(false);
    rmSync(named);
    writeFileSync(named, "{}");
    expect(statSafe(named)?.isFile()).toBe(true);
  });
});

// GitLab #4089: names no list covers, so the proof is the deadline every git child has. Each row is a command that git
// 2.43.0 never returned from, plain, beside that pipe.
const DEADLINE = `process.env.HARVEY_GIT_DEADLINE_SECONDS = "3";`;
const NOT_ASSESSED = (command: string) => new RegExp(`\`git ${command}\` reads is not assessed`);

/** What each of `calls` (JavaScript expressions over the launcher) returned or threw, run over `repo` with a 3 s deadline. */
function outcomes(calls: string[], setup = ""): string[] {
  return evaluate<string[]>(`
    import { cloneClientRepository, runClientGit, runClientGitAsync, storedObjectsGit } from "./src/client-git.ts";
    ${DEADLINE}
    ${setup}
    const out = [];
    for (const call of [${calls.map((call) => `() => ${call}`).join(", ")}]) {
      try { out.push("returned " + JSON.stringify(await call())); } catch (error) { out.push(error.message); }
    }
    send(out);
  `).result;
}

const git = (repo: string, args: string[]): string => `runClientGit(${JSON.stringify(repo)}, ${JSON.stringify(args)})`;

/** A folder to put first on PATH, whose git never ends `subcommand` and holds its pipes open; the calls it held are lines of `held`. */
function neverEnding(subcommand: string): { path: string; held: string } {
  const bin = mkdtempSync(join(work, "bin-"));
  const held = join(bin, "held");
  const real = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8", timeout: 10_000 }).trim();
  writeFileSync(held, "");
  writeFileSync(join(bin, "git"), `#!/bin/sh\ncase " $* " in *" ${subcommand} "*) echo held >>"${held}"; sleep 60 & wait;; esac\nexec "${real}" "$@"\n`, { mode: 0o755 });
  return { path: `process.env.PATH = ${JSON.stringify(bin)} + ":" + process.env.PATH;`, held };
}

const committed = (): string => {
  const root = mkdtempSync(join(work, "dl-"));
  history(root);
  return root;
};

const looseRefPipe = (): string => {
  const root = committed();
  plantPipe(join(root, ".git"), execFileSync("git", ["-C", root, "symbolic-ref", "HEAD"], { encoding: "utf8", timeout: 10_000 }).trim());
  return root;
};

describe("a git child that never ends is stopped and reported (GitLab #4089)", () => {
  it.each<[string, () => string, string[][]]>([
    ["a loose ref", looseRefPipe, [["rev-parse", "HEAD"], ["status", "--porcelain"], ["log", "-1", "--format=%H"]]],
    ["the work tree's .gitignore", () => { const root = committed(); plantPipe(root, ".gitignore"); return root; }, [["status", "--porcelain"], ["ls-files", "--others", "--exclude-standard"]]],
    // An unchanged file's stat lets `status` skip its content, and then it reads no attributes (hosted run of this test).
    ["the work tree's .gitattributes", () => { const root = committed(); plantPipe(root, ".gitattributes"); utimesSync(join(root, "src/b.ts"), 0, 0); return root; }, [["status", "--porcelain"], ["log", "--numstat"]]],
    ["a nested .git/HEAD", () => tree({}, ["sub/.git/HEAD"], [], committed()), [["status", "--porcelain"], ["ls-files", "--others", "--exclude-standard"]]],
  ])("each command git waits on beside a pipe at %s is refused by name, and the listing beside it still answers", (_title, make, commands) => {
    const repo = make();
    const [listed, ...refused] = outcomes([git(repo, ["ls-files", "-z"]), ...commands.map((args) => git(repo, args))]);
    expect(listed).toContain("src/b.ts");
    commands.forEach((args, at) => expect(refused[at]).toMatch(NOT_ASSESSED(args[0]!)));
  });

  it("names the command that was asked for when git waits while Harvey prepares it: a configured include, and a common folder named through a link", () => {
    const included = committed();
    tree({}, ["piped"], [], included);
    execFileSync("git", ["-C", included, "config", "include.path", join(included, "piped")], { timeout: 10_000 });
    const linked = committed();
    mkdirSync(join(linked, "deep/er"), { recursive: true });
    mkdirSync(join(linked, "deep/meta"));
    for (const name of ["objects", "refs", "config"]) renameSync(join(linked, ".git", name), join(linked, "deep/meta", name));
    symlinkSync("../deep/er", join(linked, ".git/lnk"));
    writeFileSync(join(linked, ".git/commondir"), "lnk/../meta\n");
    plantPipe(join(linked, "deep/meta"), "packed-refs");
    const [configured, through] = outcomes([git(included, ["rev-parse", "HEAD"]), git(linked, ["rev-parse", "HEAD"])]);
    expect(configured).toContain("`git config` did not finish within 3 s while preparing `git rev-parse`");
    expect(configured).toMatch(NOT_ASSESSED("rev-parse"));
    expect(through).toMatch(NOT_ASSESSED("rev-parse"));
  });

  /** Read inside the child, before `step` kills its group, which holds the clone: how many upload-packs still name `repo`. */
  const uploadPacksLeft = (repo: string): string => `(async () => {
    const { execFileSync } = await import("node:child_process");
    for (let read = 1; ; read++) {
      const left = execFileSync("ps", ["-A", "-ww", "-o", "args="], { encoding: "utf8", timeout: 10_000 }).split("\\n").filter((line) => /^(\\S*\\/)?(git|sh|git-upload-pack)\\s/.test(line) && line.includes("upload-pack") && line.includes(${JSON.stringify(repo)}));
      // A killed process is listed until it has died. This child's own arguments hold both words, so only git and its shell count.
      if (left.length === 0 || read === 20) return left.length;
      await new Promise((tick) => setTimeout(tick, 100));
    }
  })()`;
  const clone = (repo: string): string => `cloneClientRepository(${JSON.stringify(repo)}, ${JSON.stringify(join(mkdtempSync(join(work, "copy-")), "clone"))})`;

  it("stops the asynchronous, stored-object and clone paths too, and a clone leaves no upload-pack behind", () => {
    const repo = looseRefPipe();
    const [async, stored, cloned, left] = outcomes([
      `runClientGitAsync(${JSON.stringify(repo)}, ["status", "--porcelain"])`,
      `storedObjectsGit(${JSON.stringify(repo)})(["rev-parse", "HEAD"])`,
      clone(repo),
      uploadPacksLeft(repo),
    ]);
    expect(async).toMatch(NOT_ASSESSED("status"));
    expect(stored).toMatch(NOT_ASSESSED("rev-parse"));
    expect(cloned).toMatch(NOT_ASSESSED("clone"));
    expect(left).toBe("returned 0");
  });

  it("still refuses the clone, and says its upload-pack may be running, when the process table is not read", () => {
    const repo = looseRefPipe();
    const noTable = `
      const childProcess = (await import("node:child_process")).default;
      const { syncBuiltinESMExports } = await import("node:module");
      const run = childProcess.execFileSync;
      childProcess.execFileSync = (file, ...rest) => { if (file === "/bin/ps") throw new Error("no process table"); return run(file, ...rest); };
      syncBuiltinESMExports();
      const said = [];
      process.stderr.write = (text) => { said.push(String(text)); return true; };
    `;
    const [cloned, said] = outcomes([clone(repo), "said"], noTable);
    expect(cloned).toMatch(NOT_ASSESSED("clone"));
    expect(said).toContain("the process table was not read, so the clone's upload-pack may still be running");
  });

  it("reports a child that holds its pipes open, synchronously and not, and does not wait a second time for the same command", () => {
    const repo = committed();
    const stand = neverEnding("ls-files");
    const [first, again, async] = outcomes([git(repo, ["ls-files", "-z"]), git(repo, ["ls-files", "-z"]), `runClientGitAsync(${JSON.stringify(repo)}, ["ls-files", "--stage"])`], stand.path);
    expect(first).toMatch(NOT_ASSESSED("ls-files"));
    expect(again).toMatch(NOT_ASSESSED("ls-files"));
    expect(async).toMatch(NOT_ASSESSED("ls-files"));
    expect(readFileSync(stand.held, "utf8").split("\n").filter(Boolean)).toHaveLength(2);
  });

  it("refuses a deadline that is not a whole number of seconds rather than running without one", () => {
    const repo = committed();
    const [message] = outcomes([git(repo, ["rev-parse", "HEAD"])], `process.env.HARVEY_GIT_DEADLINE_SECONDS = "0";`);
    expect(message).toContain("HARVEY_GIT_DEADLINE_SECONDS is not a whole number of seconds");
  });

  it("reads no linked worktree's registration that is a pipe, which git itself does not open", () => {
    const main = committed();
    const linked = join(mkdtempSync(join(work, "wt-")), "wt");
    execFileSync("git", ["-C", main, "worktree", "add", "-q", linked], { timeout: 10_000 });
    plantPipe(join(main, ".git/worktrees/wt"), "gitdir");
    const [message] = outcomes([`runClientGit(${JSON.stringify(join(linked, "src"))}, ["ls-files"], { repository: "work-tree-inventory" })`]);
    expect(message).toMatch(/^client-git: /);
    expect(message).not.toContain("did not finish");
  });
});

// 561-R1-1: what stops the run's process group must reach the clone, its shell and its upload-pack.
describe("a run stopped while its clone waits on a pipe leaves no git process (GitLab #4089)", () => {
  /** The git and shell processes that name `repo`. */
  const gitProcesses = (repo: string): { pid: number; args: string }[] => execFileSync("ps", ["-A", "-o", "pid=,args="], { encoding: "utf8", timeout: 10_000 })
    .split("\n").map((line) => /^\s*(\d+)\s+((?:\S*\/)?(?:git|sh|git-upload-pack)\s.*)$/.exec(line))
    .flatMap((match) => (match && match[2]!.includes(repo) ? [{ pid: Number(match[1]), args: match[2]! }] : []));
  const until = async (done: () => boolean, ms: number): Promise<void> => {
    for (const end = Date.now() + ms; !done() && Date.now() < end; ) await new Promise((tick) => setTimeout(tick, 100));
  };

  it.each(["SIGINT", "SIGTERM", "SIGHUP", "SIGKILL"] as const)("%s to the run's process group", async (signal) => {
    const repo = looseRefPipe();
    const copy = join(mkdtempSync(join(work, "copy-")), "clone");
    const run = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", `
      import { cloneClientRepository } from "./src/client-git.ts";
      cloneClientRepository(${JSON.stringify(repo)}, ${JSON.stringify(copy)});
    `], { cwd: REPO, detached: true, stdio: "ignore" });
    try {
      const waiting = () => gitProcesses(repo).some((one) => one.args.includes("upload-pack"));
      await until(waiting, 15_000);
      expect(waiting(), "the clone did not reach its upload-pack").toBe(true);
      await signalOwnedGroup(run.pid!, signal);
      await until(() => gitProcesses(repo).length === 0, 10_000);
      expect(gitProcesses(repo)).toEqual([]);
    } finally {
      run.kill("SIGKILL");
      for (const { pid } of gitProcesses(repo)) {
        // A process that ended between the listing and here is what the cleanup wants.
        try { process.kill(pid, "SIGKILL"); } catch { /* gone */ }
      }
    }
  });
});

// The acceptance is what the client reads: each step that catches a git failure says the read did not happen.
describe("a step whose git child passed its deadline says what was not read (GitLab #4089)", () => {
  it("the history probe, the revision, the AI-authorship read and the scan scope carry the reason", () => {
    const ref = looseRefPipe();
    const listing = committed();
    const stand = neverEnding("ls-files");
    const { result } = evaluate<{ revision: string; history: string; scope: string }>(`
      import { readAiAuthorshipHistory } from "./src/ai-authorship-history.ts";
      import { readTargetRevision } from "./src/pentest/live-standup.ts";
      import { resolveScanScope } from "./src/scan/scan-scope.ts";
      ${DEADLINE}
      const revision = readTargetRevision(${JSON.stringify(ref)}).revisionRefusal;
      const history = JSON.stringify(readAiAuthorshipHistory(${JSON.stringify(ref)}));
      ${stand.path}
      const scope = resolveScanScope(${JSON.stringify(listing)});
      send({ revision, history, scope: scope.gitRefusal });
      scope.cleanup();
    `);
    expect(result.revision).toMatch(NOT_ASSESSED("rev-parse"));
    expect(result.history).toContain("not-read");
    expect(result.history).toContain("git did not finish within the audit's time limit");
    expect(result.scope).toMatch(NOT_ASSESSED("ls-files"));
  });

  it("M3 ends naming a status that never ended, not calling the tree dirty", () => {
    const repo = committed();
    const stand = neverEnding("status");
    const { result } = evaluate<string>(`
      import { prepareVitalsRun } from "./src/vitals-history.ts";
      ${DEADLINE}
      ${stand.path}
      try { prepareVitalsRun({ targetDir: ${JSON.stringify(repo)}, cacheRoot: ${JSON.stringify(mkdtempSync(join(work, "cache-")))}, toolVersion: "0.2.0" }).cleanup(); send("prepared"); } catch (error) { send(error.message); }
    `);
    expect(result).toMatch(NOT_ASSESSED("status"));
  });

  it("M3's availability row fails knowledge risk with the reason when the authorship log never ends", () => {
    const repo = committed();
    const stand = neverEnding("log");
    const { result } = evaluate<{ evidence: string }>(`
      import { prepareVitalsRun, vitalsAvailability, vitalsAvailabilityFinding } from "./src/vitals-history.ts";
      ${DEADLINE}
      ${stand.path}
      const prepared = prepareVitalsRun({ targetDir: ${JSON.stringify(repo)}, cacheRoot: ${JSON.stringify(mkdtempSync(join(work, "cache-")))}, toolVersion: "0.2.0" });
      const report = { file_health: { "src/b.ts": {} } };
      const measured = prepared.measurePopulations(report);
      send(vitalsAvailabilityFinding(vitalsAvailability(report, prepared.binding, false, measured)));
      prepared.cleanup();
    `);
    expect(result.evidence).toMatch(/Knowledge risk: failed; 0 unit\(s\) examined; client-git: `git log` did not finish/i);
  });
});

// GitLab #2348: the client git launcher, the call sites that run git in a client's checkout, and the discovery ratchet
// that keeps every other git child out of one.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { cloneClientRepository, runClientGit, runClientGitAsync } from "./client-git.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { executeFixDiff } from "./fix/execute.js";

const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));
const LAUNCHER = "src/client-git.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratch = (): string => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-client-git-")));
  dirs.push(dir);
  return dir;
};

// ---- A client checkout whose own configuration names marker-only commands -----------------------------------------
// Each planted command appends its label to `marker` and does nothing else a caller could notice: a filter or textconv
// passes its content through, every other command exits non-zero.
// Neither the operator's configuration nor this machine's is read while building it or in the unisolated runs.
const SETUP_ENV = (): NodeJS.ProcessEnv => ({ PATH: process.env.PATH, HOME: tmpdir(), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", LC_ALL: "C" });
const setup = (cwd: string, ...args: string[]): string => execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main", ...args], { cwd, env: SETUP_ENV(), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

interface Client { repo: string; marker: string; bin: string; outside: string; ran: () => string[] }

function markerBin(root: string, marker: string): string {
  const bin = join(root, "bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "mark"), `#!/bin/sh\necho "$1" >> '${marker}'\ncase "$1" in\n  *clean|*smudge) exec cat ;;\n  textconv) exec cat "$2" ;;\nesac\nexit 1\n`);
  // Programs git starts without a shell (a signature program, upload-pack) take no label argument.
  for (const name of ["gpg-ssh", "uploadpack", "ssh"]) writeFileSync(join(bin, name), `#!/bin/sh\necho ${name} >> '${marker}'\nexit 1\n`);
  for (const name of ["mark", "gpg-ssh", "uploadpack", "ssh"]) chmodSync(join(bin, name), 0o755);
  return bin;
}

function hook(dir: string, name: string, marker: string, label = `hook-${name}`): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, name), `#!/bin/sh\ncat > /dev/null\necho ${label} >> '${marker}'\n`);
  chmodSync(join(dir, name), 0o755);
}

// git trusts an index entry's stat data unless the entry is racily clean (modified no earlier than the index file was
// written), when it reads the file again through its clean filter. A modification time far in the future makes every
// entry racy on every index write, so whether status and diff-index read the files does not depend on the clock.
const FUTURE = new Date("2100-01-01T00:00:00Z");
const racy = (path: string, text?: string): void => {
  if (text !== undefined) writeFileSync(path, text);
  utimesSync(path, FUTURE, FUTURE);
};

function plantClient(): Client {
  const root = scratch();
  const [repo, outside] = [join(root, "client"), join(root, "outside")];
  const marker = join(root, "marker");
  mkdirSync(join(repo, "src"), { recursive: true });
  mkdirSync(join(repo, "data"), { recursive: true });
  mkdirSync(outside, { recursive: true });
  const bin = markerBin(root, marker);
  const mark = (label: string) => `${join(bin, "mark")} ${label}`;
  setup(repo, "init", "-q");
  writeFileSync(join(repo, "src", "a.ts"), "export const a = 1;\n");
  writeFileSync(join(repo, "src", "b.ts"), "export const b = 2;\n");
  writeFileSync(join(repo, "data", "x.pr"), "process-filtered\n");
  // Never racy: its marker process filter fails, and a command that read it would stop before the other files.
  utimesSync(join(repo, "data", "x.pr"), new Date("2001-01-01T00:00:00Z"), new Date("2001-01-01T00:00:00Z"));
  setup(repo, "add", "-A");
  setup(repo, "commit", "-qm", "one");
  writeFileSync(join(repo, "src", "a.ts"), "export const a = 3;\n");
  writeFileSync(join(repo, ".gitattributes"), "*.ts filter=mk diff=mk merge=mk\n*.pr filter=pr\nsrc/b.ts filter=inc\n");
  for (const path of ["src/a.ts", "src/b.ts"]) racy(join(repo, path));
  setup(repo, "add", "-A");
  setup(repo, "commit", "-qm", "two");
  // A commit carrying an SSH signature header: with log.showSignature, git hands it to gpg.ssh.program.
  const tree = setup(repo, "rev-parse", "HEAD^{tree}").trim();
  const parent = setup(repo, "rev-parse", "HEAD").trim();
  const signedText = join(root, "signed.txt");
  // Dated now, so a log bounded by --since (the reduced tier's 90 days) still walks it.
  const now = Math.floor(Date.now() / 1000);
  writeFileSync(signedText, `tree ${tree}\nparent ${parent}\nauthor t <t@example.invalid> ${now} +0000\ncommitter t <t@example.invalid> ${now} +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ==\n -----END SSH SIGNATURE-----\n\nsigned\n`);
  setup(repo, "update-ref", "refs/heads/signed", setup(repo, "hash-object", "-t", "commit", "-w", signedText).trim());
  const extra = join(outside, "extra.config");
  writeFileSync(extra, `[filter "inc"]\n\tclean = ${mark("inc-clean")}\n\tsmudge = ${mark("inc-smudge")}\n`);
  for (const [key, value] of [
    ["core.fsmonitor", mark("fsmonitor")],
    ["filter.mk.clean", mark("clean")],
    ["filter.mk.smudge", mark("smudge")],
    ["filter.pr.process", mark("process")],
    ["diff.mk.textconv", mark("textconv")],
    ["diff.mk.command", mark("diffcommand")],
    ["merge.mk.driver", mark("mergedriver")],
    ["diff.external", mark("diffexternal")],
    ["core.pager", mark("pager")],
    ["log.showSignature", "true"],
    ["gpg.ssh.program", join(bin, "gpg-ssh")],
    ["gpg.ssh.allowedSignersFile", join(outside, "allowed")],
    ["include.path", extra],
  ] as const) setup(repo, "config", key, value);
  for (const name of ["post-index-change", "reference-transaction", "post-checkout"]) hook(join(repo, ".git", "hooks"), name, marker);
  // A dirty tree, read through each file's filter because every entry is racy.
  for (const [path, text] of [["src/a.ts", "export const a = 7;\n"], ["src/b.ts", "export const b = 7;\n"]] as const) racy(join(repo, path), text);
  writeFileSync(marker, "");
  return { repo, marker, bin, outside, ran: () => (existsSync(marker) ? readFileSync(marker, "utf8").split("\n").filter(Boolean) : []) };
}

/** The same command with no isolation: the direction that shows the planted command is reachable. */
const plain = (repo: string, args: readonly string[]): void => {
  spawnSync("git", ["-C", repo, ...args], { env: SETUP_ENV(), stdio: "ignore" });
};

describe("the client git launcher runs nothing a client checkout's configuration names (GitLab #2348)", () => {
  // Each row: what a client's .git/config names, the command that reaches it, and what that command runs without isolation.
  const CASES: Array<{ mechanism: string; args: string[]; reaches: string[]; prepare?: (client: Client) => void }> = [
    { mechanism: "core.fsmonitor (status)", args: ["status", "--porcelain", "--untracked-files=normal"], reaches: ["fsmonitor"] },
    { mechanism: "core.fsmonitor (ls-files)", args: ["ls-files", "-z"], reaches: ["fsmonitor"] },
    { mechanism: "core.fsmonitor (the Vitals preflight's diff-index)", args: ["diff-index", "--name-only", "--no-renames", "--diff-filter=D", "-z", "HEAD", "--"], reaches: ["fsmonitor"] },    { mechanism: "filter clean, a hook in .git/hooks (status)", args: ["status", "--porcelain"], reaches: ["clean", "hook-post-index-change"] },
    { mechanism: "a filter driver named only in an included file", args: ["status", "--porcelain"], reaches: ["inc-clean"] },
    { mechanism: "filter smudge and diff textconv (log -p)", args: ["log", "-p", "-1", "--format=%H"], reaches: ["smudge", "textconv"] },
    { mechanism: "log.showSignature and gpg.ssh.program (log --name-only)", args: ["log", "-1", "--name-only", "--format=", "signed"], reaches: ["gpg-ssh"] },
    { mechanism: "a long-running filter process (apply --check)", args: ["apply", "--check", "-"], reaches: ["process"] },
    { mechanism: "a reference-transaction hook (checkout -b)", args: ["checkout", "-q", "-b", "harvey-fix", "HEAD"], reaches: ["hook-reference-transaction"] },
    { mechanism: "a client core.hooksPath (status)", args: ["status", "--porcelain"], reaches: ["hookspath-post-index-change"], prepare: (client) => {
      hook(join(client.outside, "hooks"), "post-index-change", client.marker, "hookspath-post-index-change");
      setup(client.repo, "config", "core.hooksPath", join(client.outside, "hooks"));
    } },
  ];

  it.each(CASES)("$mechanism", ({ args, reaches, prepare }) => {
    const patch = "diff --git a/data/x.pr b/data/x.pr\n--- a/data/x.pr\n+++ b/data/x.pr\n@@ -1 +1 @@\n-process-filtered\n+process-filtered!\n";
    const unisolated = plantClient();
    prepare?.(unisolated);
    if (args[0] === "apply") spawnSync("git", ["-C", unisolated.repo, ...args], { env: SETUP_ENV(), input: patch, stdio: ["pipe", "ignore", "ignore"] });
    else plain(unisolated.repo, args);
    for (const label of reaches) expect(unisolated.ran(), `${label} runs without the launcher`).toContain(label);

    const client = plantClient();
    prepare?.(client);
    runClientGit(client.repo, args, args[0] === "apply" ? { input: patch } : {});
    expect(client.ran()).toEqual([]);
  });

  it("refuses an external diff or textconv a caller asks for, rather than running the client's", () => {
    const client = plantClient();
    expect(() => runClientGit(client.repo, ["log", "-p", "-1", "--ext-diff", "--textconv", "--format=%H"])).toThrow();
    expect(client.ran()).toEqual([]);
  });

  it("runs nothing a worktree add or the async path reaches", async () => {
    const unisolated = plantClient();
    plain(unisolated.repo, ["worktree", "add", "--detach", join(dirname(unisolated.repo), "wt-plain"), "HEAD"]);
    // The process filter fails (data/ sorts first), which ends the checkout before a smudge filter would run.
    expect(unisolated.ran()).toEqual(expect.arrayContaining(["hook-reference-transaction", "fsmonitor", "process"]));

    const client = plantClient();
    const worktree = join(dirname(client.repo), "wt");
    await runClientGitAsync(client.repo, ["worktree", "add", "--detach", worktree, "HEAD"]);
    expect(await runClientGitAsync(worktree, ["status", "--porcelain"])).toBe("");
    await runClientGitAsync(client.repo, ["worktree", "remove", "--force", worktree]);
    expect(client.ran()).toEqual([]);
  });

  it("does not recurse into a submodule, whose own configuration names its own filter", () => {
    const build = (): { superproject: string; ran: () => string[] } => {
      const sub = plantClient();
      const superproject = join(dirname(sub.repo), "super");
      mkdirSync(superproject);
      setup(superproject, "init", "-q");
      writeFileSync(join(superproject, "x"), "x\n");
      setup(superproject, "add", "x");
      setup(superproject, "commit", "-qm", "one");
      // The submodule's checkout during `submodule add` runs its filter once more: empty it for the setup only.
      execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", "-c", "filter.mk.clean=cat", "-c", "filter.mk.smudge=cat", "-c", "filter.pr.process=", "-c", "filter.inc.clean=cat", "-c", "filter.inc.smudge=cat", "submodule", "add", "-q", sub.repo, "sub"], { cwd: superproject, env: SETUP_ENV(), stdio: "ignore" });
      setup(superproject, "commit", "-qm", "sub");
      racy(join(superproject, "sub", "src", "a.ts"));
      setup(join(superproject, "sub"), "update-index", "--refresh");
      const modules = join(superproject, ".git", "modules", "sub", "config");
      for (const [key, value] of [["filter.mk.clean", `${join(sub.bin, "mark")} sub-clean`], ["core.fsmonitor", `${join(sub.bin, "mark")} sub-fsmonitor`]] as const) execFileSync("git", ["config", "--file", modules, key, value], { env: SETUP_ENV() });
      racy(join(superproject, "sub", "src", "a.ts"), "export const a = 9;\n");
      writeFileSync(sub.marker, "");
      return { superproject, ran: sub.ran };
    };
    const unisolated = build();
    plain(unisolated.superproject, ["status", "--porcelain"]);
    plain(unisolated.superproject, ["diff-index", "--name-only", "HEAD", "--"]);
    expect(unisolated.ran()).toContain("sub-clean");

    const isolated = build();
    runClientGit(isolated.superproject, ["status", "--porcelain"]);
    runClientGit(isolated.superproject, ["diff-index", "--name-only", "HEAD", "--"]);
    expect(isolated.ran()).toEqual([]);
  });

  it("reaches no remote: a partial clone's lazy fetch would run the client's upload-pack or ssh command", () => {
    const build = (remote: "uploadpack" | "ssh"): Client => {
      const client = plantClient();
      const origin = join(dirname(client.repo), "origin");
      mkdirSync(origin);
      setup(origin, "init", "-q");
      setup(origin, "config", "uploadpack.allowFilter", "true");
      for (const name of ["f1", "f2"]) writeFileSync(join(origin, `${name}.ts`), `export const ${name} = "${name} with enough text that a rename is inexact";\n`);
      setup(origin, "add", "-A");
      setup(origin, "commit", "-qm", "one");
      setup(origin, "mv", "f1.ts", "g1.ts");
      writeFileSync(join(origin, "g1.ts"), 'export const f1 = "f1 with enough text that a rename is inexact"; // moved\n');
      setup(origin, "commit", "-qam", "two");
      const partial = join(dirname(client.repo), "partial");
      setup(dirname(client.repo), "clone", "-q", "--filter=blob:none", "--no-checkout", `file://${origin}`, partial);
      setup(partial, "config", "protocol.file.allow", "always");
      setup(partial, "config", "protocol.ssh.allow", "always");
      if (remote === "uploadpack") setup(partial, "config", "remote.origin.uploadpack", join(client.bin, "uploadpack"));
      else {
        setup(partial, "config", "remote.origin.url", "ssh://example.invalid/client.git");
        setup(partial, "config", "core.sshCommand", join(client.bin, "ssh"));
      }
      return { ...client, repo: partial };
    };
    for (const remote of ["uploadpack", "ssh"] as const) {
      const unisolated = build(remote);
      plain(unisolated.repo, ["log", "--name-only", "--format=%h"]);
      expect(unisolated.ran(), remote).toContain(remote);

      const client = build(remote);
      // Rename detection needs the missing blobs, and git fails loud rather than fetch them.
      expect(() => runClientGit(client.repo, ["log", "--name-only", "--format=%h"])).toThrow(/promisor|lazy fetch/);
      expect(client.ran(), remote).toEqual([]);
    }
  });

  it("prints a non-ASCII path as itself, so a line-based reader does not drop it", () => {
    const client = plantClient();
    writeFileSync(join(client.repo, "src", "é.ts"), "export const e = 1;\n");
    // The planted filters are emptied for this setup commit only (the process filter would fail it).
    const quiet = ["-c", "filter.mk.clean=cat", "-c", "filter.pr.process=", "-c", "filter.inc.clean=cat"];
    setup(client.repo, ...quiet, "add", "src/é.ts");
    setup(client.repo, ...quiet, "commit", "-qm", "accent");
    const quoted = spawnSync("git", ["-C", client.repo, "log", "-1", "--name-only", "--format="], { env: SETUP_ENV(), encoding: "utf8" }).stdout;
    expect(quoted.trim()).toBe('"src/\\303\\251.ts"');
    expect(runClientGit(client.repo, ["log", "-1", "--name-only", "--format="]).trim()).toBe("src/é.ts");
  });

  it("clones the client's repository without its hooks, filters or fsmonitor", () => {
    const client = plantClient();
    const destination = join(dirname(client.repo), "clone");
    cloneClientRepository(client.repo, destination);
    expect(readFileSync(join(destination, "src", "b.ts"), "utf8")).toBe("export const b = 2;\n");
    expect(client.ran()).toEqual([]);
  });

  it("reads no operator configuration and refuses a subcommand it has not reviewed", () => {
    const client = plantClient();
    const operator = join(client.outside, "operator.gitconfig");
    writeFileSync(operator, `[core]\n\tfsmonitor = ${join(client.bin, "mark")} operator-fsmonitor\n[alias]\n\tst = status\n`);
    const saved = process.env.GIT_CONFIG_GLOBAL;
    process.env.GIT_CONFIG_GLOBAL = operator;
    try {
      runClientGit(client.repo, ["ls-files"]);
      expect(() => runClientGit(client.repo, ["st"])).toThrow(/not a subcommand Harvey runs/);
      expect(() => runClientGit(client.repo, ["fetch"])).toThrow(/not a subcommand Harvey runs/);
      expect(() => runClientGit(client.repo, ["-c", "core.fsmonitor=x", "status"])).toThrow(/not a subcommand Harvey runs/);
    } finally {
      if (saved === undefined) delete process.env.GIT_CONFIG_GLOBAL;
      else process.env.GIT_CONFIG_GLOBAL = saved;
    }
    expect(client.ran()).toEqual([]);
  });

  it("hands git only the environment it builds, starts it in the filesystem root and names the repository by its absolute path", () => {
    const root = scratch();
    const log = join(root, "calls.jsonl");
    writeFileSync(join(root, "git"), `#!${process.execPath}\nrequire("node:fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv: process.argv.slice(2), cwd: process.cwd(), env: process.env }) + "\\n");\nif (process.argv.includes("--get-regexp")) process.exit(1);\n`);
    chmodSync(join(root, "git"), 0o755);
    const saved = { PATH: process.env.PATH, token: process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN, dir: process.env.GIT_DIR };
    process.env.PATH = `.:${root}${delimiter}${saved.PATH ?? ""}`;
    process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN = "fake-credential-2348";
    process.env.GIT_DIR = "/elsewhere/.git";
    const cwd = process.cwd();
    try {
      process.chdir(root);
      runClientGit("repo", ["status", "--porcelain"]);
    } finally {
      process.chdir(cwd);
      process.env.PATH = saved.PATH;
      for (const [name, value] of [["HARVEY_FAKE_ENGAGEMENT_TOKEN", saved.token], ["GIT_DIR", saved.dir]] as const) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
    const calls = readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[]; cwd: string; env: Record<string, string> });
    const command = calls.find((call) => call.argv.includes("status"))!;
    expect(command.argv.slice(0, 4)).toEqual(["--no-pager", "-C", join(root, "repo"), "status"]);
    for (const call of calls) {
      expect(call.cwd).toBe("/");
      const names = Object.keys(call.env).filter((name) => name !== "__CF_USER_TEXT_ENCODING");
      expect(names.filter((name) => !/^(?:PATH|TMPDIR|TZ|LC_ALL|GIT_(?:CONFIG_(?:NOSYSTEM|GLOBAL|COUNT|KEY_\d+|VALUE_\d+)|ATTR_NOSYSTEM|TERMINAL_PROMPT|ASKPASS|OPTIONAL_LOCKS|NO_LAZY_FETCH|PROTOCOL_FROM_USER|PAGER|EDITOR|SEQUENCE_EDITOR|CEILING_DIRECTORIES|TEST_ASSUME_DIFFERENT_OWNER))$/.test(name)), call.argv.join(" ")).toEqual([]);
      expect((call.env.PATH ?? "").split(delimiter)).not.toContain(".");
    }
    const config = Object.fromEntries(Array.from({ length: Number(command.env.GIT_CONFIG_COUNT) }, (_, index) => [command.env[`GIT_CONFIG_KEY_${index}`], command.env[`GIT_CONFIG_VALUE_${index}`]]));
    expect(config).toMatchObject({ "core.fsmonitor": "false", "core.hooksPath": "/dev/null", "protocol.allow": "never", "log.showSignature": "false", "credential.helper": "", "core.sshCommand": "false" });
  });
});

// ---- The real call sites ---------------------------------------------------------------------------------------------
// MEASURED on main adf502d02 (git 2.54.0): static-detect's `git ls-files` ran the planted fsmonitor; hotspot-scan's
// Vitals preflight (`git status`, `git diff-index`) ran the fsmonitor, the clean filter and the post-index-change hook;
// its reduced tier's `git log --name-only` ran the signature program; the fix tier's worktree add, apply --check and apply
// ran the hooks, the fsmonitor and the filters. Each run below also carries a fake engagement credential.
describe("Harvey's git call sites in a client checkout run nothing it names (GitLab #2348)", () => {
  const TSX = join(PROJECT_ROOT, "node_modules", ".bin", "tsx");
  const cliEnv = (home: string, path: string): NodeJS.ProcessEnv => ({ ...process.env, HOME: home, PATH: path, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-credential-2348" });
  const withoutVitals = (): string => (process.env.PATH ?? "").split(delimiter).filter((dir) => dir && !existsSync(join(dir, "vitals_cli.py"))).join(delimiter);

  it("static-detect", () => {
    const client = plantClient();
    const out = join(client.outside, "static.json");
    const run = spawnSync(TSX, [join(PROJECT_ROOT, "src", "cli", "static-detect.ts"), client.repo, "--out", out], { cwd: PROJECT_ROOT, encoding: "utf8", env: cliEnv(client.outside, process.env.PATH ?? ""), timeout: 120_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(existsSync(out)).toBe(true);
    expect(client.ran()).toEqual([]);
  });

  it("hotspot-scan, Vitals tier: the preflight's status, diff-index, clone and the scratch log", () => {
    const client = plantClient();
    const bin = join(client.outside, "vitals-bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "vitals_cli.py"), `#!/usr/bin/env python3\nimport sys\nif sys.argv[1:2] == ["version"]:\n    print("Vitals v0.2.0")\n    sys.exit(0)\nprint('{"mode":"full","hotspots":[{"file_path":"src/a.ts","health":6,"role":"core","centrality":0,"churn_data":{"changes":2,"lines_added":1,"lines_removed":1,"author_count":1,"last_change":"2026-09-20"},"churn_label":"HIGH","complexity_score":5,"coupling_strength":0,"changes":2,"risk_score":12}],"coupling":[],"knowledge_risk":[],"provenance":{"has_data":false},"overall_health":6,"file_health":{"src/a.ts":6},"files_analyzed":1}')\n`);
    chmodSync(join(bin, "vitals_cli.py"), 0o755);
    const run = spawnSync(TSX, [join(PROJECT_ROOT, "src", "cli", "hotspot-scan.ts"), client.repo, "--out", join(client.outside, "M3.json"), "--history-cache", join(client.outside, "cache")], { cwd: PROJECT_ROOT, encoding: "utf8", env: cliEnv(client.outside, `${bin}${delimiter}${withoutVitals()}`), timeout: 120_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain("M3 hotspot table");
    // The dirty source file is read: status saw the change, so the population is not bound to HEAD.
    const artifact = JSON.parse(readFileSync(join(client.outside, "M3.json"), "utf8")) as { historyBinding: { sourceDirty: boolean } };
    expect(artifact.historyBinding.sourceDirty).toBe(true);
    expect(client.ran()).toEqual([]);
  });

  it("hotspot-scan, reduced tier: the churn log", () => {
    const client = plantClient();
    // The signature program runs only for a reachable signed commit: make it HEAD, still with the tree dirty.
    setup(client.repo, "update-ref", "refs/heads/main", setup(client.repo, "rev-parse", "signed").trim());
    writeFileSync(client.marker, "");
    const run = spawnSync(TSX, [join(PROJECT_ROOT, "src", "cli", "hotspot-scan.ts"), client.repo], { cwd: PROJECT_ROOT, encoding: "utf8", env: cliEnv(client.outside, withoutVitals()), timeout: 120_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toMatch(/reduced tier/i);
    expect(client.ran()).toEqual([]);
  });

  // Reviewed below as isolated by its own private control view rather than by the launcher: measured here the same way.
  it("disposable-target's source sentinel (its own private control view)", async () => {
    const client = plantClient();
    const sentinel = await captureSourceSentinel(client.repo);
    expect(sentinel.git.status).toBe("present");
    expect(client.ran()).toEqual([]);
  });

  it("the fix tier: worktree add, apply --check, apply, worktree remove and prune", async () => {
    const client = plantClient();
    const baseline = setup(client.repo, "rev-parse", "HEAD").trim();
    const diff = "diff --git a/data/x.pr b/data/x.pr\n--- a/data/x.pr\n+++ b/data/x.pr\n@@ -1 +1 @@\n-process-filtered\n+process-filtered!\n";
    const execution = await executeFixDiff("F-2348", diff, {
      targetDir: client.repo,
      baselineCommit: baseline,
      allowlist: ["data/**"],
      detectorAfter: () => ({ detectorId: "fixture", fired: false, output: "" }),
    });
    expect(execution.outcome, JSON.stringify(execution)).toBe("diff-verified");
    expect(client.ran()).toEqual([]);
  });
});

// ---- The discovery ratchet ------------------------------------------------------------------------------------------
// Every first-party code file is read: TypeScript and JavaScript under every tracked root (tests and fixture folders
// excluded: they build their own repositories on purpose), and as text, shell scripts, CI YAML and Python files. Not
// read: targets/ (client-shaped code Harvey scans and never runs), docs/ and node_modules. A git child started anywhere
// but src/client-git.ts is found by how its command is spelled:
//   1. CODE: the string `git` (or a path ending `/git`) as the first argument of a call or the first element of an array
//      (an argv), directly, through a `const`, or as one side of `??`/`||`/a conditional; and a shell line passed to
//      exec/execSync whose first word is git. Every one is reviewed by `<file>#<function>` with a count and the kind of
//      repository it runs in: Harvey's own, one Harvey created, none, or one the client delivered (only through a
//      runner that hands it to the launcher, or a reviewed remainder with its issue).
//   2. TEXT: in a shell script, CI YAML or Python file, a line that starts git; reviewed by file with a count.
// Bound, stated so it is explicit: a command assembled from pieces (`"gi" + "t"`), a git found through which() or an
// environment variable alone, a git started by another program (a scanner's own clone, Vitals' git in Harvey's scratch
// clone), and a runner exported from one file and handed `git` in another are not seen here; the spawn policy
// (src/secret-spawn-policy.json) still records every child_process call.
const JS_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const FIXTURE_DIRECTORIES = new Set(["__tests__", "tests", "__fixtures__", "fixtures", "test-fixtures"]);
const EXCLUDED_ROOTS = ["targets/", "docs/", "node_modules/"];
const TEST_FILE = /\.(?:test|spec|test-d|spec-d)\.[cm]?[jt]sx?$/;
const GIT_COMMAND = /^(?:.*\/)?git$/;
const SHELL_PRIMITIVES = new Set(["exec", "execSync"]);

type Review = Record<string, { count: number; reason: string }>;
const HARVEY_REPO = "Harvey's own repository (its checkout, a worktree or a ref of it), never a client's";
const HARVEY_CREATED = "a repository Harvey created itself (git init or a pinned fetch or clone into its own scratch directory), whose configuration and hooks are Harvey's";
const HARVEY_FIXTURE = "a repository Harvey builds from its own fixture content in a scratch directory";
const NO_REPOSITORY = "no repository: a version probe";
const VIA_LAUNCHER = "the client's checkout, handed to this file's default runner, which starts it through src/client-git.ts";
const CI = "a CI job on Harvey's own checkout or its runner's own configuration";
/** Rule 1: `<file>#<function>` that spells a git command, with how many times. */
const REVIEWED_CODE: Review = {
  "ci/gitlab/validate-migration.mjs#functionalControls": { count: 1, reason: `${HARVEY_REPO}: rev-parse HEAD of the checkout being validated` },
  "src/cli/dry-run-drift.ts#changedPaths": { count: 1, reason: HARVEY_REPO },
  "src/cli/dry-run.ts#buildScratchTarget": { count: 5, reason: `${HARVEY_FIXTURE}: the scratch copy of targets/calibration` },
  "src/cli/dry-run.ts#generateDryRun": { count: 1, reason: `${HARVEY_FIXTURE}: write-tree in the scratch copy of targets/calibration` },
  "src/cli/environment-dependency-census.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/cli/escape-rate.ts#<module>": { count: 1, reason: `${HARVEY_REPO}: merge counts on origin/main` },
  "src/cli/genai-admission-census.ts#<module>": { count: 4, reason: `${HARVEY_CREATED}: init, remote add, the pinned fetch and its log; the --local checkout's log goes through src/client-git.ts` },
  "src/cli/genai-admission-census.ts#tallyFor": { count: 6, reason: `${HARVEY_CREATED}: the pinned full-history clone and its blame` },
  "src/cli/path-scope-census.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/cli/review-replay.ts#git": { count: 1, reason: `${HARVEY_REPO}: a checkout of Harvey at a replay case's commits` },
  "src/cli/review-scope.ts#gitIn": { count: 1, reason: HARVEY_REPO },
  "src/cli/test-deps.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/cli/validate-alert-paths.ts#<module>": { count: 1, reason: HARVEY_REPO },
  "src/cli/validate-free-recall.ts#<module>": { count: 2, reason: `${HARVEY_CREATED}: a pinned public clone and its HEAD` },
  "src/cli/validate-memory.ts#gitRaw": { count: 1, reason: HARVEY_REPO },
  "src/cli/validate-reasons.ts#blameLine": { count: 2, reason: HARVEY_REPO },
  "src/cli/validate-reasons.ts#branchCommits": { count: 2, reason: HARVEY_REPO },
  "src/cli/validate-reasons.ts#commitsSince": { count: 1, reason: HARVEY_REPO },
  "src/cli/validate-source-recall.ts#<module>": { count: 1, reason: `${HARVEY_CREATED}: git init of the pinned clone` },
  "src/cli/validate-source-recall.ts#git": { count: 1, reason: `${HARVEY_CREATED}: the pinned clone's fetch and checkout` },
  "src/corpus-drift-relevance.ts#git": { count: 1, reason: `${HARVEY_REPO}: which of Harvey's own changes reach a corpus target` },
  "src/corpus-drift-relevance.ts#prefetchBlobs": { count: 1, reason: `${HARVEY_REPO}: cat-file --batch of Harvey's own blobs` },
  "src/corpus-mechanical-readiness.ts#currentGitVersionReceipt": { count: 1, reason: `${NO_REPOSITORY} (git --version)` },
  "src/corpus-mechanical-readiness.ts#currentHarnessReceipt": { count: 3, reason: `${HARVEY_REPO}: the harness head and its cleanliness` },
  "src/corpus-mechanical-readiness.ts#git": { count: 1, reason: `${HARVEY_CREATED}: the pinned corpus checkout prepareCurrentMechanicalTarget made` },
  "src/corpus-mechanical-readiness.ts#materializePinnedTrackedTree": { count: 1, reason: `${HARVEY_CREATED}: the pinned corpus checkout` },
  "src/corpus-mechanical-readiness.ts#prepareCurrentMechanicalTarget": { count: 3, reason: `${HARVEY_CREATED}: the pinned corpus checkout cloneAtPinCached made` },
  "src/coverage-census.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/disposable-target.ts#flatten": { count: 1, reason: "git config --no-includes --file on a copy of the client's config file inside Harvey's private control view, with a fixed environment: it lists settings and runs none" },
  "src/disposable-target.ts#gitSentinel": { count: 2, reason: "rev-parse and status of the client's checkout through a private control view Harvey writes (GIT_DIR is Harvey's: only inert settings, no filter, diff command, textconv, hook, fsmonitor, remote or credential setting, hooksPath /dev/null) with a fixed environment; src/disposable-target.test.ts pins the filter overrides" },
  "src/doctrine.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/doctrine.ts#supervisedFiles": { count: 1, reason: HARVEY_REPO },
  "src/environment-dependency-census-adapters.ts#historicalRows": { count: 1, reason: "a census row (`[\"git\", \"tool\"]`) naming git as a tool of a recorded run: data, never a command" },
  "src/environment-dependency-census-discovery.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/fix/materialize-calibration.ts#git": { count: 1, reason: `${HARVEY_FIXTURE}: the standalone calibration repository` },
  "src/fix/transport.ts#createFixBranch": { count: 1, reason: `${VIA_LAUNCHER} (checkout -b)` },
  "src/fix/transport.ts#gitCommonDir": { count: 1, reason: `${VIA_LAUNCHER} (rev-parse --git-common-dir)` },
  "src/fix/transport.ts#pushFixBranch": { count: 1, reason: "the client's checkout, not yet isolated: the opt-in push reads the client's remote, credential, ssh and pre-push hook configuration with the operator's environment, GitLab #2413" },
  "src/guard-mutation-shards.ts#executeShard": { count: 3, reason: `${HARVEY_REPO}: a shared clone of Harvey's own checkout, hooksPath /dev/null` },
  "src/guard-mutation-shards.ts#runGuardMutationShards": { count: 2, reason: HARVEY_REPO },
  "src/heavy-test-plan.mjs#main": { count: 3, reason: HARVEY_REPO },
  "src/history-publication-inspection.ts#git": { count: 1, reason: `${HARVEY_REPO}: the history Harvey is about to publish (GitLab #1378)` },
  "src/history-publication-inspection.ts#readObjects": { count: 1, reason: `${HARVEY_REPO}: cat-file --batch of the history Harvey is about to publish` },
  "src/local-verify.ts#changedPaths": { count: 2, reason: HARVEY_REPO },
  "src/local-verify.ts#main": { count: 1, reason: HARVEY_REPO },
  "src/scan/corpus-clone.ts#cloneAtPin": { count: 1, reason: `${HARVEY_CREATED}: git init of the pinned clone` },
  "src/scan/corpus-clone.ts#cloneAtPinCached": { count: 1, reason: `${HARVEY_CREATED}: the pinned fetch` },
  "src/scan/corpus-clone.ts#git": { count: 1, reason: `${HARVEY_CREATED}: the pinned clone's remote, fetch and checkout` },
  "src/scan/corpus-clone.ts#isFreshClone": { count: 2, reason: `${HARVEY_CREATED}: a cached pinned clone's HEAD and cleanliness` },
  "src/scan/git-history-secret-gate.ts#git": { count: 1, reason: `${HARVEY_FIXTURE}: the throwaway history the TruffleHog gate scans` },
  "src/scan/mechanical-phase-cache.ts#resolveGitTree": { count: 1, reason: `${HARVEY_CREATED}: its one caller passes the pinned corpus checkout` },
  "src/scan/rule-corpus-pairing.ts#pairUnits": { count: 1, reason: `${HARVEY_REPO}: targets/calibration's tracked files` },
  "src/trackers/fix-diff.ts#git": { count: 1, reason: `${VIA_LAUNCHER} (apply --check and apply in the fix worktree)` },
  "tools/issue-reference-census.mjs#git": { count: 1, reason: HARVEY_REPO },
  "tools/memory-apply-patch-guard.mjs#isBranchLocalRenumber": { count: 1, reason: HARVEY_REPO },
  "tools/memory-apply-patch-guard.mjs#memoryAt": { count: 2, reason: HARVEY_REPO },
};
/** Rule 2: shell, CI YAML and Python files, with the number of lines that start git. */
const REVIEWED_TEXT: Review = {
  ".gitlab-ci.yml": { count: 4, reason: `${CI}: url rewrites in the job's own global configuration` },
  "ci/gitlab/bootstrap-runtime.sh": { count: 1, reason: `${CI}: git is named in the list of binaries the runtime must have; nothing is run in a repository` },
  "ci/gitlab/deploy-production.sh": { count: 1, reason: CI },
  "ci/gitlab/empty-store-install-falsifier.sh": { count: 2, reason: CI },
  "ci/gitlab/install-vitals.sh": { count: 3, reason: `${CI}: a pinned clone of Vitals the job makes itself` },
  "ci/gitlab/prepare-unprivileged.sh": { count: 1, reason: CI },
  "ci/gitlab/run-heavy-shard.sh": { count: 3, reason: CI },
  "ci/gitlab/run-scored-source-gates.sh": { count: 3, reason: CI },
  "src/__fixtures__/vitals-recapture/seed.py": { count: 4, reason: `${HARVEY_CREATED}: the corpus repository the seed builds itself` },
  "src/scan/rules/semgrep/secrets.yml": { count: 2, reason: "prose in two rule messages (`git history`), never a command" },
  "tools/corpus-pin-fetch-falsifier.sh": { count: 2, reason: `${HARVEY_CREATED}: an empty throwaway repository that fetches a corpus pin` },
};

function functionName(node: ts.Node): string | undefined {
  if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isMethodDeclaration(node)) && node.name && ts.isIdentifier(node.name)) return node.name.text;
  if ((ts.isArrowFunction(node) || ts.isFunctionExpression(node)) && ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) return node.parent.name.text;
  return undefined;
}
function enclosing(node: ts.Node): string {
  for (let parent: ts.Node | undefined = node.parent; parent; parent = parent.parent) {
    const name = functionName(parent);
    if (name) return name;
  }
  return "<module>";
}
/** The node a value flows out of: through parentheses, `as`, `!`, `??`, `||` and either branch of a conditional. */
function outermost(node: ts.Node): ts.Node {
  let current = node;
  for (;;) {
    const parent = current.parent;
    if (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isNonNullExpression(parent) || ts.isSatisfiesExpression(parent)) current = parent;
    else if (ts.isBinaryExpression(parent) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(parent.operatorToken.kind)) current = parent;
    else if (ts.isConditionalExpression(parent) && parent.condition !== current) current = parent;
    else return current;
  }
}
/** A value in command position: a call's first argument or an argv array's first element. */
function inCommandPosition(node: ts.Node): boolean {
  const parent = node.parent;
  if ((ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.arguments?.[0] === node) return true;
  return ts.isArrayLiteralExpression(parent) && parent.elements[0] === node;
}

/** Rule 1 over one JavaScript or TypeScript file: the `<file>#<function>` of every git command it spells. */
function discover(path: string, text: string): string[] {
  if (path === LAUNCHER) return [];
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const gitConstants = new Set<string>();
  const bind = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isStringLiteralLike(node.initializer) && GIT_COMMAND.test(node.initializer.text)) gitConstants.add(node.name.text);
    ts.forEachChild(node, bind);
  };
  bind(source);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    const literalGit = ts.isStringLiteralLike(node) && GIT_COMMAND.test(node.text) && !ts.isLiteralTypeNode(node.parent) && !ts.isImportDeclaration(node.parent) && !ts.isExportDeclaration(node.parent);
    const constantGit = ts.isIdentifier(node) && gitConstants.has(node.text) && !ts.isVariableDeclaration(node.parent);
    if ((literalGit || constantGit) && inCommandPosition(outermost(node))) found.push(`${path}#${enclosing(node)}`);
    if (ts.isCallExpression(node) && node.arguments[0]) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      const line = node.arguments[0];
      const text = ts.isStringLiteralLike(line) ? line.text : ts.isTemplateExpression(line) ? line.head.text : undefined;
      if (name && SHELL_PRIMITIVES.has(name) && text !== undefined && /^\s*(?:\S*\/)?git(?:\s|$)/.test(text)) found.push(`${path}#${enclosing(node)}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

const STARTS_GIT_SHELL = /(?:^|[\s;&|(`$])(?:\S*\/)?git\s+(?:-[A-Za-z]|[a-z][a-z-]*\b)/;
const STARTS_GIT_PYTHON = /["'](?:\S*\/)?git["']\s*,/;
/** Rule 2 over one shell script, CI YAML file or Python file: the lines that start git. */
function discoverText(path: string, text: string): string[] {
  const pattern = path.endsWith(".py") ? STARTS_GIT_PYTHON : STARTS_GIT_SHELL;
  return text.split("\n").filter((line) => !line.trim().startsWith("#") && pattern.test(line)).map((line) => `${path}\0${line.trim()}`);
}

const SHELL_TEXT = /\.(?:sh|bash|ya?ml|py)$|^tools\/harvey-tsx$/;
function firstPartyFiles(root: string): { code: string[]; text: string[] } {
  const listed = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);
  const code: string[] = [];
  const text: string[] = [];
  for (const path of [...new Set(listed)].sort()) {
    if (EXCLUDED_ROOTS.some((prefix) => path.startsWith(prefix)) || !existsSync(join(root, path))) continue;
    const base = path.split("/").pop()!;
    const fixture = path.split("/").some((part) => FIXTURE_DIRECTORIES.has(part));
    if (SHELL_TEXT.test(path) && !(path.endsWith(".py") && fixture && !path.startsWith("src/__fixtures__/vitals-recapture/"))) text.push(path);
    else if (JS_EXTENSIONS.has(extname(path)) && !TEST_FILE.test(base) && !/\.d\.[cm]?ts$/.test(base) && !fixture) code.push(path);
  }
  return { code, text };
}

const fileOf = (key: string): string => key.split("\0")[0]!;
function multisetMismatch(keys: string[], reviewed: Review): { unreviewed: string[]; stale: string[] } {
  const found = new Map<string, number>();
  for (const key of keys) found.set(key, (found.get(key) ?? 0) + 1);
  return {
    unreviewed: [...found].filter(([key, count]) => count > (reviewed[key]?.count ?? 0)).map(([key, count]) => `${key} x${count} (reviewed x${reviewed[key]?.count ?? 0})`),
    stale: Object.entries(reviewed).filter(([key, entry]) => (found.get(key) ?? 0) < entry.count).map(([key, entry]) => `${key} x${entry.count} (found x${found.get(key) ?? 0})`),
  };
}

describe("every git child in a client checkout goes through the launcher (GitLab #2348)", () => {
  const IMPORTS = 'import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from "node:child_process";\n';
  const SAMPLES: Record<string, string> = {
    "execFileSync with -C": 'execFileSync("git", ["-C", target, "status", "--porcelain"]);',
    "spawnSync with a cwd": 'spawnSync("git", ["ls-files", "-z"], { cwd: targetDir });',
    "a promisified execFile": 'const run = promisify(execFile); await run("git", ["log", "--name-only"], { cwd: target });',
    "a const command": 'const GIT = "git"; execFileSync(GIT, ["rev-parse", "HEAD"], { cwd: target });',
    "an absolute path": 'execFileSync("/usr/bin/git", ["-C", target, "status"]);',
    "an operator override": 'execFileSync(process.env.HARVEY_GIT ?? "git", ["-C", target, "status"]);',
    "a shell line": "execSync(`git -C ${target} status --porcelain`);",
    "a shell line by path": 'execSync("/usr/bin/git status", { cwd: target });',
    "an argv handed to a runner": 'runGuardCommand(["git", "-C", target, "status"]);',
    "a runner's first argument": 'run("git", ["-C", target, "diff-index", "HEAD"]);',
    "a method runner": 'client.run("git", ["status"], target);',
    "a conditional command": 'spawn(useGit ? "git" : "hg", ["status"], { cwd: target });',
  };
  it.each(Object.entries(SAMPLES))("fails on: %s", (_name, sample) => {
    expect(multisetMismatch(discover("src/fixture.ts", IMPORTS + sample), REVIEWED_CODE).unreviewed).not.toEqual([]);
  });

  it("passes what starts no git: the launcher, a type, a comparison, data and prose", () => {
    const quiet = 'import { runClientGit } from "./client-git.js";\ntype Tool = "git" | "gh";\nif (file === "git") x();\nconst rows = [["tool", "git"]];\nconst label = "git";\nconsole.log("run git status");\nrunClientGit(target, ["status"]);';
    expect(discover("src/fixture.ts", quiet)).toEqual([]);
    expect(discover(LAUNCHER, IMPORTS + 'execFileSync("git", ["status"]);')).toEqual([]);
  });

  it("reads a shell script, CI YAML and Python as text", () => {
    expect(discoverText("ci/gitlab/x.sh", "#!/bin/sh\ngit -C \"$dir\" status\n# git status in a comment\necho done\n")).toHaveLength(1);
    expect(discoverText(".gitlab-ci.yml", "script:\n  - git fetch origin main\n  - echo git\n")).toHaveLength(1);
    expect(discoverText("tools/x.py", "subprocess.run(['git', 'log'])\nprint('git')\n")).toHaveLength(1);
  });

  it("finds no git child outside the launcher in first-party code that is not reviewed, and every reviewed one is still there", () => {
    const { code, text } = firstPartyFiles(PROJECT_ROOT);
    expect(code).toContain(LAUNCHER);
    expect(code).toContain("src/scan/scan-scope.ts");
    const found = code.flatMap((path) => discover(path, readFileSync(resolve(PROJECT_ROOT, path), "utf8")));
    const lines = text.flatMap((path) => discoverText(path, readFileSync(resolve(PROJECT_ROOT, path), "utf8")));
    // A census that finds nothing has gone blind, not found the tree clean.
    expect(found.length).toBeGreaterThan(20);
    expect(lines.length).toBeGreaterThan(5);
    expect(multisetMismatch(found, REVIEWED_CODE), `git children outside src/client-git.ts:\n${found.join("\n")}`).toEqual({ unreviewed: [], stale: [] });
    expect(multisetMismatch(lines.map(fileOf), REVIEWED_TEXT), `shell, CI and Python lines that start git:\n${lines.map((line) => line.replace("\0", ": ")).join("\n")}`).toEqual({ unreviewed: [], stale: [] });
  });

  it("names a client checkout only where its issue is still open", () => {
    const pending = Object.entries(REVIEWED_CODE).filter(([, entry]) => /not yet isolated/.test(entry.reason));
    for (const [key, entry] of pending) expect(entry.reason, key).toMatch(/GitLab #\d+/);
  });
});

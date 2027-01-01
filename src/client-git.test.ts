// GitLab #2348: the client git launcher, the call sites that run git in a client's checkout, and the discovery ratchet
// that keeps every other git child out of one.
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, extname, join, parse, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { buildHtml } from "../report-template/render.mjs";
import { buildFixCommit, checkoutClientCommit, cloneClientRepository, gitNotInstalled, lazyFetchRefusal, overrideChannelRefusal, OVERRIDES, pushClientCommit, runClientGit, runClientGitAsync, storedObjectsGit } from "./client-git.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { executeFixDiff } from "./fix/execute.js";
import { runGate } from "./fix/gate.js";
import type { FixPlan } from "./fix/plan.js";
import { createClient, deliverFix, openDraftPr, pushFixBranch } from "./fix/transport.js";
import type { VerificationEvidence } from "./fix/verify.js";
import { withBaselineWorktree } from "./fix/verify-harness.js";
import type { Finding } from "./findings.js";
import { readNamesSafe } from "./fs-walk.js";
import { gitHistoryInput, gitRefusalOf } from "./scan/git-probe.js";
import { readAiAuthorshipHistory } from "./ai-authorship-history.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import type { VitalsReport } from "./hotspot-scan.js";
import { buildScopeLedger } from "./pentest/scope-ledger.js";
import { readTargetRevision } from "./pentest/live-standup.js";
import { buildRawVitalsExport, prepareVitalsRun, vitalsAvailability, vitalsAvailabilityFinding } from "./vitals-history.js";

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
  writeFileSync(join(bin, "mark"), `#!/bin/sh\necho "$1" >> '${marker}'\ncase "$1" in\n  *clean|*smudge) exec cat ;;\n  textconv) exec cat "$2" ;;\n  hookcfg-*) exit 0 ;;\nesac\nexit 1\n`);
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
  writeFileSync(join(repo, "data", "w.wt"), "worktree-filtered\n");
  // Never racy: its marker process filter fails, and a command that read it would stop before the other files.
  for (const path of ["data/x.pr", "data/w.wt"]) utimesSync(join(repo, path), new Date("2001-01-01T00:00:00Z"), new Date("2001-01-01T00:00:00Z"));
  setup(repo, "add", "-A");
  setup(repo, "commit", "-qm", "one");
  writeFileSync(join(repo, "src", "a.ts"), "export const a = 3;\n");
  writeFileSync(join(repo, ".gitattributes"), "*.ts filter=mk diff=mk merge=mk\n*.pr filter=pr\nsrc/b.ts filter=inc\n*.wt filter=wt\n");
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
  // A hook declared in configuration (git 2.54: `hook.<name>.command` and `.event`), here in the included file.
  writeFileSync(extra, `[filter "inc"]\n\tclean = ${mark("inc-clean")}\n\tsmudge = ${mark("inc-smudge")}\n[hook "inc"]\n\tevent = post-checkout\n\tcommand = ${mark("hookcfg-inc-pc")}\n`);
  // A filter only a linked worktree's own context includes (398-S1-2): a read in the main checkout never sees it.
  const worktreeOnly = join(outside, "worktree-only.config");
  writeFileSync(worktreeOnly, `[filter "wt"]\n\tsmudge = ${mark("wt-smudge")}\n\tclean = ${mark("wt-clean")}\n`);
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
    ["includeIf.gitdir:**/.git/worktrees/**.path", worktreeOnly],
    ["hook.pc.event", "post-checkout"],
    ["hook.pc.command", mark("hookcfg-pc")],
    ["hook.rt.event", "reference-transaction"],
    ["hook.rt.command", mark("hookcfg-rt")],
    ["hook.pic.event", "post-index-change"],
    ["hook.pic.command", mark("hookcfg-pic")],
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

/** Run `fn` with `vars` set (undefined unsets one) in this process's environment, then put every value back. */
function withEnv<T>(vars: Record<string, string | undefined>, fn: () => T): T {
  const saved = Object.fromEntries(Object.keys(vars).map((name) => [name, process.env[name]]));
  const apply = (values: Record<string, string | undefined>): void => {
    for (const [name, value] of Object.entries(values)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  apply(vars);
  try {
    return fn();
  } finally {
    apply(saved);
  }
}

/** A stand-in git that records each call; it reports `version`, and reads the override channel back only if it `honours` it. */
// GitLab #3114: a stand-in git answers the launcher's question about where the repository is kept: in the folder itself.
const OWN_REPOSITORY_ANSWER = `const at = process.cwd();
if (at !== "/") require("node:fs").mkdirSync(at + "/.git/objects", { recursive: true });
if (argv.includes("count-objects")) process.exit(0);
if (argv.includes("--absolute-git-dir")) { process.stdout.write([at + "/.git", at + "/.git", "false", "false", at + "/.git/objects"].join("\\n") + "\\n"); process.exit(0); }
if (argv.includes("--show-toplevel")) { process.stdout.write(at + "\\n"); process.exit(0); }`;
const fakeGit = (log: string, version: string, honours: boolean): string => `#!${process.execPath}
const argv = process.argv.slice(2);
require("node:fs").appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv, cwd: process.cwd(), env: process.env }) + "\\n");
${OWN_REPOSITORY_ANSWER}
if (argv[0] === "version") process.stdout.write("git version ${version}\\n");
else if (argv.includes("core.hooksPath") && ${honours}) process.stdout.write("/dev/null\\n");
else if (argv.includes("--get-regexp")) process.exit(1);
`;

/**
 * Whether this git reads `diff.srcPrefix` and `diff.dstPrefix`, measured. MEASURED 2026-12-10 (GitLab#2753): git 2.54.0
 * (the Mac) reads them; the hosted image's git 2.39.5 (run 48550400316) does not (see the probe in the pull request), so a row that
 * plants them there passes whatever the gate pins.
 */
const PREFIX_KEYS_HONOURED = ((): boolean => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-prefix-keys-"));
  try {
    spawnSync("git", ["init", "-q", dir], { env: SETUP_ENV() });
    writeFileSync(join(dir, "f"), "a\n");
    spawnSync("git", ["add", "f"], { cwd: dir, env: SETUP_ENV() });
    spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "a"], { cwd: dir, env: SETUP_ENV() });
    writeFileSync(join(dir, "f"), "b\n");
    const out = spawnSync("git", ["-c", "diff.srcPrefix=SRC/", "-c", "diff.dstPrefix=DST/", "diff"], { cwd: dir, env: SETUP_ENV(), encoding: "utf8" });
    return out.stdout.includes("--- SRC/f") && out.stdout.includes("+++ DST/f");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();

/**
 * Whether this git lets a diff driver's `algorithm` choose the alignment, measured. MEASURED 2026-12-10 (35-S1-1): git
 * 2.54.0 does; git added the key in 2.42, so the hosted image's git 2.39.5 ignores it and a row planting it passes there.
 */
const DRIVER_ALGORITHM_HONOURED = ((): boolean => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-driver-algorithm-"));
  try {
    const git = (...args: string[]) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: dir, env: SETUP_ENV(), encoding: "utf8" });
    git("init", "-q", ".");
    writeFileSync(join(dir, "f"), "a\nb\nc\nX\na\nb\nc\nY\n");
    git("add", "f");
    git("commit", "-qm", "a");
    writeFileSync(join(dir, "f"), "X\na\nb\nc\nY\na\nb\nc\n");
    mkdirSync(join(dir, ".git", "info"), { recursive: true });
    writeFileSync(join(dir, ".git", "info", "attributes"), "* diff=zz\n");
    const plain = git("diff", "-U0").stdout;
    return plain !== "" && git("-c", "diff.zz.algorithm=patience", "diff", "-U0").stdout !== plain;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();

/** An operator identity in the variables git reads before its configuration (GitLab #2442). */
const OPERATOR_IDENTITY = { GIT_AUTHOR_NAME: "Operator", GIT_AUTHOR_EMAIL: "operator@example.invalid", GIT_COMMITTER_NAME: "Operator", GIT_COMMITTER_EMAIL: "operator@example.invalid" };
const PATCH = "diff --git a/data/x.pr b/data/x.pr\n--- a/data/x.pr\n+++ b/data/x.pr\n@@ -1 +1 @@\n-process-filtered\n+process-filtered!\n";

/** Whether this git runs hooks declared in configuration (`hook.<name>.command`), measured, not assumed from a version. */
const CONFIG_HOOKS = ((): boolean => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-config-hooks-"));
  try {
    spawnSync("git", ["init", "-q", dir], { env: SETUP_ENV() });
    const out = spawnSync("git", ["-c", "hook.probe.event=post-checkout", "-c", "hook.probe.command=echo config-hook-ran", "hook", "run", "--ignore-missing", "post-checkout"], { cwd: dir, env: SETUP_ENV(), encoding: "utf8" });
    return `${out.stdout}${out.stderr}`.includes("config-hook-ran");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();

describe("the client git launcher runs nothing a client checkout's configuration names (GitLab #2348)", () => {
  // Each row: what a client's .git/config names, the read that reaches it, and what that read runs without isolation.
  // `configHook` marks a hook declared in configuration, which only a git that has them (2.54 here) runs unisolated.
  const CASES: Array<{ mechanism: string; args: string[]; reaches: string[]; configHook?: boolean; prepare?: (client: Client) => void }> = [
    { mechanism: "core.fsmonitor (status)", args: ["status", "--porcelain", "--untracked-files=normal"], reaches: ["fsmonitor"] },
    { mechanism: "core.fsmonitor (ls-files)", args: ["ls-files", "-z"], reaches: ["fsmonitor"] },
    { mechanism: "core.fsmonitor (the Vitals preflight's diff-index)", args: ["diff-index", "--name-only", "--no-renames", "--diff-filter=D", "-z", "HEAD", "--"], reaches: ["fsmonitor"] },
    { mechanism: "filter clean, a hook in .git/hooks (status)", args: ["status", "--porcelain"], reaches: ["clean", "hook-post-index-change"] },
    { mechanism: "a filter driver named only in an included file", args: ["status", "--porcelain"], reaches: ["inc-clean"] },
    { mechanism: "a post-index-change hook declared in configuration (status)", args: ["status", "--porcelain"], reaches: ["hookcfg-pic"], configHook: true },
    { mechanism: "filter smudge and diff textconv (log -p)", args: ["log", "-p", "-1", "--format=%H"], reaches: ["smudge", "textconv"] },
    { mechanism: "log.showSignature and gpg.ssh.program (log --name-only)", args: ["log", "-1", "--name-only", "--format=", "signed"], reaches: ["gpg-ssh"] },
    { mechanism: "a client core.hooksPath (status)", args: ["status", "--porcelain"], reaches: ["hookspath-post-index-change"], prepare: (client) => {
      hook(join(client.outside, "hooks"), "post-index-change", client.marker, "hookspath-post-index-change");
      setup(client.repo, "config", "core.hooksPath", join(client.outside, "hooks"));
    } },
  ];

  it.each(CASES)("$mechanism", ({ args, reaches, configHook, prepare }) => {
    const unisolated = plantClient();
    prepare?.(unisolated);
    plain(unisolated.repo, args);
    if (!configHook || CONFIG_HOOKS) for (const label of reaches) expect(unisolated.ran(), `${label} runs without the launcher`).toContain(label);

    const client = plantClient();
    prepare?.(client);
    runClientGit(client.repo, args);
    expect(client.ran()).toEqual([]);
  });

  it("refuses an external diff or textconv a caller asks for, rather than running the client's", () => {
    const client = plantClient();
    expect(() => runClientGit(client.repo, ["log", "-p", "-1", "--ext-diff", "--textconv", "--format=%H"])).toThrow();
    expect(client.ran()).toEqual([]);
  });

  // GitLab #2639: range-diff passes neither --no-textconv nor --no-ext-diff to the `log -p` it starts for each range, so
  // only the overrides in that log's environment keep the textconv from running; the emptied command fails the log.
  it("runs no textconv through range-diff's own log, and reads its failure as no answer", () => {
    const ranges = ["HEAD~1..HEAD", "HEAD~1..signed"];
    const unisolated = plantClient();
    plain(unisolated.repo, ["range-diff", "--no-color", "--no-ext-diff", "--no-textconv", ...ranges]);
    expect(unisolated.ran()).toContain("textconv");

    const client = plantClient();
    expect(storedObjectsGit(client.repo)(["range-diff", "--no-color", ...ranges])).toBeUndefined();
    expect(client.ran()).toEqual([]);
  });

  it("runs no diff.external through the review gate's diff of two commits (GitLab #2639)", () => {
    const unisolated = plantClient();
    plain(unisolated.repo, ["diff", "HEAD~1", "HEAD"]);
    expect(unisolated.ran()).toContain("diffexternal");

    const client = plantClient();
    expect(storedObjectsGit(client.repo)(["diff", "HEAD~1", "HEAD"])).toContain("+export const a = 3;");
    expect(client.ran()).toEqual([]);
  });

  // 495-S1-1: git accepts a driver or hook with an empty name (`[filter ""]`, `[diff ""]`, `[hook ""]`), and a `filter=` or
  // `diff=` attribute with no value selects it. The key list matched only a non-empty name, so none was emptied. The
  // attributes come from a committed .gitattributes (a client's) or from .git/info/attributes (every worktree's).
  it.each([
    ["a committed .gitattributes", ".gitattributes"],
    [".git/info/attributes", join(".git", "info", "attributes")],
  ])("runs no filter, textconv or hook named with an empty name, selected by %s", (_label, attributes) => {
    const build = () => {
      const root = scratch();
      const repo = join(root, "repo");
      const marker = join(root, "marker");
      const bin = markerBin(root, marker);
      mkdirSync(repo);
      setup(repo, "init", "-q");
      mkdirSync(join(repo, ".git", "info"), { recursive: true });
      writeFileSync(join(repo, attributes), "*.e filter= diff=\n");
      for (const text of ["one\n", "two\n"]) {
        writeFileSync(join(repo, "a.e"), text);
        setup(repo, "add", "-A");
        setup(repo, "commit", "-qm", text.trim());
      }
      const mark = (label: string) => `${join(bin, "mark")} ${label}`;
      writeFileSync(join(repo, ".git", "config"), `${readFileSync(join(repo, ".git", "config"), "utf8")}[filter ""]\n\tclean = ${mark("empty-clean")}\n\tsmudge = ${mark("empty-smudge")}\n[diff ""]\n\ttextconv = ${mark("textconv")}\n[hook ""]\n\tevent = post-index-change\n\tcommand = ${mark("hookcfg-empty")}\n`);
      // The same size as the committed text, so only a read through the clean filter tells the change apart.
      racy(join(repo, "a.e"), "owt\n");
      writeFileSync(marker, "");
      return { repo, ran: () => readFileSync(marker, "utf8").split("\n").filter(Boolean) };
    };
    const ranges = ["HEAD~1..HEAD", "HEAD~1..HEAD"];
    const unisolated = build();
    plain(unisolated.repo, ["status", "--porcelain"]);
    plain(unisolated.repo, ["range-diff", "--no-color", ...ranges]);
    expect(unisolated.ran()).toEqual(expect.arrayContaining(["empty-clean", "textconv"]));

    const client = build();
    expect(runClientGit(client.repo, ["status", "--porcelain"])).toContain("a.e");
    const gate = storedObjectsGit(client.repo);
    expect(gate(["status", "--porcelain"])).toContain("a.e");
    gate(["range-diff", "--no-color", ...ranges]);
    expect(client.ran()).toEqual([]);
  });

  // Unisolated, each of these writes ran the client's hooks (file and configuration ones) and filters. In the client's own
  // repository the launcher now refuses them before a child starts; they run only in a clone it made.
  it("refuses a writing subcommand in the client's own repository, before starting git", () => {
    const unisolated = plantClient();
    plain(unisolated.repo, ["checkout", "-q", "-b", "harvey-fix", "HEAD"]);
    expect(unisolated.ran()).toContain("hook-reference-transaction");
    if (CONFIG_HOOKS) expect(unisolated.ran()).toEqual(expect.arrayContaining(["hookcfg-rt", "hookcfg-pc", "hookcfg-inc-pc"]));

    const client = plantClient();
    expect(() => runClientGit(client.repo, ["checkout", "-q", "-b", "harvey-fix", "HEAD"])).toThrow(/runs only in a repository Harvey cloned/);
    expect(() => runClientGit(client.repo, ["apply", "--check", "-"], { input: PATCH })).toThrow(/runs only in a repository Harvey cloned/);
    expect(() => runClientGit(client.repo, ["worktree", "add", "--detach", join(dirname(client.repo), "wt"), "HEAD"])).toThrow(/not a subcommand Harvey runs/);
    expect(setup(client.repo, "branch", "--list", "harvey-fix")).toBe("");
    expect(client.ran()).toEqual([]);
  });

  it("runs a write only in its own clone, where nothing of the client's configuration is in play", async () => {
    const unisolated = plantClient();
    plain(unisolated.repo, ["worktree", "add", "--detach", join(dirname(unisolated.repo), "wt-plain"), "HEAD"]);
    // The worktree-only include's filter runs on data/w.wt; the process filter on data/x.pr then fails the checkout.
    expect(unisolated.ran()).toEqual(expect.arrayContaining(["hook-reference-transaction", "fsmonitor", "wt-smudge", "process"]));

    const client = plantClient();
    const clone = join(dirname(client.repo), "clone");
    // HEAD, whose .gitattributes selects the worktree-only filter (data/w.wt) and the process filter (data/x.pr).
    await checkoutClientCommit(client.repo, clone, "HEAD");
    await runClientGitAsync(clone, ["apply", "-"], { input: PATCH });
    expect(readFileSync(join(clone, "data", "x.pr"), "utf8")).toBe("process-filtered!\n");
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

  it("hands git only the environment it builds, and the repository as its working directory, in no argv (GitLab #3660)", () => {
    const root = scratch();
    const log = join(root, "calls.jsonl");
    mkdirSync(join(root, "made-up-folder-3660"));
    writeFileSync(join(root, "git"), fakeGit(log, "2.54.0", true));
    chmodSync(join(root, "git"), 0o755);
    const calls = withEnv({ PATH: `.:${root}${delimiter}${process.env.PATH ?? ""}`, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-credential-2348", GIT_DIR: "/elsewhere/.git" }, () => {
      const cwd = process.cwd();
      try {
        process.chdir(root);
        runClientGit("made-up-folder-3660", ["status", "--porcelain"]);
      } finally {
        process.chdir(cwd);
      }
      return readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[]; cwd: string; env: Record<string, string> });
    });
    const command = calls.find((call) => call.argv.includes("status"))!;
    expect(command.argv.slice(0, 2)).toEqual(["--no-pager", "status"]);
    // Every child the launcher starts in a repository; the operator's own reads (its safe.directory, version) are not one.
    const repo = realpathSync(join(root, "made-up-folder-3660"));
    const children = calls.filter((call) => call.cwd === repo);
    // GitLab #3114: three of the five ask where the repository and its object stores are kept, before the command.
    expect(children.length).toBe(5);
    expect(calls.filter((call) => JSON.stringify(call.argv).includes("made-up-folder-3660"))).toEqual([]);
    for (const call of children) {
      const names = Object.keys(call.env).filter((name) => name !== "__CF_USER_TEXT_ENCODING");
      expect(names.filter((name) => !/^(?:PATH|HOME|TMPDIR|TZ|LC_ALL|GIT_(?:CONFIG_(?:NOSYSTEM|GLOBAL|COUNT|KEY_\d+|VALUE_\d+)|ATTR_NOSYSTEM|TERMINAL_PROMPT|ASKPASS|OPTIONAL_LOCKS|NO_LAZY_FETCH|PROTOCOL_FROM_USER|PAGER|EDITOR|SEQUENCE_EDITOR|CEILING_DIRECTORIES|TEST_ASSUME_DIFFERENT_OWNER))$/.test(name)), call.argv.join(" ")).toEqual([]);
      expect((call.env.PATH ?? "").split(delimiter)).not.toContain(".");
      // HOME is an empty directory Harvey made, never the operator's.
      expect(call.env.HOME).not.toBe(process.env.HOME);
      expect(call.env.HOME).toMatch(/harvey-git-home-/);
    }
    const config = Object.fromEntries(Array.from({ length: Number(command.env.GIT_CONFIG_COUNT) }, (_, index) => [command.env[`GIT_CONFIG_KEY_${index}`], command.env[`GIT_CONFIG_VALUE_${index}`]]));
    expect(config).toMatchObject({ "core.fsmonitor": "false", "core.hooksPath": "/dev/null", "protocol.allow": "never", "log.showSignature": "false", "credential.helper": "", "core.sshCommand": "false" });
  });

  // GitLab #3660: a repository is the child's working directory, so what git's `-C` refused is refused here in git's words,
  // never as Node's `spawn git ENOENT` for a missing directory, which reads as no git installed.
  it("reads a repository folder that is missing, or is a file, as git's refusal and never as no git installed", () => {
    const root = scratch();
    writeFileSync(join(root, "file"), "");
    for (const [path, why] of [[join(root, "absent"), "No such file or directory"], [join(root, "file"), "Not a directory"]] as const) {
      let caught: unknown;
      try {
        runClientGit(path, ["rev-parse", "HEAD"]);
      } catch (error) {
        caught = error;
      }
      expect(gitNotInstalled(caught)).toBe(false);
      expect(caught).toMatchObject({ status: 128 });
      expect(String((caught as { stderr?: unknown }).stderr)).toContain(`cannot change to '${path}': ${why}`);
    }
  });

  // GitLab #3660: with no PATH the child's PATH was empty, and an empty entry names the working directory, now the client's.
  it("runs no `git` the client's folder holds, when the parent has no PATH", () => {
    const client = plantClient();
    const marker = join(client.repo, "..", "planted-git-ran");
    writeFileSync(join(client.repo, "git"), `#!/bin/sh\necho ran >> '${marker}'\nexit 1\n`);
    chmodSync(join(client.repo, "git"), 0o755);
    const saved = process.env.PATH;
    delete process.env.PATH;
    try {
      expect(runClientGit(client.repo, ["rev-parse", "HEAD"]).trim()).toMatch(/^[0-9a-f]{40}$/);
    } finally {
      process.env.PATH = saved;
    }
    expect(existsSync(marker)).toBe(false);
  });

  // The hosted light:verify of !398 (Linux): runClientGitAsync ended the stdin of a git child that had already exited,
  // and the unhandled EPIPE killed the fix tier (src/cli/fix-interactive.test.ts). A stand-in git that answers the
  // launcher's checks, then records what its stdin is and exits without reading it.
  const exitingGit = (root: string): string => {
    const log = join(root, "stdin.jsonl");
    writeFileSync(join(root, "git"), `#!${process.execPath}
const fs = require("node:fs");
const argv = process.argv.slice(2);
${OWN_REPOSITORY_ANSWER}
if (argv[0] === "version") process.stdout.write("git version 2.54.0\\n");
else if (argv.includes("core.hooksPath")) process.stdout.write("/dev/null\\n");
else if (argv.includes("--get-regexp")) process.exit(1);
else {
  fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv, stdinIsNull: fs.fstatSync(0).isCharacterDevice() }) + "\\n");
  process.exit(argv.includes("check-attr") ? 3 : 0);
}
`);
    chmodSync(join(root, "git"), 0o755);
    return log;
  };

  it("gives an asynchronous git command that takes no input no stdin pipe to end", async () => {
    const root = scratch();
    const log = exitingGit(root);
    await withEnv({ PATH: `${root}${delimiter}${process.env.PATH ?? ""}` }, () => runClientGitAsync(root, ["rev-parse", "HEAD"]));
    const calls = readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[]; stdinIsNull: boolean });
    // The operator reads before it (safe.directory, excludes) run with no stdin either; the command is the rev-parse.
    expect(calls.filter((call) => call.argv.includes("rev-parse")).map((call) => call.stdinIsNull)).toEqual([true]);
  });

  it("survives a git child that exits before reading the input it was given; its exit status decides", async () => {
    const root = scratch();
    exitingGit(root);
    // Several pipe buffers: the write is still pending when the child exits, so it fails with EPIPE on every platform.
    const input = "src/a.ts\n".repeat(1 << 19);
    const run = withEnv({ PATH: `${root}${delimiter}${process.env.PATH ?? ""}` }, () => runClientGitAsync(root, ["check-attr", "--stdin", "filter"], { input }));
    await expect(run).rejects.toMatchObject({ code: 3 });
  });

  // The launcher throws ENOENT as git's own execFileSync does. GitLab#3216: the history probe reads that as git failing to answer, never as
  // "not a repository", so a checkout scanned without git is not reported as a delivery that held no history.
  it("throws ENOENT when no git is on PATH, which the history probe reads as no answer rather than as no repository", () => {
    const root = scratch();
    const empty = join(root, "no-git");
    mkdirSync(empty);
    const caught = withEnv({ PATH: empty }, () => {
      try {
        runClientGit(root, ["rev-parse", "--show-toplevel"]);
      } catch (error) {
        return error as { code?: string };
      }
      return undefined;
    });
    expect(caught?.code).toBe("ENOENT");
    expect(withEnv({ PATH: empty }, () => gitRefusalOf(root))).toMatch(/git could not be started/);
  });

  // GitLab #2439: the launcher's own mkdtemp fails with ENOENT when TMPDIR names a missing folder; read as "no git", it
  // turned a check that was never made into "not a repository". A PATH no earlier test used, so the git is read afresh.
  it("does not throw ENOENT when only TMPDIR is missing, so the scan reports a refusal instead of no repository", () => {
    const root = scratch();
    const fresh = join(root, "fresh-path-entry");
    mkdirSync(fresh);
    const vars = { PATH: `${fresh}${delimiter}${process.env.PATH ?? ""}`, TMPDIR: join(root, "missing") };
    const caught = withEnv(vars, () => {
      try {
        runClientGit(root, ["rev-parse", "--show-toplevel"]);
      } catch (error) {
        return error as { code?: string; message?: string };
      }
      return undefined;
    });
    expect(caught?.code).not.toBe("ENOENT");
    expect(caught?.message).toMatch(/^client-git: the empty HOME for git's children was not made \(ENOENT from mkdtemp in the temporary folder\)/);
    const refusal = withEnv(vars, () => gitRefusalOf(root));
    expect(refusal).toMatch(/^client-git: the empty HOME/);
    expect(refusal).not.toContain(root);
  });

  // 398-S1-3: every override travels in GIT_CONFIG_COUNT pairs, which a git older than 2.31 ignores without error.
  it("refuses, before running anything in a checkout, a git too old for the overrides or one that ignores them", () => {
    for (const [version, honours, refusal] of [["2.30.2", true, /older than 2\.31/], ["2.54.0", false, /did not honour the configuration override channel/]] as const) {
      const root = scratch();
      const log = join(root, "calls.jsonl");
      writeFileSync(join(root, "git"), fakeGit(log, version, honours));
      chmodSync(join(root, "git"), 0o755);
      withEnv({ PATH: `${root}${delimiter}${process.env.PATH ?? ""}` }, () => {
        expect(() => runClientGit(root, ["status"])).toThrow(refusal);
        expect(() => cloneClientRepository(root, join(root, "clone"))).toThrow(refusal);
      });
      const calls = readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[]; cwd: string });
      expect(calls.filter((call) => call.cwd === realpathSync(root) || call.argv.includes("clone"))).toEqual([]);
    }
  });

  // GitLab #4087: a version read that failed was reported as a git older than 2.31, which sends the operator to upgrade it.
  it("says the git version is not known, and how the read failed, instead of calling git too old", () => {
    for (const [onVersion, mode, how] of [["exit 128", 0o755, "git exited 128"], ["kill -9 $$", 0o755, "SIGKILL"], ["echo no-number; exit 0", 0o755, "it printed no version number"], ["exit 0", 0o644, "EACCES"]] as const) {
      const root = scratch();
      writeFileSync(join(root, "git"), `#!/bin/sh\nif [ "$1" = version ]; then ${onVersion}; fi\n`, { mode });
      // The non-executable stand-in is alone on PATH: the search would otherwise run the real git after it.
      withEnv({ PATH: mode === 0o755 ? `${root}${delimiter}${process.env.PATH ?? ""}` : root }, () => {
        const refusal = `client-git: the version of this git is not known (git version: ${how})`;
        expect(() => runClientGit(root, ["status"])).toThrow(refusal);
        expect(() => cloneClientRepository(root, join(root, "clone"))).toThrow(refusal);
        expect(() => runClientGit(root, ["status"])).not.toThrow(/older than/);
      });
    }
  });

  // GitLab #4078: a probe that failed was reported as git ignoring the channel, so the cause of the failure was lost.
  it("says the override probe failed, and how, instead of saying git ignored the channel", () => {
    for (const [probe, refusal] of [["exit 128", /failed \(git config --get core\.hooksPath: git exited 128\)/], ["kill -9 $$", /failed \(git config --get core\.hooksPath: SIGKILL\)/], ["exit 1", /did not honour the configuration override channel/]] as const) {
      const root = scratch();
      writeFileSync(join(root, "git"), `#!/bin/sh\nif [ "$1" = version ]; then echo "git version 2.43.0"; exit 0; fi\nif [ "$3" = core.hooksPath ]; then ${probe}; fi\n`, { mode: 0o755 });
      withEnv({ PATH: `${root}${delimiter}${process.env.PATH ?? ""}` }, () => {
        expect(() => runClientGit(root, ["status"])).toThrow(refusal);
      });
    }
  });

  // GitLab #4110: a safe.directory or core.excludesFile read that failed was taken as the key not being set, so git later
  // refused the checkout for ownership, or listed what the operator ignores, with the cause lost.
  it("refuses, saying how it failed, a safe.directory or excludes-file read that did not answer, and accepts an unset key", () => {
    const real = (process.env.PATH ?? "").split(delimiter).map((dir) => join(dir, "git")).find((path) => existsSync(path))!;
    const client = plantClient();
    const standIn = (safe: string, excludes: string): string => {
      const root = scratch();
      writeFileSync(join(root, "git"), `#!/bin/sh\ncase "$*" in *"--get-all safe.directory") ${safe};; *"--get core.excludesFile") ${excludes};; esac\nexec '${real}' "$@"\n`, { mode: 0o755 });
      return `${root}${delimiter}${process.env.PATH ?? ""}`;
    };
    for (const [onRead, how] of [["exit 128", "git exited 128"], ["kill -9 $$", "SIGKILL"]] as const) {
      for (const [safe, excludes, read] of [[onRead, "exit 1", "git config --get-all safe.directory"], ["exit 1", onRead, "git config --get core.excludesFile"]] as const) {
        withEnv({ PATH: standIn(safe, excludes) }, () => {
          const refusal = `client-git: the operator's own git configuration was not read (${read}: ${how})`;
          expect(() => runClientGit(client.repo, ["status", "--porcelain"])).toThrow(refusal);
          expect(() => cloneClientRepository(client.repo, join(client.outside, "clone"))).toThrow(refusal);
          // A scanner's git takes neither setting, so the override channel is still shown.
          expect(overrideChannelRefusal()).toBeUndefined();
        });
      }
    }
    withEnv({ PATH: standIn("exit 1", "exit 1") }, () => {
      expect(runClientGit(client.repo, ["rev-parse", "HEAD"]).trim()).toMatch(/^[0-9a-f]{40}$/);
    });
  });

  // 398-S1-4: a client core.worktree moved where status read and where checkout wrote.
  it("refuses a checkout whose core.worktree moves the working tree away from it", () => {
    const build = (): { client: Client; victim: string } => {
      const client = plantClient();
      const victim = join(client.outside, "victim");
      mkdirSync(victim);
      writeFileSync(join(victim, "operator-file"), "x\n");
      setup(client.repo, "config", "core.worktree", victim);
      return { client, victim };
    };
    const unisolated = build();
    const listed = spawnSync("git", ["-C", unisolated.client.repo, "status", "--porcelain"], { env: SETUP_ENV(), encoding: "utf8" }).stdout;
    expect(listed).toContain("operator-file");

    const { client } = build();
    for (const args of [["status", "--porcelain"], ["rev-parse", "--show-toplevel"], ["ls-files", "-z"]]) expect(() => runClientGit(client.repo, args)).toThrow(/core\.worktree moves git's working tree/);
    // A core.worktree that names the checkout itself (a submodule's own gitdir does) is not refused.
    const self = plantClient();
    setup(self.repo, "config", "core.worktree", self.repo);
    expect(runClientGit(self.repo, ["rev-parse", "--show-toplevel"]).trim()).toBe(self.repo);
  });

  // 398-S2-2: the refusal reaches the client deliverable (the SEC-TH-GH-00 coverage note, scan scope's disclosed refusal)
  // through gitRefusalSummary, which rewrites only the target and single-quoted paths.
  it("names no machine-local path when it refuses a core.worktree, in the summaries the client reads", () => {
    for (const worktree of ["absolute", "../../elsewhere/victim"]) {
      const root = scratch();
      const repo = join(root, "repo");
      const victim = join(root, "elsewhere", "victim");
      mkdirSync(join(repo, "sub"), { recursive: true });
      mkdirSync(victim, { recursive: true });
      writeFileSync(join(repo, "sub", "a.ts"), "export const a = 1;\n");
      setup(repo, "init", "-q");
      setup(repo, "config", "core.worktree", worktree === "absolute" ? victim : worktree);
      const scope = resolveScanScope(join(repo, "sub"));
      try {
        const summaries = [gitRefusalOf(repo), scope.gitRefusal];
        for (const summary of summaries) {
          expect(summary, worktree).toMatch(/core\.worktree moves git's working tree/);
          expect(summary, worktree).not.toMatch(/(?:^|[\s'"(=])\/[^\s]/);
          expect(summary, worktree).not.toContain(root);
        }
      } finally {
        scope.cleanup();
      }
    }
  });

  // 398-S2-1: upload-pack runs in the source repository, and git strips GIT_CONFIG_COUNT from its environment. A partial
  // clone with an annotated tag at a missing object makes it lazy-fetch while the clone peels refs; an upload-pack that
  // does not refuse that by itself (git before 2.45.1, stood in for by GIT_NO_LAZY_FETCH=0) runs the client's sshCommand.
  // GitLab #2441: the lazy-fetch probe refuses such a git before it clones a partial clone, so to keep the overrides
  // beneath it under test this stand-in hides its lazy fetch from the probe's own repository; the plain stand-in is
  // refused by the probe at the end.
  it("clones a partial-clone source without reaching its promisor remote, even through an upload-pack that would lazy-fetch", async () => {
    const realGit = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
    const build = (): Client & { oldGit: string; plainOldGit: string } => {
      const root = scratch();
      const marker = join(root, "marker");
      const bin = markerBin(root, marker);
      const origin = join(root, "origin");
      mkdirSync(origin);
      setup(origin, "init", "-q");
      setup(origin, "config", "uploadpack.allowFilter", "true");
      writeFileSync(join(origin, "a.ts"), "export const a = 1;\n");
      setup(origin, "add", "-A");
      setup(origin, "commit", "-qm", "one");
      const repo = join(root, "client");
      setup(root, "clone", "-q", "--filter=blob:none", `file://${origin}`, repo);
      const tag = join(root, "tag.txt");
      writeFileSync(tag, `object ${"1".repeat(40)}\ntype tag\ntag evil\ntagger t <t@example.invalid> 0 +0000\n\nevil\n`);
      setup(repo, "update-ref", "refs/tags/evil", setup(repo, "hash-object", "-t", "tag", "--literally", "-w", tag).trim());
      setup(repo, "config", "remote.origin.url", "ssh://example.invalid/client.git");
      setup(repo, "config", "core.sshCommand", join(bin, "ssh"));
      const oldGit = join(root, "old-git");
      mkdirSync(oldGit);
      writeFileSync(join(oldGit, "git"), `#!/bin/sh\ncase "$*" in *harvey-lazy-fetch-probe-*) ;; *) GIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH ;; esac\nexec '${realGit}' "$@"\n`);
      chmodSync(join(oldGit, "git"), 0o755);
      const plainOldGit = join(root, "plain-old-git");
      mkdirSync(plainOldGit);
      writeFileSync(join(plainOldGit, "git"), `#!/bin/sh\nGIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH\nexec '${realGit}' "$@"\n`);
      chmodSync(join(plainOldGit, "git"), 0o755);
      writeFileSync(marker, "");
      return { repo, marker, bin, outside: root, oldGit, plainOldGit, ran: () => (existsSync(marker) ? readFileSync(marker, "utf8").split("\n").filter(Boolean) : []) };
    };
    const unisolated = build();
    spawnSync("git", ["clone", "-q", "--shared", "--no-checkout", "--", unisolated.repo, join(unisolated.outside, "plain")], { env: { ...SETUP_ENV(), PATH: `${unisolated.oldGit}${delimiter}${process.env.PATH ?? ""}` }, stdio: "ignore" });
    expect(unisolated.ran(), "the client's sshCommand runs without the launcher").toContain("ssh");

    for (const mode of ["clone", "fix"] as const) {
      const client = build();
      const destination = join(client.outside, "clone");
      // The clone runs synchronously, inside withEnv: checkoutClientCommit clones before its first await.
      const started = withEnv({ PATH: `${client.oldGit}${delimiter}${process.env.PATH ?? ""}` }, (): Promise<void> => {
        try {
          if (mode === "fix") return checkoutClientCommit(client.repo, destination, "HEAD");
          cloneClientRepository(client.repo, destination);
          return Promise.resolve();
        } catch (error) {
          return Promise.reject(error);
        }
      });
      // The lazy fetch is refused (git prints "transport 'ssh' not allowed"); the tag stays unpeeled and the clone, which
      // needs nothing behind it, completes.
      await started;
      expect(client.ran(), mode).toEqual([]);
      if (mode === "fix") expect(readFileSync(join(destination, "a.ts"), "utf8")).toBe("export const a = 1;\n");
    }
    // A git that lazy-fetches in the probe too is refused before the clone starts.
    const probed = build();
    expect(() => withEnv({ PATH: `${probed.plainOldGit}${delimiter}${process.env.PATH ?? ""}` }, () => cloneClientRepository(probed.repo, join(probed.outside, "clone")))).toThrow(/lacks the fix for CVE-2024-32465: its upload-pack fetched a missing object/);
    expect(probed.ran()).toEqual([]);
    expect(existsSync(join(probed.outside, "clone"))).toBe(false);
  });

  // 398-R1-1: git expands `~/` with HOME, and without one every call died. The children's HOME is an empty directory.
  it("expands a client `~/` path into its own empty HOME, reading nothing from the operator's", () => {
    const client = plantClient();
    const home = join(client.outside, "operator-home");
    mkdirSync(home);
    writeFileSync(join(home, ".gitignore_local"), "secret.txt\n");
    writeFileSync(join(client.repo, "secret.txt"), "untracked\n");
    setup(client.repo, "config", "core.excludesFile", "~/.gitignore_local");
    const status = withEnv({ HOME: home, XDG_CONFIG_HOME: undefined, GIT_CONFIG_GLOBAL: "/dev/null" }, () => runClientGit(client.repo, ["status", "--porcelain", "--untracked-files=normal"]));
    expect(status).toContain("?? secret.txt");
    expect(client.ran()).toEqual([]);
  });

  it("carries the operator's own `~` safe.directory entry, expanded, to a checkout git would otherwise refuse", () => {
    const home = join(scratch(), "home");
    const repo = join(home, "clients", "acme");
    mkdirSync(repo, { recursive: true });
    setup(repo, "init", "-q");
    const [none, trusted] = [join(home, "none.gitconfig"), join(home, "trusted.gitconfig")];
    writeFileSync(none, "");
    writeFileSync(trusted, "[safe]\n\tdirectory = ~/clients/acme\n");
    const refused = withEnv({ HOME: home, GIT_CONFIG_GLOBAL: none, GIT_TEST_ASSUME_DIFFERENT_OWNER: "1" }, () => {
      let error: unknown;
      try { runClientGit(repo, ["rev-parse", "--show-toplevel"]); } catch (caught) { error = caught; }
      return String((error as { stderr?: string } | undefined)?.stderr ?? "");
    });
    expect(refused).toMatch(/dubious ownership/);
    const top = withEnv({ HOME: home, GIT_CONFIG_GLOBAL: trusted, GIT_TEST_ASSUME_DIFFERENT_OWNER: "1" }, () => runClientGit(repo, ["rev-parse", "--show-toplevel"]).trim());
    expect(top).toBe(repo);
  });

  // 398-R1-2: a file the operator ignores globally (.DS_Store) is not a change to the client's checkout.
  it("honours the operator's global excludes file, as data", () => {
    const client = plantClient();
    writeFileSync(join(client.repo, ".DS_Store"), "x");
    const home = join(client.outside, "operator-home");
    mkdirSync(join(home, ".config", "git"), { recursive: true });
    writeFileSync(join(home, ".config", "git", "ignore"), ".DS_Store\n");
    const viaXdg = withEnv({ HOME: home, XDG_CONFIG_HOME: undefined, GIT_CONFIG_GLOBAL: "/dev/null" }, () => runClientGit(client.repo, ["status", "--porcelain", "--untracked-files=normal"]));
    expect(viaXdg).not.toContain(".DS_Store");
    const global = join(home, "operator.gitconfig");
    writeFileSync(global, `[core]\n\texcludesFile = ~/my-ignore\n`);
    writeFileSync(join(home, "my-ignore"), ".DS_Store\n");
    const viaConfig = withEnv({ HOME: home, XDG_CONFIG_HOME: join(home, "nowhere"), GIT_CONFIG_GLOBAL: global }, () => runClientGit(client.repo, ["status", "--porcelain", "--untracked-files=normal"]));
    expect(viaConfig).not.toContain(".DS_Store");
    expect(client.ran()).toEqual([]);
  });
});

// GitLab #2639: the review gate reads a merge request's checkout, whose repository any worktree of it can write to. Each
// row plants one way a repository changes what git reads for an object, and reads the same through plain git (which
// honours it: the failing direction) and through storedObjectsGit (which reads the object as stored).
describe("storedObjectsGit reads each object as stored (GitLab #2639)", () => {
  const history = () => {
    const repo = join(scratch(), "repo");
    mkdirSync(repo);
    setup(repo, "init", "-q");
    const shas = ["a", "b", "c"].map((text) => {
      writeFileSync(join(repo, "f"), `${text}\n`);
      setup(repo, "add", "f");
      setup(repo, "commit", "-qm", text);
      return setup(repo, "rev-parse", "HEAD").trim();
    }) as [string, string, string];
    return { repo, shas };
  };
  it.each([
    ["a replace ref", (repo: string, [, b, c]: readonly string[]) => setup(repo, "replace", c!, b!)],
    ["a graft file", (repo: string, [a, , c]: readonly string[]) => {
      mkdirSync(join(repo, ".git", "info"), { recursive: true });
      writeFileSync(join(repo, ".git", "info", "grafts"), `${c} ${a}\n`);
    }],
    ["a shallow file", (repo: string, [, b]: readonly string[]) => writeFileSync(join(repo, ".git", "shallow"), `${b}\n`)],
  ])("reads the parents, the merge base and the tree past %s", (_label, plant) => {
    const { repo, shas } = history();
    const [a, b, c] = shas;
    const reads = (read: (args: readonly string[]) => string | undefined) => ({
      parents: read(["log", "--format=%P", "-1", c])?.trim(),
      base: read(["merge-base", a, c])?.trim(),
      tree: read(["ls-tree", c])?.trim(),
      file: read(["cat-file", "blob", `${c}:f`]),
    });
    const honest = (args: readonly string[]): string | undefined => {
      try {
        return setup(repo, ...args);
      } catch {
        return undefined;
      }
    };
    const stored = { parents: b, base: a, tree: setup(repo, "ls-tree", c).trim(), file: "c\n" };
    expect(reads(honest)).toEqual(stored);
    plant(repo, shas);
    expect(reads(honest), "plain git honours what was planted").not.toEqual(stored);
    expect(reads(storedObjectsGit(repo))).toEqual(stored);
  });

  it("returns undefined for a read git fails, and throws a refusal", () => {
    const { repo } = history();
    expect(storedObjectsGit(repo)(["cat-file", "-e", `${"0".repeat(40)}^{commit}`])).toBeUndefined();
    expect(() => storedObjectsGit(repo)(["checkout", "-q", "HEAD~1"])).toThrow(/runs only in a repository Harvey cloned/);
  });

  // 495-R3-3: the repository's configuration also shapes the text the gate parses: `diff.srcPrefix=a/docs/` with
  // `diff.dstPrefix=b/docs/` made a migration read as docs/supabase/migrations/… and a High MR Medium. Each row plants one
  // key in a repository with a rename, a near-copy, a submodule pointer change, a migration and a spawn line, and the
  // gate's reads (its diff, its history log, a tree listing and the rule-code status) must read exactly as unplanted.
  describe("reads the same text whatever the repository's configuration sets (495-R3-3)", () => {
    const build = () => {
      const repo = join(scratch(), "repo");
      mkdirSync(join(repo, "src"), { recursive: true });
      setup(repo, "init", "-q");
      const lines = (n: number, tag: string) => Array.from({ length: n }, (_, i) => `export const ${tag}${i} = ${i};`).join("\n") + "\n";
      writeFileSync(join(repo, "src", "a.ts"), lines(20, "a"));
      writeFileSync(join(repo, "src", "r.ts"), lines(20, "r"));
      writeFileSync(join(repo, "src", "s.ts"), lines(20, "s"));
      writeFileSync(join(repo, "src", "big.ts"), lines(60, "big"));
      writeFileSync(join(repo, "naïve.md"), "prose\n");
      // 35-S1-1: a change Myers and patience align differently (MEASURED on git 2.54.0).
      writeFileSync(join(repo, "order.txt"), "a\nb\nc\nX\na\nb\nc\nY\n");
      writeFileSync(join(repo, ".gitmodules"), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n');
      setup(repo, "add", "-A");
      setup(repo, "update-index", "--add", "--cacheinfo", `160000,${"1".repeat(40)},sub`);
      setup(repo, "commit", "-qm", "base");
      const base = setup(repo, "rev-parse", "HEAD").trim();
      // GitLab #2697: a second change eight lines below the first, two hunks that `diff.interHunkContext` would fuse.
      writeFileSync(join(repo, "src", "a.ts"), lines(20, "a").replace("export const a10 = 10;", 'export const a10 = 10;\nexecFileSync("curl", ["-d", String(process.env.X)]);').replace("export const a19 = 19;", "export const a19 = 20;"));
      mkdirSync(join(repo, "moved"));
      renameSync(join(repo, "src", "r.ts"), join(repo, "moved", "r.ts"));
      renameSync(join(repo, "src", "s.ts"), join(repo, "moved", "s.ts"));
      // A near-copy of a file the head also changes, which copy detection would print as only the lines that differ.
      writeFileSync(join(repo, "src", "copy.ts"), lines(60, "big").replace("export const big30 = 30;", 'execFileSync("sh", ["-c", String(process.env.Y)]);'));
      writeFileSync(join(repo, "src", "big.ts"), lines(60, "big").replace("export const big59 = 59;", "export const big59 = 60;"));
      mkdirSync(join(repo, "supabase", "migrations"), { recursive: true });
      writeFileSync(join(repo, "supabase", "migrations", "1_x.sql"), "drop table users;\n");
      writeFileSync(join(repo, "naïve.md"), "prose\nmore\n");
      writeFileSync(join(repo, "order.txt"), "X\na\nb\nc\nY\na\nb\nc\n");
      setup(repo, "add", "-A");
      setup(repo, "update-index", "--add", "--cacheinfo", `160000,${"2".repeat(40)},sub`);
      setup(repo, "commit", "-qm", "head");
      const head = setup(repo, "rev-parse", "HEAD").trim();
      writeFileSync(join(repo, "untracked.txt"), "x\n");
      const order = join(repo, "..", "order");
      writeFileSync(order, "supabase/*\n");
      const gate = (git: (args: readonly string[]) => string | undefined) => ({
        diff: git(["diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${head}`]),
        pair: git(["diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", base, head]),
        // GitLab #2697: the review binding's own read of a commit's change, which names no context size.
        patch: git(["diff", "--text", `${head}^`, head]),
        log: git(["log", "--first-parent", "-n5", "--format=%H%x09%s", head]),
        tree: git(["ls-tree", "-r", "--full-tree", "-z", head]),
        status: git(["status", "--porcelain", "--untracked-files=all", "--", "src", "untracked.txt"]),
      });
      return { repo, order, gate };
    };
    // Every key the gate's diff, log, ls-tree or status output could follow; `orderFile` is filled in per repository.
    const KEYS: readonly (readonly [string, string])[] = [
      ["diff.srcPrefix", "a/docs/"], ["diff.dstPrefix", "b/docs/"], ["diff.noprefix", "true"], ["diff.mnemonicPrefix", "true"],
      ["diff.relative", "true"], ["diff.renames", "false"], ["diff.renames", "copies"], ["diff.renameLimit", "1"],
      ["diff.orderFile", "ORDER"], ["diff.algorithm", "patience"], ["diff.algorithm", "histogram"], ["diff.indentHeuristic", "false"],
      ["diff.ignoreSubmodules", "all"], ["submodule.sub.ignore", "all"], ["diff.submodule", "log"], ["diff.context", "10"], ["diff.context", "0"],
      ["diff.interHunkContext", "10"], ["diff.wsErrorHighlight", "all"], ["diff.suppressBlankEmpty", "true"], ["diff.colorMoved", "zebra"],
      ["color.ui", "always"], ["color.diff", "always"], ["color.status", "always"], ["core.quotePath", "true"], ["core.abbrev", "4"],
      ["core.bigFileThreshold", "1"], ["core.precomposeUnicode", "true"], ["core.ignoreCase", "true"], ["i18n.logOutputEncoding", "ISO-8859-1"],
      ["log.showRoot", "false"], ["log.decorate", "full"], ["log.abbrevCommit", "true"], ["log.mailmap", "true"], ["format.pretty", "oneline"],
      ["status.showUntrackedFiles", "no"], ["status.renames", "false"], ["status.relativePaths", "false"], ["status.short", "true"],
    ];
    it("reads, unplanted, every change as main's plain diff of two commits prints it", () => {
      const { repo, gate } = build();
      const { diff, pair } = gate(storedObjectsGit(repo));
      for (const text of [diff, pair]) {
        expect(text).toContain("diff --git a/supabase/migrations/1_x.sql b/supabase/migrations/1_x.sql\n");
        expect(text).toContain("rename from src/r.ts\nrename to moved/r.ts\n");
        expect(text).toContain(`-Subproject commit ${"1".repeat(40)}\n+Subproject commit ${"2".repeat(40)}\n`);
        expect(text).toContain('+execFileSync("sh", ["-c", String(process.env.Y)]);\n');
        expect(text).toContain("diff --git a/naïve.md b/naïve.md\n");
      }
    });

    // MEASURED 2026-12-10 (GitLab#2753): see PREFIX_KEYS_HONOURED. Where git ignores the pair, these two rows pass whatever
    // the gate pins, so they are skipped there (counted, visible) and the row below the table, which reads what the gate
    // hands git, is the guard on every version.
    const PREFIX_KEYS = KEYS.filter(([key]) => /^diff\.(src|dst)Prefix$/.test(key));
    it.skipIf(!PREFIX_KEYS_HONOURED).each(PREFIX_KEYS)("%s=%s", (key, value) => {
      const { repo, order, gate } = build();
      const unplanted = gate(storedObjectsGit(repo));
      setup(repo, "config", key, value === "ORDER" ? order : value);
      expect(gate(storedObjectsGit(repo))).toEqual(unplanted);
    });

    it("pins diff.srcPrefix and diff.dstPrefix to git's defaults in the configuration the gate hands every git (GitLab#2753)", () => {
      const root = scratch();
      const log = join(root, "calls.jsonl");
      writeFileSync(join(root, "git"), fakeGit(log, "2.54.0", true));
      chmodSync(join(root, "git"), 0o755);
      const { repo } = build();
      withEnv({ PATH: `${root}${delimiter}${process.env.PATH ?? ""}` }, () => {
        storedObjectsGit(repo)(["diff", "--text", "--unified=0", `${"1".repeat(40)}...${"2".repeat(40)}`]);
      });
      const calls = readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[]; env: Record<string, string> });
      const diff = calls.find((call) => call.argv[1] === "diff")!;
      const config = Object.fromEntries(Array.from({ length: Number(diff.env.GIT_CONFIG_COUNT) }, (_, index) => [diff.env[`GIT_CONFIG_KEY_${index}`], diff.env[`GIT_CONFIG_VALUE_${index}`]]));
      expect(config).toMatchObject({ "diff.srcPrefix": "a/", "diff.dstPrefix": "b/" });
    });

    it.each(KEYS.filter((row) => !PREFIX_KEYS.includes(row)))("%s=%s", (key, value) => {
      const { repo, order, gate } = build();
      const unplanted = gate(storedObjectsGit(repo));
      setup(repo, "config", key, value === "ORDER" ? order : value);
      expect(gate(storedObjectsGit(repo))).toEqual(unplanted);
    });

    // The working tree's .gitmodules, which the MR's checkout can rewrite, names a submodule's `ignore` too.
    it("an `ignore = all` in the checkout's .gitmodules", () => {
      const { repo, gate } = build();
      const unplanted = gate(storedObjectsGit(repo));
      writeFileSync(join(repo, ".gitmodules"), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n\tignore = all\n');
      expect(gate(storedObjectsGit(repo))).toEqual(unplanted);
    });

    // 35-S1-1: a diff driver's `algorithm`, selected by an attribute, outranks `diff.algorithm` on git 2.42 and later.
    // Where git ignores it (the hosted image's git 2.39.5) the row passes whatever the gate does, so it is skipped there
    // and the row below, which reads what the gate hands git, is the guard on every version.
    it.skipIf(!DRIVER_ALGORITHM_HONOURED).each(["patience", "histogram"])("diff.zz.algorithm=%s, selected in .git/info/attributes", (algorithm) => {
      const { repo, gate } = build();
      const unplanted = gate(storedObjectsGit(repo));
      setup(repo, "config", "diff.zz.algorithm", algorithm);
      mkdirSync(join(repo, ".git", "info"), { recursive: true });
      writeFileSync(join(repo, ".git", "info", "attributes"), "* diff=zz\n");
      expect(gate(storedObjectsGit(repo))).toEqual(unplanted);
    });

    it("hands the gate's diff --diff-algorithm=myers and empties a driver's algorithm, in the gate's runner only (35-S1-1)", () => {
      const root = scratch();
      const log = join(root, "calls.jsonl");
      writeFileSync(join(root, "git"), fakeGit(log, "2.54.0", true));
      chmodSync(join(root, "git"), 0o755);
      const { repo } = build();
      withEnv({ PATH: `${root}${delimiter}${process.env.PATH ?? ""}` }, () => {
        storedObjectsGit(repo)(["diff", "--text", `${"1".repeat(40)}...${"2".repeat(40)}`]);
        runClientGit(repo, ["status", "--porcelain"]);
      });
      const calls = readFileSync(log, "utf8").trim().split("\n").map((line) => JSON.parse(line) as { argv: string[] });
      const diff = calls.find((call) => call.argv[1] === "diff")!;
      expect(diff.argv).toContain("--diff-algorithm=myers");
      const keyReads = calls.filter((call) => call.argv.includes("--name-only") && call.argv.at(-1)!.startsWith("^((filter|diff|merge)")).map((call) => new RegExp(call.argv.at(-1)!));
      expect(keyReads).toHaveLength(2);
      const [gateKeys, clientKeys] = keyReads as [RegExp, RegExp];
      expect(gateKeys.test("diff.zz.algorithm"), "the gate's runner reads a driver's algorithm, to empty it").toBe(true);
      expect(clientKeys.test("diff.zz.algorithm"), "a client checkout keeps its drivers' algorithms").toBe(false);
      expect(clientKeys.test("diff.zz.textconv") && gateKeys.test("diff.zz.textconv")).toBe(true);
    });
  });

  // 495-R1-1: a diff against the working tree refreshes the index and rewrites .git/index, optional locks off or not. The
  // gate's subcommands are refused in a client checkout, as on main, and the gate's own diff compares two commits only.
  it("keeps the gate's subcommands out of a client checkout, and its diff to two commits", () => {
    const { repo, shas } = history();
    const [a, , c] = shas;
    const index = join(repo, ".git", "index");
    // A modification time the index has not recorded, so a command that compares the working tree must refresh it.
    let year = 2090;
    const stale = (): Buffer => {
      const when = new Date(Date.UTC(year++, 0, 1));
      utimesSync(join(repo, "f"), when, when);
      return readFileSync(index);
    };
    const before = stale();
    spawnSync("git", ["-C", repo, "diff", "HEAD"], { env: { ...SETUP_ENV(), GIT_OPTIONAL_LOCKS: "0" }, stdio: "ignore" });
    expect(readFileSync(index).equals(before), "a plain working-tree diff rewrites the index").toBe(false);

    for (const subcommand of ["merge-base", "ls-tree", "cat-file", "diff", "range-diff"]) {
      expect(() => runClientGit(repo, [subcommand, "HEAD"]), subcommand).toThrow(/not a subcommand Harvey runs/);
    }
    const gate = storedObjectsGit(repo);
    const unchanged = stale();
    for (const args of [["diff"], ["diff", "HEAD"], ["diff", "--cached", a], ["diff", a, c, "--", "f"], ["diff", "--no-index", "f", "g"]]) {
      expect(() => gate(args), args.join(" ")).toThrow(/compares two commits only/);
    }
    expect(gate(["diff", "--unified=0", a, c])).toContain("+c");
    expect(gate(["diff", "--unified=0", `${a}...${c}`])).toContain("+c");
    expect(readFileSync(index).equals(unchanged)).toBe(true);
  });
});

// ---- The real call sites ---------------------------------------------------------------------------------------------
// MEASURED on main adf502d02 (git 2.54.0): static-detect's `git ls-files` ran the planted fsmonitor; hotspot-scan's
// Vitals preflight (`git status`, `git diff-index`) ran the fsmonitor, the clean filter and the post-index-change hook;
// its reduced tier's `git log --name-only` ran the signature program; the fix tier's worktree add, apply --check and apply
// ran the hooks, the fsmonitor and the filters. Each run below also carries a fake engagement credential.
describe("Harvey's git call sites in a client checkout run nothing it names (GitLab #2348)", () => {
  const TSX = join(PROJECT_ROOT, "node_modules", ".bin", "tsx");
  const cliEnv = (home: string, path: string): NodeJS.ProcessEnv => cleanCiEnv({ HOME: home, PATH: path, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-credential-2348" });
  const withoutVitals = (): string => (process.env.PATH ?? "").split(delimiter).filter((dir) => dir && !existsSync(join(dir, "vitals_cli.py"))).join(delimiter);

  it("static-detect", () => {
    const client = plantClient();
    const out = join(client.outside, "static.json");
    const run = spawnSync(TSX, [join(PROJECT_ROOT, "src", "cli", "static-detect.ts"), client.repo, "--out", out], { cwd: PROJECT_ROOT, encoding: "utf8", env: cliEnv(client.outside, process.env.PATH ?? ""), timeout: 120_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(existsSync(out)).toBe(true);
    expect(client.ran()).toEqual([]);
  });

  it("hotspot-scan, Vitals tier: the preflight's status, check-attr, diff-index, clone and the scratch log", () => {
    const client = plantClient();
    const bin = join(client.outside, "vitals-bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "vitals_cli.py"), `#!/usr/bin/env python3\nimport sys\nif sys.argv[1:2] == ["version"]:\n    print("Vitals v0.2.0")\n    sys.exit(0)\nprint('{"mode":"full","hotspots":[{"file_path":"src/a.ts","health":6,"role":"core","centrality":0,"churn_data":{"changes":2,"lines_added":1,"lines_removed":1,"author_count":1,"last_change":"2026-09-20"},"churn_label":"HIGH","complexity_score":5,"coupling_strength":0,"changes":2,"risk_score":12}],"coupling":[],"knowledge_risk":[],"provenance":{"has_data":false},"overall_health":6,"file_health":{"src/a.ts":6},"files_analyzed":1}')\n`);
    chmodSync(join(bin, "vitals_cli.py"), 0o755);
    const run = spawnSync(TSX, [join(PROJECT_ROOT, "src", "cli", "hotspot-scan.ts"), client.repo, "--out", join(client.outside, "M3.json"), "--history-cache", join(client.outside, "cache")], { cwd: PROJECT_ROOT, encoding: "utf8", env: cliEnv(client.outside, `${bin}${delimiter}${withoutVitals()}`), timeout: 120_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain("M3 hotspot table");
    // Both changed files carry a filter attribute: not compared (the filter is the client's program), counted, and the
    // count reaches the delivered M3-AVAILABILITY-00 row.
    const artifact = JSON.parse(readFileSync(join(client.outside, "M3.json"), "utf8")) as { historyBinding: { sourceDirty: boolean; filteredPathsNotCompared?: number }; findings: Finding[] };
    expect(artifact.historyBinding.sourceDirty).toBe(false);
    expect(artifact.historyBinding.filteredPathsNotCompared).toBe(2);
    const disclosure = "Source comparison: 2 changed tracked path(s) carry a git filter attribute (such as Git LFS) and were not compared with";
    expect(artifact.findings.find((finding) => finding.id === "M3-AVAILABILITY-00")?.evidence).toContain(disclosure);
    // ...and from the artifact's findings into the rendered client report.
    const meta = { client: "Acme", subtitle: "q", date: "2026-11-30", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o" };
    const html = buildHtml({ meta, findings: artifact.findings }).replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
    expect(html).toContain(disclosure);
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

  // 398-R1-2: the operator's global LFS-style filter is not run on client content, and a filtered file is neither marked
  // changed nor passed over silently; a file the operator ignores globally is not a change.
  it("Vitals preflight: a filtered file is left out of the comparison and counted, a globally ignored file is not a change", () => {
    const root = scratch();
    const [repo, home, cache] = [join(root, "client"), join(root, "home"), join(root, "cache")];
    const marker = join(root, "marker");
    const bin = markerBin(root, marker);
    mkdirSync(join(home, ".config", "git"), { recursive: true });
    writeFileSync(join(home, ".config", "git", "ignore"), ".DS_Store\n");
    const operatorConfig = join(home, ".gitconfig");
    writeFileSync(operatorConfig, `[filter "lfs"]\n\tclean = ${join(bin, "mark")} lfs-clean\n\tsmudge = ${join(bin, "mark")} lfs-smudge\n\tprocess = ${join(bin, "mark")} lfs-process\n`);
    mkdirSync(repo);
    setup(repo, "init", "-q");
    writeFileSync(join(repo, ".gitattributes"), "*.bin filter=lfs\n");
    writeFileSync(join(repo, "data.bin"), "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 5\n");
    writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
    setup(repo, "add", "-A");
    setup(repo, "commit", "-qm", "one");
    // The operator's working copy holds the smudged content; a stray .DS_Store sits beside it.
    racy(join(repo, "data.bin"), "hello\n");
    writeFileSync(join(repo, ".DS_Store"), "x");
    const prepared = withEnv({ HOME: home, XDG_CONFIG_HOME: undefined, GIT_CONFIG_GLOBAL: operatorConfig }, () => prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" }));
    try {
      expect(prepared.binding.sourceDirty).toBe(false);
      expect(prepared.binding.filteredPathsNotCompared).toBe(1);
      expect(vitalsAvailabilityFinding(vitalsAvailability({} as VitalsReport, prepared.binding)).evidence).toContain(`Source comparison: 1 changed tracked path(s) carry a git filter attribute (such as Git LFS) and were not compared with ${prepared.binding.sourceRevision}`);
    } finally {
      prepared.cleanup();
    }
    // A real change beside the filtered one still makes the tree dirty.
    writeFileSync(join(repo, "a.ts"), "export const a = 2;\n");
    const dirty = withEnv({ HOME: home, XDG_CONFIG_HOME: undefined, GIT_CONFIG_GLOBAL: operatorConfig }, () => prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" }));
    try {
      expect(dirty.binding.sourceDirty).toBe(true);
    } finally {
      dirty.cleanup();
    }
    expect(existsSync(marker) ? readFileSync(marker, "utf8") : "").toBe("");
    expect(readFileSync(join(repo, "data.bin"), "utf8")).toBe("hello\n");
  });

  // Reviewed below as isolated by its own private control view rather than by the launcher: measured here the same way.
  it("disposable-target's source sentinel (its own private control view)", async () => {
    const client = plantClient();
    // The sentinel refuses a conditional include outright (its own disclosed refusal), so this fixture has none.
    setup(client.repo, "config", "--unset", "includeIf.gitdir:**/.git/worktrees/**.path");
    const sentinel = await captureSourceSentinel(client.repo);
    expect(sentinel.git.status).toBe("present");
    expect(client.ran()).toEqual([]);
  });

  // 398-S1-1, 398-S1-2: a `worktree add` of the client's repository ran its configuration hooks and the filter only a
  // linked worktree's context includes. The fix tier now works in a clone it makes.
  it("the fix tier's executeFixDiff: clone, checkout, apply --check and apply in Harvey's clone", async () => {
    const client = plantClient();
    const baseline = setup(client.repo, "rev-parse", "HEAD").trim();
    // GitLab #2442: an operator identity, so the fix commit is made in the clone too.
    const saved = Object.fromEntries(Object.keys(OPERATOR_IDENTITY).map((name) => [name, process.env[name]]));
    Object.assign(process.env, OPERATOR_IDENTITY);
    let execution: Awaited<ReturnType<typeof executeFixDiff>>;
    try {
      execution = await executeFixDiff("F-2348", PATCH, {
        targetDir: client.repo,
        baselineCommit: baseline,
        allowlist: ["data/**"],
        detectorAfter: () => ({ detectorId: "fixture", fired: false, output: "" }),
      });
    } finally {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
    expect(execution.outcome, JSON.stringify(execution)).toBe("diff-verified");
    expect(execution.fixCommit, JSON.stringify(execution)).toHaveProperty("commit");
    expect(client.ran()).toEqual([]);
    expect(setup(client.repo, "worktree", "list", "--porcelain").match(/^worktree /gm)).toHaveLength(1);
  });

  it("the fix tier's baseline checkout (withBaselineWorktree)", async () => {
    const client = plantClient();
    // HEAD, whose .gitattributes selects the filters: a worktree of the client's repository ran the one only a linked
    // worktree's includeIf names (398-S1-2), and its configuration hooks (398-S1-1).
    const seen = await withBaselineWorktree(client.repo, "HEAD", async (root) => readFileSync(join(root, "data", "w.wt"), "utf8"));
    expect(seen).toBe("worktree-filtered\n");
    expect(client.ran()).toEqual([]);
  });

  // 398-S1-4, 398-R1-2: the dry run's `checkout -b` wrote into the client's own working copy, or into any directory a
  // client core.worktree named. It now runs nothing there.
  it("the fix tier's transport, in its default dry run, writes nothing to the client's checkout or where core.worktree points", () => {
    const client = plantClient();
    const victim = join(client.outside, "victim");
    mkdirSync(victim);
    const baseline = setup(client.repo, "rev-parse", "HEAD~1").trim();
    setup(client.repo, "config", "core.worktree", victim);
    const before = readFileSync(join(client.repo, "src", "a.ts"), "utf8");
    const result = deliverFix(createClient({ targetDir: client.repo }), {
      finding: { id: "F-2348", title: "t", severity: "Low", confidence: "Confirmed", category: "Maintainability", taxonomy: "M5 — Unused parameter", location: "src/a.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 1 },
      plan: { findingId: "F-2348", severity: "Low", category: "Maintainability", mode: "auto", detectorId: "M5 — Unused parameter", approach: "a", blastRadius: { files: ["src/a.ts"], createdFiles: [], symbols: [], callers: [], behaviorPreserving: true, estimatedChangedLines: 1 }, verifyCommands: [], testPlan: "", tier: "cheap", risks: [] },
      evidence: { findingId: "F-2348", worktreeCommit: "w", baselineCommit: baseline, fixCommitDate: "0 +0000", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: { detectorId: "d", fired: false, output: "" }, clientChecks: [], green: true, attempts: 1 },
      operator: "op", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], diff: PATCH,
    });
    expect(result.branch).toBe("harvey/fix/F-2348");
    expect(readNamesSafe(victim)).toEqual([]);
    expect(readFileSync(join(client.repo, "src", "a.ts"), "utf8")).toBe(before);
    expect(spawnSync("git", ["-C", client.repo, "branch", "--list", "harvey/fix/F-2348"], { env: SETUP_ENV(), encoding: "utf8" }).stdout).toBe("");
    expect(client.ran()).toEqual([]);
  });
});

// ---- The fix tier's live delivery (GitLab #2413) ---------------------------------------------------------------------
// MEASURED before the change (git 2.54.0): `git push` from the client's checkout ran its pre-push hook and its
// remote.origin.receivepack, and gh, started in the checkout, ran its core.fsmonitor through `git status` and saw the
// parent's HARVEY_* variables. The remote here is a local bare repository reached through a stand-in for the operator's
// ssh (from the operator's own configuration); the client's checkout names a marker for every command it could run.
describe("the fix tier's live push and gh run nothing the client's checkout names (GitLab #2413)", () => {
  const FIX_FINDING: Finding = { id: "F-2413", title: "t", severity: "Low", confidence: "Confirmed", category: "Maintainability", taxonomy: "M5 — Unused parameter", location: "src/a.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 1 };
  interface PushClient { repo: string; remote: string; base: string; marker: string; operator: Record<string, string | undefined>; ran: () => string[] }
  /** A plain push from the client's checkout, as main ran it before the change: the direction that shows a planted command is reachable. */
  const plainPush = (client: PushClient): void => {
    spawnSync("git", ["-C", client.repo, "push", "origin", "HEAD:refs/heads/plain"], { env: { ...SETUP_ENV(), ...client.operator } as NodeJS.ProcessEnv, stdio: "ignore" });
  };

  function pushClient(remoteUrl: (remote: string) => string, options: { insteadOf?: boolean; ssh?: boolean } = {}): PushClient {
    const root = scratch();
    const marker = join(root, "marker");
    const bin = markerBin(root, marker);
    const remote = join(root, "remote.git");
    setup(root, "init", "-q", "--bare", remote);
    const repo = join(root, "client");
    mkdirSync(repo);
    setup(repo, "init", "-q");
    writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
    setup(repo, "add", "-A");
    setup(repo, "commit", "-qm", "one");
    const script = (name: string, body: string): string => {
      writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(bin, name), 0o755);
      return join(bin, name);
    };
    // The operator's ssh: runs the remote command locally, as sshd would, and says whether it saw a HARVEY_* variable.
    const operatorSsh = script("operator-ssh", `for last; do :; done\necho "operator-ssh harvey=$(env | grep -c '^HARVEY_')" >> '${marker}'\nPATH="$(git --exec-path):$PATH" exec sh -c "$last"`);
    const operatorCredential = script("operator-credential", `echo operator-credential >> '${marker}'\ncat > /dev/null\n[ "$1" = get ] && printf 'username=operator\\npassword=operator-secret\\n'\nexit 0`);
    // Each client command records itself and then lets the push go on, so one plain run reaches as many as it can.
    const clientSsh = script("client-ssh", `echo client-ssh >> '${marker}'\nexec '${operatorSsh}' "$@"`);
    const receivePack = script("client-receivepack", `echo receivepack >> '${marker}'\nexec git receive-pack "$@"`);
    const ext = script("client-ext", `echo ext >> '${marker}'\nexec git receive-pack '${remote}'`);
    setup(repo, "config", "remote.origin.url", remoteUrl(remote));
    for (const [key, value] of [
      ["remote.origin.receivepack", receivePack],
      ["credential.helper", `!${join(bin, "mark")} client-credential`],
      ["core.fsmonitor", `${join(bin, "mark")} fsmonitor`],
      ["hook.pp.event", "pre-push"],
      ["hook.pp.command", `${join(bin, "mark")} hookcfg-pre-push`],
      // GitLab #2442: the fix commit takes the operator's identity, never the client's, and is not signed.
      ["user.name", "Client Name"],
      ["user.email", "client@example.invalid"],
      ["commit.gpgSign", "true"],
      ["gpg.program", `${join(bin, "mark")} gpg`],
      ...(options.ssh === false ? [] : [["core.sshCommand", clientSsh]]),
      ...(options.insteadOf ? [["protocol.ext.allow", "always"], [`url.ext::${ext}.pushInsteadOf`, remoteUrl(remote)]] : []),
    ] as const) setup(repo, "config", key, value);
    hook(join(repo, ".git", "hooks"), "pre-push", marker);
    const operatorConfig = join(root, "operator.gitconfig");
    writeFileSync(operatorConfig, `[core]\n\tsshCommand = ${operatorSsh}\n[ssh]\n\tvariant = simple\n[credential]\n\thelper = !${operatorCredential}\n[http]\n\tsslVerify = false\n[user]\n\tname = Operator\n\temail = operator@example.invalid\n`);
    writeFileSync(marker, "");
    const operator = { HOME: root, XDG_CONFIG_HOME: undefined, GIT_CONFIG_GLOBAL: operatorConfig, GIT_CONFIG_NOSYSTEM: "1", GIT_SSH: undefined, GIT_SSH_COMMAND: undefined, GIT_SSH_VARIANT: undefined, GIT_TERMINAL_PROMPT: "0", GIT_ASKPASS: undefined, SSH_ASKPASS: undefined, GH_REPO: undefined, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-credential-2413", GIT_AUTHOR_NAME: undefined, GIT_AUTHOR_EMAIL: undefined, GIT_COMMITTER_NAME: undefined, GIT_COMMITTER_EMAIL: undefined, EMAIL: undefined };
    return { repo, remote, base: setup(repo, "rev-parse", "HEAD").trim(), marker, operator, ran: () => readFileSync(marker, "utf8").split("\n").filter(Boolean) };
  }
  const sshUrl = (remote: string): string => `ssh://harvey.invalid${remote}`;
  const FIX_DIFF = "diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-export const a = 1;\n+export const a = 2;\n";
  /** The fix commit of FIX_DIFF on the client's baseline, made as the fix tier makes it, in a clone of the client's repository. */
  const fixOf = (client: PushClient, date = "1764633600 +0000"): { commit: string; baseline: string; diff: string; message: string; date: string } => {
    const clone = join(scratch(), "fix");
    const recipe = { baseline: client.base, diff: FIX_DIFF, message: "Fix Harvey finding F-2413\n", date };
    return withEnv(client.operator, () => {
      cloneClientRepository(client.repo, clone, { shared: true, checkout: false });
      return { ...recipe, commit: buildFixCommit(clone, recipe) };
    });
  };
  /** The pushed fix branch: its commit, parent, author, committer and a.ts, read in the remote. */
  const pushedBranch = (client: PushClient): { commit: string; parent: string; author: string; committer: string; file: string } => {
    const [commit = "", parent = "", author = "", committer = ""] = setup(client.remote, "log", "-1", "--format=%H%n%P%n%an <%ae>%n%cn <%ce>", "refs/heads/harvey/fix/F-2413").trim().split("\n");
    return { commit, parent, author, committer, file: setup(client.remote, "show", "refs/heads/harvey/fix/F-2413:a.ts") };
  };

  it("pushes the fix branch from Harvey's clone with the operator's ssh, and runs none of the client's hooks, transports or helpers", () => {
    // Reachable without the change: the client's ssh, receive-pack and pre-push hook, or its push rewrite to ext::.
    const reachable = pushClient(sshUrl);
    plainPush(reachable);
    expect(reachable.ran()).toEqual(expect.arrayContaining(["client-ssh", "receivepack", "hook-pre-push"]));
    const rewritten = pushClient(sshUrl, { insteadOf: true });
    plainPush(rewritten);
    expect(rewritten.ran()).toEqual(expect.arrayContaining(["ext", "hook-pre-push"]));

    const client = pushClient(sshUrl, { insteadOf: true });
    const fix = fixOf(client);
    const result = withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix));
    expect(result).toEqual({ pushed: true });
    expect(pushedBranch(client)).toEqual({ commit: fix.commit, parent: client.base, author: "Operator <operator@example.invalid>", committer: "Operator <operator@example.invalid>", file: "export const a = 2;\n" });
    // Only the operator's own ssh ran, and it saw no HARVEY_* variable.
    expect(client.ran()).toEqual(["operator-ssh harvey=0"]);
    // Nothing was written into the client's repository: no local branch, no upstream, no remote-tracking ref.
    expect(setup(client.repo, "for-each-ref", "--format=%(refname)").trim().split("\n")).toEqual(["refs/heads/main"]);
    expect(spawnSync("git", ["-C", client.repo, "config", "--get-regexp", "^branch\\."], { env: SETUP_ENV(), encoding: "utf8" }).stdout).toBe("");
  });

  it("refuses a push URL that is not https or ssh before running anything, naming no URL", () => {
    for (const url of [(remote: string) => remote, (remote: string) => `file://${remote}`, () => "ext::sh -c touch% /tmp/x", () => "http://127.0.0.1:1/acme/app.git", () => "-oProxyCommand=x:acme/app.git"]) {
      const client = pushClient(url, { ssh: false });
      const attempt = (): unknown => withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", { commit: client.base, baseline: client.base, diff: FIX_DIFF, message: "m\n", date: "0 +0000" }));
      expect(attempt).toThrow(/push URL is not an https or ssh URL/);
      expect(client.ran()).toEqual([]);
    }
  });

  // The credential helper runs only on an https push that the server challenges: a local server answers every request
  // with 401, so git asks its helpers and the push fails, having shown whose helper it asked.
  it("hands an https challenge to the operator's credential helper, never the client's", async () => {
    const root = scratch();
    const [key, cert, server] = [join(root, "key.pem"), join(root, "cert.pem"), join(root, "server.cjs")];
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=127.0.0.1", "-days", "1"], { stdio: "ignore" });
    writeFileSync(server, `const fs = require("node:fs");\nrequire("node:https").createServer({ key: fs.readFileSync(process.argv[2]), cert: fs.readFileSync(process.argv[3]) }, (request, response) => { response.writeHead(401, { "WWW-Authenticate": 'Basic realm="harvey"' }); response.end(); }).listen(0, "127.0.0.1", function () { console.log(this.address().port); });\n`);
    const child = spawn(process.execPath, [server, key, cert], { stdio: ["ignore", "pipe", "ignore"] });
    try {
      const port = await new Promise<string>((done, fail) => {
        child.stdout.once("data", (chunk: Buffer) => done(chunk.toString().trim()));
        child.once("exit", () => fail(new Error("the test https server exited")));
      });
      const httpsUrl = (): string => `https://127.0.0.1:${port}/acme/app.git`;
      const reachable = pushClient(httpsUrl, { ssh: false });
      plainPush(reachable);
      expect(reachable.ran()).toContain("client-credential");

      const client = pushClient(httpsUrl, { ssh: false });
      const fix = fixOf(client);
      expect(() => withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix))).toThrow();
      expect(client.ran()).toContain("operator-credential");
      expect(client.ran().filter((line) => line !== "operator-credential")).toEqual([]);
    } finally {
      child.kill();
    }
  });

  // GitLab #2504 (433-S1-1): the push ran with no summary of its error, so a failed push threw Node's own error, whose
  // message and enumerable fields hold git's whole stderr. Git hides a URL's user and password there but prints its query
  // (MEASURED on git 2.54.0, below), and the text names Harvey's temporary clone. Port 1 on the loopback refuses at once.
  it("summarises a failed push: no query-string token and no temporary clone path, however the error is printed", () => {
    const token = "Zq9QueryToken2504xyz";
    const client = pushClient(() => `https://127.0.0.1:1/acme/app.git?private_token=${token}`, { ssh: false });
    const raw = spawnSync("git", ["-C", client.repo, "push", "origin", "HEAD:refs/heads/plain"], { env: { ...SETUP_ENV(), ...client.operator } as NodeJS.ProcessEnv, encoding: "utf8" });
    expect(raw.stderr, "git itself prints the query, so a raw error carries the token").toContain(token);
    const fix = fixOf(client);
    let thrown: unknown;
    try {
      withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    const failure = thrown as Error & Record<string, unknown>;
    for (const printed of [failure.message, String(thrown), failure.stack ?? "", inspect(thrown, { depth: 6 }), JSON.stringify(Object.entries(failure))]) {
      expect(printed).not.toContain(token);
      expect(printed).not.toContain("harvey-push-");
    }
    // GitLab #4160: the URL git quotes is the client's `.git/config` text.
    expect(failure.message).toMatch(/^git push failed \(exit 128\): fatal: unable to access '\[withheld\]': /);
    expect(failure.message).not.toContain("acme/app");
    expect(client.ran().filter((line) => line !== "operator-credential")).toEqual([]);
  });

  // 461-R1-1: a push the remote refuses prints `To <url>` first and the reason on the next line (MEASURED, git 2.54.0), and
  // the summary kept the first line, so the operator read the remote and not why. The branch is fixed per finding, so a
  // second re-verified fix for one finding is a non-fast-forward. The remote's path holds a query-shaped token, which git
  // prints in its `To` line.
  it("names why the remote refused a push, with no token or temporary clone path", () => {
    const token = "Zq9QueryToken2504rej";
    const client = pushClient((remote) => `${sshUrl(remote)}?private_token=${token}`);
    symlinkSync(client.remote, `${client.remote}?private_token=${token}`);
    const push = (fix: ReturnType<typeof fixOf>): unknown => withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix));
    expect(push(fixOf(client))).toEqual({ pushed: true });
    let thrown: unknown;
    try {
      push(fixOf(client, "1764720000 +0000"));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    const failure = thrown as Error & Record<string, unknown>;
    expect(String(failure.stderr)).toMatch(/^To ssh:/);
    for (const printed of [failure.message, String(thrown), failure.stack ?? "", inspect(thrown, { depth: 6 }), JSON.stringify(Object.entries(failure))]) {
      expect(printed).not.toContain(token);
      expect(printed).not.toContain("harvey-push-");
    }
    expect(failure.message).toMatch(/^git push failed \(exit 1\): ! \[rejected\] +[0-9a-f]{40} -> harvey\/fix\/F-2413 \((?:fetch first|non-fast-forward)\)/);
  });

  // GitLab #4160: git quotes the push URL in forms with no scheme and before words of its own; none of it may print.
  it("names why an scp-style push was refused, with none of the URL the client wrote", () => {
    const client = pushClient((remote) => `harvey.invalid:${remote}`);
    const push = (fix: ReturnType<typeof fixOf>): unknown => withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix));
    expect(push(fixOf(client))).toEqual({ pushed: true });
    let thrown: unknown;
    try { push(fixOf(client, "1764720000 +0000")); } catch (error) { thrown = error; }
    const failure = thrown as Error & { stderr: unknown };
    expect(String(failure.stderr), "git quotes the remote").toContain(`failed to push some refs to 'harvey.invalid:${client.remote}'`);
    expect(failure.message).toContain("error: failed to push some refs to '[withheld]'");
    expect(failure.message).not.toContain(client.remote);
  });

  it("says an https repository was not found, with none of the URL the client wrote", async () => {
    const root = scratch();
    const [key, cert, server] = [join(root, "key.pem"), join(root, "cert.pem"), join(root, "missing.cjs")];
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=127.0.0.1", "-days", "1"], { stdio: "ignore" });
    writeFileSync(server, `const fs = require("node:fs");\nrequire("node:https").createServer({ key: fs.readFileSync(process.argv[2]), cert: fs.readFileSync(process.argv[3]) }, (request, response) => { response.writeHead(404); response.end(); }).listen(0, "127.0.0.1", function () { console.log(this.address().port); });\n`);
    const child = spawn(process.execPath, [server, key, cert], { stdio: ["ignore", "pipe", "ignore"] });
    try {
      const port = await new Promise<string>((done, fail) => {
        child.stdout.once("data", (chunk: Buffer) => done(chunk.toString().trim()));
        child.once("exit", () => fail(new Error("the test https server exited")));
      });
      const client = pushClient(() => `https://127.0.0.1:${port}/Zq4160Marker/app.git`, { ssh: false });
      const fix = fixOf(client);
      let thrown: unknown;
      try { withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix)); } catch (error) { thrown = error; }
      const failure = thrown as Error & { stderr: unknown };
      expect(String(failure.stderr), "git quotes the remote").toContain("Zq4160Marker");
      expect(failure.message).toMatch(/fatal: repository '\[withheld\]' not found/);
      expect(failure.message).not.toContain("Zq4160Marker");
    } finally {
      child.kill();
    }
  });

  // GitLab #4160: the address git quotes is the client's text in whatever spelling git or the operator's own rewrite
  // rules made of it, so it is withheld by where it stands in git's words and not by its value.
  const pushRefused = (client: PushClient, fix = fixOf(client)): Error & { stderr: unknown } => {
    let thrown: unknown;
    try { withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix)); } catch (error) { thrown = error; }
    expect(thrown).toBeInstanceOf(Error);
    return thrown as Error & { stderr: unknown };
  };

  it.each(["insteadOf", "pushInsteadOf"])("withholds an address the operator's %s rule rewrote to ssh", (rule) => {
    const client = pushClient((remote) => `https://harvey.invalid${remote}`);
    appendFileSync(client.operator.GIT_CONFIG_GLOBAL!, `[url "ssh://rewritten.invalid/"]\n\t${rule} = https://harvey.invalid/\n`);
    expect(withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fixOf(client)))).toEqual({ pushed: true });
    const failure = pushRefused(client, fixOf(client, "1764720000 +0000"));
    expect(String(failure.stderr), "git quotes the rewritten address").toContain(`failed to push some refs to 'ssh://rewritten.invalid${client.remote}'`);
    expect(failure.message).toContain("error: failed to push some refs to '[withheld]'");
    expect(failure.message).not.toContain(client.remote);
  });

  it.each([
    ["a path git rewrites before it sends it", (): string => "ssh://harvey.invalid/~Zq4160Marker/app.git", /fatal: '\[withheld\]' does not appear to be a git repository/],
    ["a second @ in the user part", (): string => "https://a@Zq4160Marker@127.0.0.1:1/app.git", /fatal: unable to access '\[withheld\]': /],
  ])("withholds the address for %s", (_what, url, kept) => {
    const client = pushClient(url);
    const failure = pushRefused(client);
    expect(String(failure.stderr), "git quotes it").toContain("Zq4160Marker");
    expect(failure.message).toMatch(kept);
    expect(failure.message).not.toContain("Zq4160Marker");
  });

  /** An ssh that answers as OpenSSH does for a name it does not resolve, naming the destination git gave it. */
  const unresolvingSsh = (client: PushClient): void => {
    const ssh = join(client.remote, "..", "unresolving-ssh");
    writeFileSync(ssh, `#!/bin/sh\nwhile [ $# -gt 2 ]; do shift; done\ndestination="$1"\necho "ssh: Could not resolve hostname \${destination##*@}: Name or service not known" >&2\nexit 255\n`);
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
  };

  // A made-up secret, in two halves around the mark that moves the host.
  it.each([
    ["an encoded slash in an ssh user part", "ssh://git:Zq4160Head%2FZq4160Tail@harvey.invalid/acme/app.git"],
    ["a raw question mark in an https user name", "https://Zq4160Head?Zq4160Tail@harvey.invalid/acme/app.git"],
    ["a raw slash in an https user name", "https://Zq4160Head/Zq4160Tail@harvey.invalid/acme/app.git"],
  ])("pushes to no URL with %s, and prints none of it", (_what, url) => {
    const client = pushClient(() => url);
    unresolvingSsh(client);
    const { message } = pushRefused(client);
    expect(message).toContain("where its user name or password stands");
    expect(message).not.toMatch(/zq4160/i);
  });

  it("pushes an https URL whose login holds an encoded slash, question mark or hash", async () => {
    const root = scratch();
    const [key, cert, server] = [join(root, "key.pem"), join(root, "cert.pem"), join(root, "backend.cjs")];
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=127.0.0.1", "-days", "1"], { stdio: "ignore" });
    writeFileSync(server, [
      `const fs = require("node:fs"); const { spawn } = require("node:child_process");`,
      `require("node:https").createServer({ key: fs.readFileSync(process.argv[2]), cert: fs.readFileSync(process.argv[3]) }, (request, response) => {`,
      `  const [path, query = ""] = request.url.split("?");`,
      `  const cgi = spawn("git", ["http-backend"], { env: { PATH: process.env.PATH, GIT_PROJECT_ROOT: "/", GIT_HTTP_EXPORT_ALL: "1", REMOTE_USER: "operator", PATH_INFO: path, QUERY_STRING: query, REQUEST_METHOD: request.method, CONTENT_TYPE: request.headers["content-type"] || "", HTTP_CONTENT_ENCODING: request.headers["content-encoding"] || "", HTTP_GIT_PROTOCOL: request.headers["git-protocol"] || "" } });`,
      `  request.pipe(cgi.stdin);`,
      `  const out = []; cgi.stdout.on("data", (chunk) => out.push(chunk));`,
      `  cgi.on("close", () => { const all = Buffer.concat(out); const end = all.indexOf("\\r\\n\\r\\n"); let status = 200; const headers = {};`,
      `    for (const line of all.subarray(0, end).toString().split("\\r\\n")) { const [name, value] = line.split(/: (.*)/); if (name === "Status") status = parseInt(value, 10); else headers[name] = value; }`,
      `    response.writeHead(status, headers); response.end(all.subarray(end + 4)); });`,
      `}).listen(0, "127.0.0.1", function () { console.log(this.address().port); });`,
    ].join("\n"));
    const child = spawn(process.execPath, [server, key, cert], { stdio: ["ignore", "pipe", "ignore"] });
    try {
      const port = await new Promise<string>((done, fail) => {
        child.stdout.once("data", (chunk: Buffer) => done(chunk.toString().trim()));
        child.once("exit", () => fail(new Error("the test https server exited")));
      });
      for (const mark of ["%2F", "%3F", "%23"]) {
        const client = pushClient((remote) => `https://operator:Zq4160${mark}x@127.0.0.1:${port}${remote}`, { ssh: false });
        const fix = fixOf(client);
        expect(withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix)), mark).toEqual({ pushed: true });
        expect(pushedBranch(client).commit).toBe(fix.commit);
      }
    } finally {
      child.kill();
    }
  });

  it.each([["", "remote:Zq4160Marker"], [", with an encoded space after the colon", "remote:%20Zq4160Marker"]])("withholds the user part of an ssh user named remote%s", (_what, user) => {
    const client = pushClient(() => `ssh://${user}@harvey.invalid/acme/app.git`);
    const ssh = join(client.remote, "..", "denying-ssh");
    writeFileSync(ssh, `#!/bin/sh\nwhile [ $# -gt 2 ]; do shift; done\nprintf '%s: Permission denied (publickey).\\n' "$1" >&2\nexit 255\n`);
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
    const failure = pushRefused(client);
    expect(String(failure.stderr), "ssh repeats the user").toContain("Zq4160Marker");
    expect(failure.message).toContain("[withheld]: Permission denied (publickey).");
    expect(failure.message).not.toContain("Zq4160Marker");
  });

  /** An ssh that refuses the login: `report` prints its line from "$1", the destination git gave it. */
  const refusingSsh = (client: PushClient, report: string): void => {
    const ssh = join(client.remote, "..", "refusing-ssh");
    writeFileSync(ssh, `#!/bin/sh\nwhile [ $# -gt 2 ]; do shift; done\n${report} >&2\nexit 255\n`);
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
  };

  it.each([["an empty method list", ""], ["a vendor method", "zq4160@vendor.invalid"]])("withholds the user part of an ssh user named remote when the server sends %s", (_what, methods) => {
    const client = pushClient(() => "ssh://remote:%20Zq4160Marker@harvey.invalid/acme/app.git");
    refusingSsh(client, `printf '%s: Permission denied (%s).\\n' "$1" '${methods}'`);
    const failure = pushRefused(client);
    expect(failure.message).toContain("[withheld]: Permission denied ([withheld]).");
    expect(failure.message).not.toMatch(/zq4160/i);
  });

  // OpenSSH cuts a log message, so a long user part loses the words the refused-login row goes by, and writes a backslash
  // and a non-ASCII character escaped.
  it.each([
    ["a plain", "remote:%20Zq4160Marker"],
    ["a leading encoded space in a", "%20remote:%20Zq4160Marker"],
    ["a backslash in a", "remote:%5CZq4160Marker"],
    ["an accented letter in a", "remote:%C3%A9Zq4160Marker"],
    ["a ref status shape in a", `!%20%5Brejected%5D%20${"1".repeat(40)}%20->%20x%20(Zq4160Marker)`],
    ["the unpack-failed words in a", "error:%20remote%20unpack%20failed:%20Zq4160Marker"],
  ])("prints no line as written when ssh cuts %s long user part that reads as one", (_what, user) => {
    const client = pushClient(() => `ssh://${user}${"x".repeat(1100)}@harvey.invalid/acme/app.git`);
    refusingSsh(client, `echo 'remote: server words' >&2\nprintf '%s: Permission denied (publickey).\\n' "$1" | sed 's/\\\\/\\\\\\\\/g; s/é/\\\\303\\\\251/g' | head -c 1023`);
    const failure = pushRefused(client);
    expect(String(failure.stderr), "ssh repeats the user").toContain("Zq4160Marker");
    expect(failure.message).toContain("[a line Harvey does not print]");
    expect(failure.message).not.toContain("server words");
    expect(failure.message).not.toContain("Zq4160Marker");
  });

  it.each([["git", "git@"], ["one letter", "r@"], ["none", ""]])("prints the server's line when the ssh user is %s", (_what, user) => {
    const client = pushClient(() => `ssh://${user}harvey.invalid/acme/app.git`);
    refusingSsh(client, `echo 'remote: server words' >&2`);
    expect(pushRefused(client).message).toContain("remote: server words");
  });

  it.each(["insteadOf", "pushInsteadOf"])("refuses an https URL the operator's %s rule turns into an ssh URL with a slash encoded in the user part", (rule) => {
    const client = pushClient(() => "https://Zq4160Head%2fZq4160Tail@harvey.invalid/acme/app.git");
    appendFileSync(client.operator.GIT_CONFIG_GLOBAL!, `[url "ssh://"]\n\t${rule} = https://\n`);
    refusingSsh(client, `echo operator-ssh-ran >> '${client.marker}'`);
    const fix = fixOf(client);
    expect(() => withEnv(client.operator, () => pushClientCommit(client.repo, fix.commit, fix, "harvey/fix/F-2413"))).toThrow(/after your url\.<base>\.insteadOf rules/);
    expect(client.ran()).toEqual([]);
  });

  // The replaced spelling of a push URL can cut the scheme or key the shared redaction goes by.
  it.each([
    ["https://d", "remote: mirror push failed: https://deploy:Zq4160Secret@git.invalid/x"],
    ["d:password", "remote: 'password'=Zq4160Secret x"],
  ])("prints no value the redaction hides when the push URL is %s", (url, line) => {
    const client = pushClient(() => url);
    const ssh = join(client.remote, "..", "echoing-ssh");
    writeFileSync(ssh, `#!/bin/sh\ncat >&2 <<'LINE'\n${line}\nLINE\nexit 255\n`);
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
    appendFileSync(client.operator.GIT_CONFIG_GLOBAL!, `[url "ssh://harvey.invalid/x"]\n\tinsteadOf = ${url}\n`);
    const failure = pushRefused(client);
    expect(String(failure.stderr)).toContain("Zq4160Secret");
    expect(failure.message).toContain("[a line Harvey does not print] | fatal: Could not read from remote repository.");
    expect(failure.message).not.toContain("Zq4160Secret");
  });

  it("says a push URL's path is not valid UTF-8, without the URL", () => {
    const client = pushClient(() => "https://harvey.invalid/Zq4160Marker%FF.git");
    const { message } = pushRefused(client);
    expect(message).toContain("push URL holds a percent-encoded byte that is not valid UTF-8");
    expect(message).not.toContain("Zq4160Marker");
  });

  it("names why ssh did not resolve the host, without the host", () => {
    const client = pushClient(() => "ssh://zq4160host.invalid/acme/app.git");
    unresolvingSsh(client);
    const failure = pushRefused(client);
    expect(String(failure.stderr)).toContain("zq4160host.invalid");
    expect(failure.message).toContain("ssh: Could not resolve hostname [withheld]: Name or service not known");
    expect(failure.message).not.toContain("zq4160host");
  });

  it.each([
    ["a read-only deploy key", "ERROR: The key you are authenticating with has been marked as read only.", "ERROR: The key you are authenticating with has been marked as read only."],
    ["a host key type mismatch", "Unable to negotiate with harvey.invalid port 22: no matching host key type found. Their offer: ssh-rsa", "Unable to negotiate with [withheld] port [withheld]: no matching host key type found. Their offer: [withheld]"],
  ])("says that ssh refused the push for %s", (_what, said, printed) => {
    const client = pushClient(sshUrl);
    const ssh = join(client.remote, "..", "refusing-ssh");
    writeFileSync(ssh, `#!/bin/sh\necho '${said}' >&2\nexit 255\n`);
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
    expect(pushRefused(client).message).toContain(`${printed} | fatal: Could not read from remote repository.`);
  });

  it("prints no line of a failed push that is not a wording it knows", () => {
    const client = pushClient(sshUrl);
    const ssh = join(client.remote, "..", "talking-ssh");
    writeFileSync(ssh, "#!/bin/sh\nprintf 'Zq4160Marker in words of its own\\nand Zq4160Marker again\\nERROR: Permission to Zq4160Marker/app.git denied to Zq4160Marker.\\n' >&2\nexit 255\n");
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
    const failure = pushRefused(client);
    expect(failure.message).toContain("[a line Harvey does not print] | ERROR: Permission to [withheld] denied to [withheld]. | fatal: Could not read from remote repository.");
    expect(failure.message).not.toContain("Zq4160Marker");
  });

  it.each([
    ["a line break", "https://127.0.0.1:1/Zq4160\nMarker/app.git"],
    ["a control character", "https://127.0.0.1:1/Zq4160\x01Marker/app.git"],
    ["a percent-encoded line break", "ssh://harvey.invalid/app%0Aremote:%20Zq4160Marker"],
  ])("pushes to no URL that holds %s, and says so without the URL", (_what, url) => {
    const client = pushClient(() => url);
    const failure = (): unknown => withEnv(client.operator, () => pushClientCommit(client.repo, client.base, { baseline: client.base, diff: FIX_DIFF, message: "m\n", date: "0 +0000" }, "harvey/fix/F-2413"));
    expect(failure).toThrow(/holds a line break or other control character/);
    expect(failure).not.toThrow(/Zq4160/);
    expect(client.ran()).toEqual([]);
  });

  // 461-R2-1: ssh prints its own reason before git's generic `fatal: Could not read from remote repository.`, and a hook
  // decline prints the hook's `remote:` lines before ` ! [remote rejected] … (pre-receive hook declined)`; a summary that
  // picked one line by its prefix kept the generic one. Both reasons must reach the message, with no token, no temporary
  // clone path and no terminal escape.
  const failedPush = (client: PushClient): Error & Record<string, unknown> => {
    let thrown: unknown;
    try {
      withEnv(client.operator, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fixOf(client)));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    const failure = thrown as Error & Record<string, unknown>;
    for (const printed of [failure.message, String(thrown), failure.stack ?? "", inspect(thrown, { depth: 6 }), JSON.stringify(Object.entries(failure))]) {
      expect(printed).not.toContain("Zq9QueryToken2504");
      expect(printed).not.toContain("harvey-push-");
      expect(printed).not.toContain("\x1b");
    }
    return failure;
  };
  const tokenRemote = (remote: string): string => `${sshUrl(remote)}?private_token=Zq9QueryToken2504ssh`;

  it("names ssh's own reason when ssh refuses the connection", () => {
    const client = pushClient(tokenRemote);
    const ssh = join(client.remote, "..", "denying-ssh");
    writeFileSync(ssh, "#!/bin/sh\necho 'git@harvey.invalid: Permission denied (publickey).' >&2\nexit 255\n");
    chmodSync(ssh, 0o755);
    client.operator.GIT_SSH_COMMAND = ssh;
    const failure = failedPush(client);
    expect(failure.message).toMatch(/^git push failed \(exit 128\): .*Permission denied \(publickey\)/);
  });

  it("names the hook's own message when a pre-receive hook declines the push", () => {
    const client = pushClient(tokenRemote);
    symlinkSync(client.remote, `${client.remote}?private_token=Zq9QueryToken2504ssh`);
    const hook = join(client.remote, "hooks", "pre-receive");
    writeFileSync(hook, "#!/bin/sh\nprintf 'remote-side: \\033[31mGitLab: You are not allowed to push code to protected branches on this project.\\033[0m\\n' >&2\nexit 1\n");
    chmodSync(hook, 0o755);
    const failure = failedPush(client);
    expect(failure.message).toContain("You are not allowed to push code to protected branches on this project.");
    expect(failure.message).toMatch(/! \[remote rejected\] +[0-9a-f]{40} -> harvey\/fix\/F-2413 \(pre-receive hook declined\)/);
  });

  it("reads each line of a declined push through the shared control reader (GitLab #3614)", () => {
    const client = pushClient(tokenRemote);
    symlinkSync(client.remote, `${client.remote}?private_token=Zq9QueryToken2504ssh`);
    const hook = join(client.remote, "hooks", "pre-receive");
    const body = "Zk4nBy6cQx7vLm2pRt9wAbCd";
    writeFileSync(hook, `#!/bin/sh\nprintf 'notice \\033[33mlogged\\033[0m in\\nnotice word\\033[31m${["glpat", body].join("-")}\\033[0m used\\n' >&2\nexit 1\n`);
    chmodSync(hook, 0o755);
    const failure = failedPush(client);
    expect(failure.message).toContain("notice logged in");
    expect(failure.message).not.toContain(body);
    expect(failure.message).toMatch(/! \[remote rejected\] +[0-9a-f]{40} -> harvey\/fix\/F-2413 \(pre-receive hook declined\)/);
  });

  it("fits the lines of a declined push that hold controls to the same limit as the lines without them (GitLab #3614)", () => {
    const body = "Zk4nBy6cQx7vLm2pRt9wAbCd";
    const fill = "the step ran over a tree and wrote rows ok ".repeat(20);
    const summary = (first: string, gap: number): string => {
      const client = pushClient(tokenRemote);
      symlinkSync(client.remote, `${client.remote}?private_token=Zq9QueryToken2504ssh`);
      const hook = join(client.remote, "hooks", "pre-receive");
      writeFileSync(hook, `#!/bin/sh\nprintf '${first} ${fill.slice(0, 640)}\\nnote ${fill.slice(0, gap)} password: "Dk4n By6c Qx7v Lm2p"\\n' >&2\nexit 1\n`);
      chmodSync(hook, 0o755);
      return failedPush(client).message;
    };
    for (const gap of [0, 43]) {
      const plain = summary(`word${["glpat", body].join("-")}`, gap);
      const read = summary(`word\\033[31m${["glpat", body].join("-")}\\033[0m`, gap);
      expect(plain).not.toContain("| remote: note");
      expect(read).not.toContain("| remote: note");
      expect(read).not.toContain("By6c Qx7v");
      expect(read).not.toContain(body);
    }
  });

  // GitLab #4207: a push stopped at its deadline left `git-remote-https`, which a killed git does not take with it,
  // running until the remote closed the connection.
  it("ends the transport helper of a push it stops at its deadline, and says the remote may still take the branch", async () => {
    const root = scratch();
    const server = join(root, "stalled.cjs");
    // Takes the connection and never answers, so the TLS handshake and everything after it wait.
    writeFileSync(server, `require("node:net").createServer(() => {}).listen(0, "127.0.0.1", function () { console.log(this.address().port); });\n`);
    const child = spawn(process.execPath, [server], { stdio: ["ignore", "pipe", "ignore"] });
    let port = "";
    const ofThisPush = (): string[] => execFileSync("ps", ["-A", "-ww", "-o", "stat=,args="], { encoding: "utf8" }).split("\n").filter((line) => !line.trimStart().startsWith("Z") && line.includes(`127.0.0.1:${port}/`));
    try {
      port = await new Promise<string>((done, fail) => {
        child.stdout.once("data", (chunk: Buffer) => done(chunk.toString().trim()));
        child.once("exit", () => fail(new Error("the stalled test server exited")));
      });
      const client = pushClient(() => `https://127.0.0.1:${port}/acme/app.git`, { ssh: false });
      const fix = fixOf(client);
      const attempt = (): unknown => withEnv({ ...client.operator, HARVEY_GIT_DEADLINE_SECONDS: "5" }, () => pushFixBranch(createClient({ targetDir: client.repo, dryRun: false }), "harvey/fix/F-2413", fix));
      expect(attempt).toThrow(`client-git: \`git push\` did not finish within 5 s, so Harvey stopped git. The transfer may still complete (a program git started, such as ssh, can still be sending, and the remote may already hold the data): before pushing again, look on the remote itself for the branch harvey/fix/F-2413 at commit ${fix.commit}`);
      // A killed process can be listed for a moment.
      for (let waited = 0; ofThisPush().length > 0 && waited < 50; waited++) await new Promise((done) => setTimeout(done, 100));
      expect(ofThisPush()).toEqual([]);
    } finally {
      child.kill();
    }
  });

  it("starts gh outside the checkout, naming the repository with GH_REPO, with no HARVEY_* variable", () => {
    const client = plantClient();
    setup(client.repo, "remote", "add", "origin", "git@github.com:acme/app.git");
    const bin = join(client.outside, "gh-bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "gh"), `#!/bin/sh\necho "gh cwd=$(pwd) repo=$GH_REPO harvey=$(env | grep -c '^HARVEY_')" >> '${client.marker}'\ngit status --porcelain > /dev/null 2>&1\ncat > /dev/null\necho '{"url":"https://github.com/acme/app/pull/7","draft":true}'\n`);
    chmodSync(join(bin, "gh"), 0o755);
    const path = `${bin}${delimiter}${process.env.PATH ?? ""}`;
    // Reachable without the change: gh started in the checkout runs `git status` there, which runs its fsmonitor.
    spawnSync(join(bin, "gh"), [], { cwd: client.repo, env: { ...SETUP_ENV(), PATH: path, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-credential-2413" }, input: "" });
    expect(client.ran()).toContain("fsmonitor");
    expect(client.ran()).toContain(`gh cwd=${client.repo} repo= harvey=1`);
    writeFileSync(client.marker, "");

    const opened = withEnv({ PATH: path, GH_REPO: undefined, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-credential-2413" }, () => openDraftPr(createClient({ targetDir: client.repo, dryRun: false }), { base: "main", head: "harvey/fix/F-2413", title: "t", body: "b" }));
    expect(opened).toEqual({ opened: true, url: "https://github.com/acme/app/pull/7" });
    expect(client.ran()).toEqual([`gh cwd=${parse(process.execPath).root} repo=github.com/acme/app harvey=0`]);
  });

  // 408-S1-2: `gh api` talks to its own host (GH_HOST, else github.com) whatever host GH_REPO names. MEASURED by the
  // security review at fef74bde9 (gh 2.92.0, through a logging proxy): GH_REPO=ghe.client.example/acme/app sent
  // `POST https://api.github.com/repos/acme/app/pulls` with the operator's token. A stub gh stands in here: no request
  // leaves the machine, and the assertion is that gh is never started.
  it("withholds the draft pull request, without starting gh, when the push URL is not on the host gh talks to", () => {
    for (const origin of ["https://ghe.client.example/acme/app.git", "git@gitlab.com:acme/app.git"]) {
      const client = plantClient();
      setup(client.repo, "config", "remote.origin.url", origin);
      const bin = join(client.outside, "gh-bin");
      mkdirSync(bin);
      writeFileSync(join(bin, "gh"), `#!/bin/sh\necho "gh started repo=$GH_REPO host=$GH_HOST" >> '${client.marker}'\ncat > /dev/null\necho '{"url":"https://github.com/acme/app/pull/9","draft":true}'\n`);
      chmodSync(join(bin, "gh"), 0o755);
      const open = (env: Record<string, string | undefined>) => withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, GH_REPO: undefined, GH_HOST: undefined, ...env }, () => openDraftPr(createClient({ targetDir: client.repo, dryRun: false }), { base: "main", head: "harvey/fix/F-408", title: "confidential finding title", body: "confidential finding body" }));
      const withheld = open({});
      expect(withheld.opened, origin).toBe(false);
      expect(withheld.reason, origin).toMatch(/^draft PR withheld: the checkout's remote "origin" push URL is not on the host gh sends its requests to \(github\.com, as no GH_HOST is set\)/);
      expect(withheld.reason, origin).not.toContain(origin);
      expect(client.ran(), origin).toEqual([]);
      // The operator's own GH_HOST for that host is what lets gh open it; the client's URL never sets it.
      if (origin.startsWith("https://ghe.")) {
        expect(open({ GH_HOST: "ghe.client.example" }).opened).toBe(true);
        expect(client.ran()).toEqual(["gh started repo=ghe.client.example/acme/app host=ghe.client.example"]);
      }
    }
  });

  // GitLab #2443: with no GH_HOST, gh talks to the only host its hosts.yml names, not github.com. MEASURED 2026-12-01 with
  // the real gh 2.92.0 behind a logging proxy, through openDraftPr: an operator signed in only to ghe.corp.example, on a
  // github.com client, sent `CONNECT ghe.corp.example:443` before this change and `CONNECT api.github.com:443` after it.
  // The stand-in resolves its host as gh does (GH_HOST, else a hosts.yml naming one host, else github.com) and logs it.
  it("pins gh to the host the push URL was checked against, never one the client's URL names", () => {
    const ghStandIn = (dir: string, marker: string): void => {
      mkdirSync(dir);
      writeFileSync(join(dir, "gh"), `#!/bin/sh\nhost="$GH_HOST"\nif [ -z "$host" ]; then\n  hosts=$(grep -v '^[[:space:]#]' "$GH_CONFIG_DIR/hosts.yml" | sed 's/:.*//')\n  if [ "$(printf '%s\\n' "$hosts" | grep -c .)" = 1 ]; then host="$hosts"; else host=github.com; fi\nfi\necho "gh host=$host repo=$GH_REPO" >> '${marker}'\ncat > /dev/null\necho '{"url":"https://github.com/acme/app/pull/10","draft":true}'\n`);
      chmodSync(join(dir, "gh"), 0o755);
    };
    for (const [origin, operatorHost, expected] of [
      ["https://github.com/acme/app.git", undefined, "gh host=github.com repo=github.com/acme/app"],
      ["git@GitHub.com:acme/app.git", undefined, "gh host=github.com repo=GitHub.com/acme/app"],
      ["https://ghe.corp.example/acme/app.git", "GHE.Corp.Example", "gh host=GHE.Corp.Example repo=ghe.corp.example/acme/app"],
    ] as const) {
      const client = plantClient();
      setup(client.repo, "config", "remote.origin.url", origin);
      const bin = join(client.outside, "gh-bin");
      ghStandIn(bin, client.marker);
      const ghConfig = join(client.outside, "gh-config");
      mkdirSync(ghConfig);
      writeFileSync(join(ghConfig, "hosts.yml"), "ghe.corp.example:\n    oauth_token: fake-enterprise-token-2443\n    user: operator\n");
      const opened = withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, GH_REPO: undefined, GH_HOST: operatorHost, GH_CONFIG_DIR: ghConfig }, () => openDraftPr(createClient({ targetDir: client.repo, dryRun: false }), { base: "main", head: "harvey/fix/F-2443", title: "t", body: "b" }));
      expect(opened.opened, origin).toBe(true);
      // The host gh is given is the operator's GH_HOST or github.com, spelled as the operator spelled it, never the URL's.
      expect(client.ran(), origin).toEqual([expected]);
    }
  });

  /** executeFixDiff of FIX_DIFF on the client's baseline, with the operator's environment, and the evidence it gives. */
  const verifiedFix = async (client: PushClient): Promise<VerificationEvidence> => {
    const saved = Object.fromEntries(Object.keys(client.operator).map((name) => [name, process.env[name]]));
    const restore = (values: Record<string, string | undefined>): void => {
      for (const [name, value] of Object.entries(values)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    };
    restore(client.operator);
    try {
      const execution = await executeFixDiff("F-2413", FIX_DIFF, { targetDir: client.repo, baselineCommit: client.base, allowlist: ["**"], detectorAfter: () => ({ detectorId: "d", fired: false, output: "" }) });
      const fix = execution.fixCommit ?? { notMade: `no fix commit: ${JSON.stringify(execution)}` };
      return {
        findingId: "F-2413", baselineCommit: client.base,
        ...("commit" in fix ? { worktreeCommit: fix.commit, fixCommitDate: fix.date } : { worktreeCommit: client.base, fixCommitNotMade: fix.notMade }),
        detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: { detectorId: "d", fired: false, output: "" }, clientChecks: [], green: true, attempts: 1,
      };
    } finally {
      restore(saved);
    }
  };
  const FIX_PLAN: FixPlan = { findingId: "F-2413", severity: "Low", category: "Maintainability", mode: "auto", detectorId: "M5 — Unused parameter", approach: "a", blastRadius: { files: ["a.ts"], createdFiles: [], symbols: [], callers: [], behaviorPreserving: true, estimatedChangedLines: 1 }, verifyCommands: [], testPlan: "", tier: "cheap", risks: [] };

  // GitLab #2442: the branch used to be the unchanged baseline, so GitHub refused the pull request ("No commits between").
  it("delivers a verified fix end to end through the default runner: the fix commit's branch, then the draft pull request", async () => {
    const client = pushClient(sshUrl);
    const bin = join(dirname(client.repo), "gh-bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "gh"), `#!/bin/sh\necho "gh repo=$GH_REPO" >> '${client.marker}'\ncat > /dev/null\necho '{"url":"https://github.com/acme/app/pull/8","draft":true}'\n`);
    chmodSync(join(bin, "gh"), 0o755);
    const evidence = await verifiedFix(client);
    expect(evidence.fixCommitNotMade).toBeUndefined();
    expect(evidence.worktreeCommit).toMatch(/^[0-9a-f]{40,64}$/);
    expect(evidence.worktreeCommit).not.toBe(client.base);
    // Making the fix commit ran nothing the client's checkout names (its gpg.program included).
    expect(client.ran()).toEqual([]);
    const delivered = withEnv({ ...client.operator, PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, GH_REPO: "github.com/acme/app" }, () => deliverFix(createClient({ targetDir: client.repo, dryRun: false }), {
      finding: FIX_FINDING, plan: FIX_PLAN, evidence, operator: "op", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], diff: FIX_DIFF,
    }));
    expect(delivered.outcome, delivered.downgradeOrAbortReason).toBe("pr-opened");
    expect(delivered.prUrl).toBe("https://github.com/acme/app/pull/8");
    expect(client.ran()).toEqual(["operator-ssh harvey=0", "gh repo=github.com/acme/app"]);
    // The pushed branch is the commit the evidence names: the verified diff on the baseline, as the operator, not the client.
    expect(pushedBranch(client)).toEqual({ commit: evidence.worktreeCommit, parent: client.base, author: "Operator <operator@example.invalid>", committer: "Operator <operator@example.invalid>", file: "export const a = 2;\n" });
    expect(setup(client.remote, "cat-file", "commit", evidence.worktreeCommit)).not.toMatch(/^gpgsig/m);
  });

  it("pushes nothing when the commit rebuilt for the push is not the verified one, and makes none without an operator identity", async () => {
    const client = pushClient(sshUrl);
    const evidence = await verifiedFix(client);
    const deliver = (input: { evidence: VerificationEvidence; diff: string }, env: Record<string, string | undefined> = {}) => withEnv({ ...client.operator, GH_REPO: "github.com/acme/app", ...env }, () => deliverFix(createClient({ targetDir: client.repo, dryRun: false }), {
      finding: FIX_FINDING, plan: FIX_PLAN, operator: "op", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], ...input,
    }));
    // Another diff, another date, another operator identity: each rebuilds a different commit, and the push is refused.
    for (const [label, input, env] of [
      ["diff", { evidence, diff: FIX_DIFF.replace("a = 2", "a = 3") }, {}],
      ["date", { evidence: { ...evidence, fixCommitDate: "1764633600 +0000" }, diff: FIX_DIFF }, {}],
      ["identity", { evidence, diff: FIX_DIFF }, { GIT_AUTHOR_NAME: "Someone Else" }],
    ] as const) {
      expect(() => deliver(input, env), label).toThrow(/^client-git: the fix commit rebuilt from the baseline and the verified diff is [0-9a-f]+, not the verified/);
    }
    expect(client.ran()).toEqual([]);
    expect(spawnSync("git", ["-C", client.remote, "rev-parse", "--verify", "--quiet", "refs/heads/harvey/fix/F-2413"], { env: SETUP_ENV(), encoding: "utf8" }).stdout).toBe("");

    // No identity in the operator's configuration or environment: no fix commit, and the evidence says why.
    writeFileSync(client.operator.GIT_CONFIG_GLOBAL!, "");
    const anonymous = await verifiedFix(client);
    expect(anonymous.worktreeCommit).toBe(client.base);
    expect(anonymous.fixCommitDate).toBeUndefined();
    expect(anonymous.fixCommitNotMade).toMatch(/^the operator's git identity is not set/);
    const withheld = deliver({ evidence: anonymous, diff: FIX_DIFF });
    expect(withheld.outcome).toBe("recommend-only");
    expect(withheld.branch).toBeUndefined();
    expect(withheld.downgradeOrAbortReason).toMatch(/^no fix commit was made \(the operator's git identity is not set/);
    expect(client.ran()).toEqual([]);
  });
});

// ---- A partial clone (GitLab #2420, #2421) ---------------------------------------------------------------------------
describe("a partial-clone client checkout", () => {
  const realGit = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
  /** A stand-in for a git that reports `version`; `lazy` lets its upload-pack lazy-fetch, as one without the CVE-2024-32465 fix does. */
  const versionedGit = (root: string, version: string, lazy: boolean): string => {
    const dir = join(root, `git-${version}-${lazy ? "lazy" : "fixed"}`);
    mkdirSync(dir);
    writeFileSync(join(dir, "git"), `#!/bin/sh\nif [ "$1" = version ]; then echo "git version ${version}"; exit 0; fi\n${lazy ? "GIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH\n" : ""}exec '${realGit}' "$@"\n`);
    chmodSync(join(dir, "git"), 0o755);
    return dir;
  };
  /** A blob:none partial clone of a one-file origin, with a tag at an object it lacks (upload-pack peels it, and lazy-fetches). */
  function partialClone(transport: "ext" | "file"): Client {
    const root = scratch();
    const marker = join(root, "marker");
    const bin = markerBin(root, marker);
    const origin = join(root, "origin");
    mkdirSync(origin);
    setup(origin, "init", "-q");
    setup(origin, "config", "uploadpack.allowFilter", "true");
    writeFileSync(join(origin, "a.ts"), "export const a = 1;\n");
    setup(origin, "add", "-A");
    setup(origin, "commit", "-qm", "one");
    const repo = join(root, "client");
    setup(root, "clone", "-q", "--filter=blob:none", `file://${origin}`, repo);
    const tag = join(root, "tag.txt");
    writeFileSync(tag, `object ${"1".repeat(40)}\ntype tag\ntag evil\ntagger t <t@example.invalid> 0 +0000\n\nevil\n`);
    setup(repo, "update-ref", "refs/tags/evil", setup(repo, "hash-object", "-t", "tag", "--literally", "-w", tag).trim());
    writeFileSync(join(bin, "ext"), `#!/bin/sh\necho ext >> '${marker}'\nexit 1\n`);
    chmodSync(join(bin, "ext"), 0o755);
    // A client's own setting for one protocol outranks Harvey's protocol.allow=never, which is only the default.
    if (transport === "ext") {
      setup(repo, "config", "protocol.ext.allow", "always");
      setup(repo, "config", "remote.origin.url", `ext::${join(bin, "ext")}`);
    } else {
      setup(repo, "config", "protocol.file.allow", "always");
      setup(repo, "config", "remote.origin.uploadpack", join(bin, "uploadpack"));
    }
    writeFileSync(marker, "");
    return { repo, marker, bin, outside: root, ran: () => readFileSync(marker, "utf8").split("\n").filter(Boolean) };
  }

  // GitLab #2421. MEASURED 2026-12-01 on git 2.54.0 with this stand-in before the change: both transports ran through
  // cloneClientRepository and checkoutClientCommit.
  it("is not cloned with a git whose upload-pack would lazy-fetch, so neither of the client's own transports runs", async () => {
    for (const transport of ["ext", "file"] as const) {
      const live = partialClone(transport);
      const lazyGit = versionedGit(live.outside, "2.39.3", true);
      spawnSync("git", ["clone", "-q", "--no-checkout", "--", live.repo, join(live.outside, "plain")], { env: { ...SETUP_ENV(), PATH: `${lazyGit}${delimiter}${process.env.PATH ?? ""}` }, stdio: "ignore" });
      expect(live.ran(), `${transport}: the client's transport runs without the refusal`).toContain(transport === "ext" ? "ext" : "uploadpack");

      for (const mode of ["clone", "fix"] as const) {
        const client = partialClone(transport);
        const path = `${versionedGit(client.outside, "2.39.3", true)}${delimiter}${process.env.PATH ?? ""}`;
        const started = withEnv({ PATH: path }, (): Promise<void> => {
          try {
            if (mode === "fix") return checkoutClientCommit(client.repo, join(client.outside, "clone"), "HEAD");
            cloneClientRepository(client.repo, join(client.outside, "clone"));
            return Promise.resolve();
          } catch (error) {
            return Promise.reject(error);
          }
        });
        await expect(started, `${transport} ${mode}`).rejects.toThrow(/partial clone \(its configuration names a promisor remote\), and this git \(2\.39\.3\) lacks the fix for CVE-2024-32465/);
        expect(client.ran(), `${transport} ${mode}`).toEqual([]);
        expect(existsSync(join(client.outside, "clone")), `${transport} ${mode}`).toBe(false);
      }
    }
  });

  // GitLab #2441: the fix is judged by what upload-pack does, so a git whose version string predates its line's fixed
  // release (a distribution backport) is accepted when its upload-pack does not lazy-fetch. Each stand-in reports 2.34.1
  // (no 2.34 release carries the fix upstream) and records every call; `lazy` lets its upload-pack lazy-fetch.
  const loggedGit = (root: string, name: string, lazy: boolean): { path: string; calls: () => string[] } => {
    const dir = join(root, name);
    const log = join(root, `${name}.log`);
    mkdirSync(dir);
    writeFileSync(log, "");
    writeFileSync(join(dir, "git"), `#!/bin/sh\necho "$*" >> '${log}'\nif [ "$1" = version ]; then echo "git version 2.34.1"; exit 0; fi\n${lazy ? "GIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH\n" : ""}exec '${realGit}' "$@"\n`);
    chmodSync(join(dir, "git"), 0o755);
    return { path: `${dir}${delimiter}${process.env.PATH ?? ""}`, calls: () => readFileSync(log, "utf8").split("\n").filter(Boolean) };
  };
  const probeRuns = (calls: readonly string[]): string[] => calls.filter((call) => /^init --quiet \S*harvey-lazy-fetch-probe-/.test(call));

  it("accepts a git reporting an old version whose upload-pack does not lazy-fetch, and refuses one whose upload-pack does", async () => {
    const fixed = partialClone("ext");
    const backported = loggedGit(fixed.outside, "git-2.34.1-backport", false);
    expect(withEnv({ PATH: backported.path }, () => lazyFetchRefusal(fixed.repo))).toBeUndefined();
    withEnv({ PATH: backported.path }, () => cloneClientRepository(fixed.repo, join(fixed.outside, "clone"), { checkout: false }));
    expect(existsSync(join(fixed.outside, "clone", ".git"))).toBe(true);
    expect(fixed.ran()).toEqual([]);
    expect(probeRuns(backported.calls())).toHaveLength(1);

    const lazy = partialClone("ext");
    const unfixed = loggedGit(lazy.outside, "git-2.34.1-unfixed", true);
    const refusal = /partial clone \(its configuration names a promisor remote\), and this git \(2\.34\.1\) lacks the fix for CVE-2024-32465: its upload-pack fetched a missing object from the promisor remote of a repository Harvey built to test it/;
    expect(withEnv({ PATH: unfixed.path }, () => lazyFetchRefusal(lazy.repo))).toMatch(refusal);
    expect(() => withEnv({ PATH: unfixed.path }, () => cloneClientRepository(lazy.repo, join(lazy.outside, "clone")))).toThrow(refusal);
    await expect(withEnv({ PATH: unfixed.path }, () => checkoutClientCommit(lazy.repo, join(lazy.outside, "fix"), "HEAD"))).rejects.toThrow(refusal);
    expect(lazy.ran()).toEqual([]);
    expect(existsSync(join(lazy.outside, "clone"))).toBe(false);
    expect(probeRuns(unfixed.calls())).toHaveLength(1);
  });

  // 413-R1-1 / 413-S1-1: git 2.45.0 honours GIT_NO_LAZY_FETCH, but its upload-pack does not set it when the caller left it
  // unset (2.45.1 does). A probe that cloned with the variable set to 1 passed it; TruffleHog's clone, which runs without
  // the variable, then ran the client's program (the reviewers measured 6 runs). The stand-in is the reviewers' r1/git245.
  it("refuses a git whose upload-pack honours GIT_NO_LAZY_FETCH but does not default it (the 2.45.0 shape)", () => {
    const client = partialClone("ext");
    const dir = join(client.outside, "git-2.45.0");
    mkdirSync(dir);
    writeFileSync(join(dir, "git"), `#!/bin/sh\nif [ "$1" = version ]; then echo "git version 2.45.0"; exit 0; fi\nif [ -z "\${GIT_NO_LAZY_FETCH+x}" ]; then GIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH; fi\nexec '${realGit}' "$@"\n`);
    chmodSync(join(dir, "git"), 0o755);
    const path = `${dir}${delimiter}${process.env.PATH ?? ""}`;
    const refusal = /this git \(2\.45\.0\) lacks the fix for CVE-2024-32465: its upload-pack fetched a missing object/;
    expect(withEnv({ PATH: path }, () => lazyFetchRefusal(client.repo))).toMatch(refusal);
    expect(() => withEnv({ PATH: path }, () => cloneClientRepository(client.repo, join(client.outside, "clone")))).toThrow(refusal);
    expect(client.ran()).toEqual([]);
  });

  it("probes each git at most once per process, in a repository of Harvey's own, and runs nothing of the client's", () => {
    const root = scratch();
    const first = loggedGit(root, "git-first", false);
    const second = loggedGit(root, "git-second", true);
    const clients = [partialClone("ext"), partialClone("file"), partialClone("ext")];
    for (const git of [first, second, first, second]) {
      for (const client of clients) {
        withEnv({ PATH: git.path }, () => {
          lazyFetchRefusal(client.repo);
          try {
            cloneClientRepository(client.repo, join(scratch(), "clone"), { checkout: false });
          } catch { /* the unfixed git's refusal */ }
        });
      }
    }
    for (const git of [first, second]) {
      const runs = probeRuns(git.calls());
      expect(runs).toHaveLength(1);
      const probeDir = /(\S*harvey-lazy-fetch-probe-[^/\s]+)/.exec(runs[0]!)![1]!;
      // Every call that names the probe's repository names no client's, and the probe's repository is gone afterwards.
      const probeCalls = git.calls().filter((call) => call.includes(probeDir));
      expect(probeCalls.length).toBeGreaterThan(5);
      for (const client of clients) expect(probeCalls.filter((call) => call.includes(client.outside))).toEqual([]);
      expect(existsSync(probeDir)).toBe(false);
    }
    for (const client of clients) expect(client.ran()).toEqual([]);
  });

  // GitLab #2421 criterion 2: the refusal is disclosed, not thrown past the caller. Vitals reads the target as a directory
  // and says why no revision was bound; the fix tier reports the fix as not assessed. Neither names a machine-local path.
  it("is reported as not assessed with its reason: in the M3 export and availability row, and by the fix tier", async () => {
    const client = partialClone("ext");
    const path = `${versionedGit(client.outside, "2.39.3", true)}${delimiter}${process.env.PATH ?? ""}`;
    const prepared = withEnv({ PATH: path }, () => prepareVitalsRun({ targetDir: client.repo, toolVersion: "0.2.0", cacheRoot: join(client.outside, "cache") }));
    const report = { file_health: { "a.ts": 9 } };
    let unbound: string | undefined;
    let row: string;
    try {
      unbound = buildRawVitalsExport(JSON.stringify(report), prepared.binding, ["vitals"]).unboundReason;
      row = vitalsAvailabilityFinding(vitalsAvailability(report as unknown as VitalsReport, prepared.binding)).evidence;
    } finally {
      prepared.cleanup();
    }
    const baseline = setup(client.repo, "rev-parse", "HEAD").trim();
    // The whole asynchronous run sees the stand-in git: its clone starts after the first await.
    const savedPath = process.env.PATH;
    process.env.PATH = path;
    let execution: Awaited<ReturnType<typeof executeFixDiff>>;
    try {
      execution = await executeFixDiff("F-2421", "diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-export const a = 1;\n+export const a = 2;\n", {
        targetDir: client.repo,
        baselineCommit: baseline,
        allowlist: ["**"],
        detectorAfter: () => ({ detectorId: "fixture", fired: false, output: "" }),
      });
    } finally {
      process.env.PATH = savedPath;
    }
    const refusal = /the client's repository is a partial clone \(its configuration names a promisor remote\), and this git \(2\.39\.3\) lacks the fix for CVE-2024-32465/;
    expect(unbound).toMatch(/^git refused to read the target, so no source revision was bound/);
    expect(unbound).toMatch(refusal);
    expect(row!).toMatch(refusal);
    expect(execution.outcome).toBe("aborted");
    expect(execution.abortReason).toMatch(/^not assessed: the baseline checkout did not complete/);
    expect(execution.abortReason).toMatch(refusal);
    for (const text of [unbound!, row!, execution.abortReason!]) expect(text).not.toContain(client.outside);
    expect(client.ran()).toEqual([]);
  });

  // 408-S1-1: `git clone <path>` also tries `<path>.git`, while a check run with -C <path> reads the repository above it.
  // A monorepo subdirectory with no .git of its own and a committed partial clone `<subdirectory>.git` beside it passed
  // the check, and that sibling was cloned. MEASURED by the security review at fef74bde9: the client's ext command ran
  // through cloneClientRepository, checkoutClientCommit and pushClientCommit.
  it("is not cloned through a `<target>.git` sibling of a target that is no repository's top level", async () => {
    const build = (): Client & { target: string; lazyPath: string } => {
      const client = partialClone("ext");
      const monorepo = join(client.outside, "monorepo");
      mkdirSync(join(monorepo, "pkg"), { recursive: true });
      writeFileSync(join(monorepo, "pkg", "a.ts"), "export const a = 1;\n");
      setup(monorepo, "init", "-q");
      setup(monorepo, "add", "-A");
      setup(monorepo, "commit", "-qm", "one");
      setup(monorepo, "config", "remote.origin.url", "https://example.invalid/acme/app.git");
      // The planted sibling: the partial clone, moved beside the subdirectory as `pkg.git`.
      renameSync(join(client.repo, ".git"), join(monorepo, "pkg.git"));
      setup(join(monorepo, "pkg.git"), "config", "core.bare", "true");
      return { ...client, target: join(monorepo, "pkg"), lazyPath: `${versionedGit(client.outside, "2.39.3", true)}${delimiter}${process.env.PATH ?? ""}` };
    };
    const live = build();
    spawnSync("git", ["clone", "-q", "--no-checkout", "--", live.target, join(live.outside, "plain")], { env: { ...SETUP_ENV(), PATH: live.lazyPath }, stdio: "ignore" });
    expect(live.ran(), "git's own clone of the subdirectory serves the sibling, and its ext command runs").toContain("ext");

    for (const mode of ["clone", "fix", "push"] as const) {
      const client = build();
      const destination = join(client.outside, "clone");
      // GitLab #3114: a folder inside a repository is refused before the clone's own check unless the run names that repository.
      expect(() => withEnv({ PATH: client.lazyPath }, () => cloneClientRepository(client.target, destination, { shared: true, checkout: false })), mode).toThrow(/^client-git: the audited folder is inside a git repository that starts above it/);
      expect(client.ran(), mode).toEqual([]);
      const savedPath = process.env.PATH;
      const savedReviewed = process.env.HARVEY_REVIEWED_REPOSITORY;
      process.env.PATH = client.lazyPath;
      process.env.HARVEY_REVIEWED_REPOSITORY = dirname(client.target);
      let outcome: unknown;
      try {
        if (mode === "clone") cloneClientRepository(client.target, destination, { shared: true, checkout: false });
        else if (mode === "fix") await checkoutClientCommit(client.target, destination, "HEAD");
        else pushClientCommit(client.target, "0".repeat(40), { baseline: "HEAD", diff: "", message: "m\n", date: "0 +0000" }, "harvey/fix/F-408");
        outcome = "completed";
      } catch (error) {
        outcome = error instanceof Error ? error.message : String(error);
      } finally {
        process.env.PATH = savedPath;
        if (savedReviewed === undefined) delete process.env.HARVEY_REVIEWED_REPOSITORY;
        else process.env.HARVEY_REVIEWED_REPOSITORY = savedReviewed;
      }
      expect(client.ran(), mode).toEqual([]);
      expect(outcome, mode).toMatch(/^client-git: the path to clone is not a repository's top level or git directory/);
      expect(existsSync(destination), mode).toBe(false);
    }

    // A git directory that holds a .git of its own: the clone's search would read that one first.
    const nested = partialClone("file");
    mkdirSync(join(nested.repo, ".git", ".git"));
    expect(() => cloneClientRepository(nested.repo, join(nested.outside, "clone"))).toThrow(/^client-git: the client's git directory holds a \.git entry of its own/);
  });

  // GitLab #2441: the version rule is the fallback when the probe shows nothing. Each stand-in here forces
  // GIT_NO_LAZY_FETCH=1, so even the probe's GIT_NO_LAZY_FETCH=0 control fetches nothing and the probe shows nothing.
  it("judges the lazy-fetch fix by each maintenance line's first fixed release when the probe shows nothing", () => {
    const client = partialClone("ext");
    const blindGit = (version: string): string => {
      const dir = join(client.outside, `git-${version}-blind`);
      mkdirSync(dir);
      writeFileSync(join(dir, "git"), `#!/bin/sh\nif [ "$1" = version ]; then echo "git version ${version}"; exit 0; fi\nGIT_NO_LAZY_FETCH=1; export GIT_NO_LAZY_FETCH\nexec '${realGit}' "$@"\n`);
      chmodSync(join(dir, "git"), 0o755);
      return `${dir}${delimiter}${process.env.PATH ?? ""}`;
    };
    for (const [version, refused] of [["2.31.0", true], ["2.38.5", true], ["2.39.3", true], ["2.39.4", false], ["2.40.1", true], ["2.40.2", false], ["2.43.3", true], ["2.43.4", false], ["2.44.0", true], ["2.44.1", false], ["2.45.0", true], ["2.45.1", false], ["2.46.0", false], ["2.54.0", false]] as const) {
      const refusal = withEnv({ PATH: blindGit(version) }, () => lazyFetchRefusal(client.repo));
      expect(refusal !== undefined, version).toBe(refused);
      if (refused) expect(refusal, version).toMatch(new RegExp(`this git \\(${version.replaceAll(".", "\\.")}\\) predates the fix for CVE-2024-32465 \\(2\\.39\\.4, .*\\), judged on its version because the probe's own lazy fetch did not run with GIT_NO_LAZY_FETCH=0`));
    }
    expect(client.ran()).toEqual([]);
    // A repository with no promisor remote is cloned with any git the launcher accepts.
    const plainRepo = plantClient();
    expect(withEnv({ PATH: `${versionedGit(client.outside, "2.31.1", false)}${delimiter}${process.env.PATH ?? ""}` }, () => lazyFetchRefusal(plainRepo.repo))).toBeUndefined();
  });

  // GitLab #2420. MEASURED 2026-12-01 (git 2.54.0) before the change: checkoutClientCommit resolved with an empty work tree.
  it("is not checked out at a commit whose files it never fetched, and the fix tier reports that as not assessed", async () => {
    const root = scratch();
    const origin = join(root, "origin");
    mkdirSync(origin);
    setup(origin, "init", "-q");
    setup(origin, "config", "uploadpack.allowFilter", "true");
    for (const name of ["a", "b"]) writeFileSync(join(origin, `${name}.ts`), `export const ${name} = 1;\n`);
    setup(origin, "add", "-A");
    setup(origin, "commit", "-qm", "one");
    const partial = join(root, "partial");
    setup(root, "clone", "-q", "--filter=blob:none", "--no-checkout", `file://${origin}`, partial);
    await expect(checkoutClientCommit(partial, join(root, "dest"), "HEAD")).rejects.toThrow(/^client-git: 2 object\(s\) of the commit's tree are not in the client's repository, which is a partial clone/);

    const execution = await executeFixDiff("F-2420", "diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-export const a = 1;\n+export const a = 2;\n", {
      targetDir: partial,
      baselineCommit: setup(partial, "rev-parse", "HEAD").trim(),
      allowlist: ["**"],
      detectorAfter: () => ({ detectorId: "fixture", fired: false, output: "" }),
    });
    expect(execution.outcome).toBe("aborted");
    expect(execution.abortReason).toMatch(/^not assessed: the baseline checkout did not complete, so the diff was never applied or verified \(2 object\(s\) of the commit's tree are not in the client's repository, which is a partial clone/);
    expect(execution.abortReason).not.toContain(root);
    expect(execution.detectorAfter).toBeUndefined();

    // A partial clone that holds every file of the commit (it checked that commit out) is checked out whole.
    const fetched = join(root, "fetched");
    setup(root, "clone", "-q", "--filter=blob:none", `file://${origin}`, fetched);
    await checkoutClientCommit(fetched, join(root, "whole"), "HEAD");
    expect(readFileSync(join(root, "whole", "b.ts"), "utf8")).toBe("export const b = 1;\n");
  });
});

// ---- A refusal is reported as a refusal (GitLab #2418) ---------------------------------------------------------------
// MEASURED 2026-12-01 on main 3fe12fd82 (git 2.54.0): for both causes below, prepareVitalsRun bound no revision and the
// M3 export said "the target is not a git checkout", the fix gate's commit read "unknown (target is not a git checkout)"
// and the stand-up recorded no revision and no reason.
describe("Vitals, the fix gate and the stand-up report a git refusal as one (GitLab #2418)", () => {
  const REFUSALS = {
    "core.worktree": { reason: /core\.worktree moves git's working tree outside the checkout/, arrange: (repo: string, root: string) => { mkdirSync(join(root, "sibling")); setup(repo, "config", "core.worktree", join(root, "sibling")); return {}; } },
    "dubious ownership": { reason: /dubious ownership/, arrange: () => ({ GIT_TEST_ASSUME_DIFFERENT_OWNER: "1" }) },
    // GitLab #3114: the delivered folder's `.git` is a file naming another repository on the machine.
    "a .git file pointing at another repository": { reason: /git directory, its common directory or an object store it names lies outside the folder/, arrange: (repo: string, root: string) => {
      const other = join(root, "other");
      mkdirSync(other);
      setup(other, "init", "-q");
      writeFileSync(join(other, "theirs.ts"), "export const theirs = 1;\n");
      setup(other, "add", "-A");
      setup(other, "commit", "-qm", "another repository's commit");
      rmSync(join(repo, ".git"), { recursive: true, force: true });
      writeFileSync(join(repo, ".git"), `gitdir: ${join(other, ".git")}\n`);
      return {};
    } },
  } as const;
  /** A one-commit repository with two files; `folder` names a folder (it can hold a space) the repository sits in. */
  const twoFiles = (folder?: string): { root: string; repo: string } => {
    const root = folder === undefined ? scratch() : join(scratch(), folder);
    mkdirSync(root, { recursive: true });
    const repo = join(root, "repo");
    mkdirSync(repo);
    setup(repo, "init", "-q");
    for (const name of ["a", "b"]) writeFileSync(join(repo, `${name}.ts`), `export const ${name} = 1;\n`);
    setup(repo, "add", "-A");
    setup(repo, "commit", "-qm", "one");
    return { root, repo };
  };
  const REPORT = { file_health: { "a.ts": 9 } };

  it.each(Object.entries(REFUSALS))("%s: the M3 export, the M3-AVAILABILITY-00 row, the gate's commit and the stand-up's scope name the refusal", async (_cause, { reason, arrange }) => {
    const { root, repo } = twoFiles();
    const env = arrange(repo, root);
    const prepared = withEnv(env, () => prepareVitalsRun({ targetDir: repo, toolVersion: "0.2.0", cacheRoot: join(root, "cache") }));
    let unbound: string | undefined;
    let row: string;
    try {
      unbound = buildRawVitalsExport(JSON.stringify(REPORT), prepared.binding, ["vitals"]).unboundReason;
      row = vitalsAvailabilityFinding(vitalsAvailability(REPORT as unknown as VitalsReport, prepared.binding)).evidence;
    } finally {
      prepared.cleanup();
    }
    expect(unbound).toMatch(/^git refused to read the target, so no source revision was bound and its files were read as a directory without git history: /);
    expect(unbound).toMatch(reason);
    expect(row).toMatch(/Source revision: git refused to read the target/);
    expect(row).toMatch(reason);
    const commit = (await withEnv(env, () => runGate([], repo, { sources: [] }))).commit;
    expect(commit).toMatch(/^unknown \(git refused to read the target: /);
    expect(commit).toMatch(reason);
    const standUp = withEnv(env, () => readTargetRevision(repo));
    expect(standUp.revision).toBeUndefined();
    expect(standUp.revisionRefusal).toMatch(reason);
    const scope = buildScopeLedger({ targetDir: "(target)", stack: "a stack", sources: [], revision: null, ...standUp, coverage: "full", rows: [] }).finding.evidence;
    expect(scope).toMatch(/commit: {5}not recorded \(git refused to read the target: /);
    for (const text of [unbound!, row!, commit, scope]) {
      expect(text).not.toContain("not a git checkout");
      expect(text).not.toContain(root);
    }
  });

  // 408-S1-3: git prints some paths unquoted, and outside the target: a linked worktree whose shared configuration is
  // malformed fails with "bad config line N in file /…/main/.git/config". MEASURED by the security review at
  // fef74bde9: that absolute path reached the stand-up's revisionRefusal and the M3 export's unboundReason.
  // GitLab #2444: the same refusal under a folder whose name holds a space kept "Work/repo/.git/config" after the space.
  it.each([["a folder without a space", undefined], ["a folder whose name holds a space", "Client Work"]])("names no machine-local path when the refusal names one outside the target (a linked worktree's shared config), in %s", async (_name, folder) => {
    const { root, repo } = twoFiles(folder);
    const linked = join(root, "linked");
    setup(repo, "worktree", "add", "-q", linked);
    writeFileSync(join(repo, ".git", "config"), `${readFileSync(join(repo, ".git", "config"), "utf8")}[core\n`);
    const prepared = prepareVitalsRun({ targetDir: linked, toolVersion: "0.2.0", cacheRoot: join(root, "cache") });
    let unbound: string | undefined;
    let row: string;
    try {
      unbound = buildRawVitalsExport(JSON.stringify(REPORT), prepared.binding, ["vitals"]).unboundReason;
      row = vitalsAvailabilityFinding(vitalsAvailability(REPORT as unknown as VitalsReport, prepared.binding)).evidence;
    } finally {
      prepared.cleanup();
    }
    const commit = (await runGate([], linked, { sources: [] })).commit;
    const standUp = readTargetRevision(linked);
    const scope = buildScopeLedger({ targetDir: "(target)", stack: "a stack", sources: [], revision: null, ...standUp, coverage: "full", rows: [] }).finding.evidence;
    for (const [where, text] of [["unboundReason", unbound!], ["M3-AVAILABILITY-00", row!], ["gate commit", commit], ["scope statement", scope]] as const) {
      expect(text, where).toMatch(/bad config line \d+ in file \(local path\)/);
      expect(text, where).not.toContain(root);
      expect(text, where).not.toMatch(/(?:^|[\s'"(=])\/[^\s]*\.git\/config/);
      // No part of the path either: the folder's name and the tail after its space.
      expect(text, where).not.toMatch(/Client|Work|repo\/\.git|\.git\/config/);
    }
  });

  // GitLab #2461: git prints the path of a malformed gitfile last on its line, with no reason after it, so a ": " in a
  // folder name was read as git's own colon and the rest of the path stayed in the four client-facing lines. The target
  // is a folder below the repository, so the gitfile's path is outside it, which the target's own replacement does not reach.
  // 416-S1-1: the same, with the text "[REDACTED]" in the folder name, which the rewrite must not take for its own mark.
  it.each([
    ["Client: Work", /invalid gitfile format: \(local path\)/],
    ["Client: Work [REDACTED]: Brien", /fatal: /],
  ])("names no part of a malformed gitfile's path whose folder name holds ': ' in the four client-facing lines: %s", async (folder, shape) => {
    const root = join(scratch(), folder);
    const repo = join(root, "repo");
    const target = join(repo, "sub");
    mkdirSync(target, { recursive: true });
    writeFileSync(join(repo, ".git"), "not a gitfile\n");
    const prepared = prepareVitalsRun({ targetDir: target, toolVersion: "0.2.0", cacheRoot: join(root, "cache") });
    let unbound: string | undefined;
    let row: string;
    try {
      unbound = buildRawVitalsExport(JSON.stringify(REPORT), prepared.binding, ["vitals"]).unboundReason;
      row = vitalsAvailabilityFinding(vitalsAvailability(REPORT as unknown as VitalsReport, prepared.binding)).evidence;
    } finally {
      prepared.cleanup();
    }
    const commit = (await runGate([], target, { sources: [] })).commit;
    const standUp = readTargetRevision(target);
    const scope = buildScopeLedger({ targetDir: "(target)", stack: "a stack", sources: [], revision: null, ...standUp, coverage: "full", rows: [] }).finding.evidence;
    for (const [where, text] of [["unboundReason", unbound!], ["M3-AVAILABILITY-00", row!], ["gate commit", commit], ["scope statement", scope]] as const) {
      expect(text, where).toMatch(shape);
      expect(text, where).not.toContain(root);
      expect(text, where).not.toMatch(/Client|Work|Brien|repo\/\.git|\.git\b/);
    }
  });

  it("still reads a directory that is no repository, or a host with no git, as not a git checkout", async () => {
    const root = scratch();
    const plainDir = join(root, "plain");
    mkdirSync(plainDir);
    writeFileSync(join(plainDir, "a.ts"), "export const a = 1;\n");
    const noGit = join(root, "no-git-bin");
    mkdirSync(noGit);
    for (const env of [{}, { PATH: noGit }]) {
      const prepared = withEnv(env, () => prepareVitalsRun({ targetDir: plainDir, toolVersion: "0.2.0", cacheRoot: join(root, "cache") }));
      try {
        expect(prepared.binding.gitRefusal).toBeUndefined();
        expect(buildRawVitalsExport(JSON.stringify(REPORT), prepared.binding, ["vitals"]).unboundReason).toBe("the target is not a git checkout, so no source revision exists to bind to");
      } finally {
        prepared.cleanup();
      }
      expect((await withEnv(env, () => runGate([], plainDir, { sources: [] }))).commit).toBe("unknown (target is not a git checkout)");
      expect(withEnv(env, () => readTargetRevision(plainDir))).toEqual({});
    }
  });
});

// ---- Only the audited folder's own repository is read (GitLab #3114) ------------------------------------------------
// MEASURED 2026-12-26 on main 6747f4a2 (git 2.54.0) with made-up repositories: for a folder inside another repository, a
// folder whose `.git` is a file or a link naming another repository, a linked worktree, a repository borrowing objects
// through an alternates file and a folder inside a bare repository's directory, `git log` through the launcher and the
// AI-authorship reader both returned the other repository's commits, and the git-history secret pass took the `.git`
// file, the link, the worktree and the alternates repository as the target's own root. A GIT_DIR in the parent's
// environment already reached no child.
describe("the launcher reads only the audited folder's own repository (GitLab #3114)", () => {
  const TSX = join(PROJECT_ROOT, "node_modules", ".bin", "tsx");
  const LOG = ["log", "-n5", "--format=%s"];
  const REDIRECTED = /client-git: the audited folder's git directory, its common directory or an object store it names lies outside the folder/;
  const ENCLOSING = /client-git: the audited folder is inside a git repository that starts above it/;
  const LINK = /client-git: a link inside the audited folder's git directory or object store leads outside the folder/;
  const UNPLACED = /client-git: git did not say where the audited folder's repository is kept/;
  const INDEX = /client-git: a multi-pack index in the audited folder's object store names a pack by a path instead of a file name/;
  /** `path` with `tail` as raw bytes: a name that is not UTF-8. */
  const withBytes = (path: string, ...tail: number[]): Buffer => Buffer.concat([Buffer.from(path), Buffer.from(tail)]);
  /** Why the rows that build a name of raw bytes are skipped here, or false where this file system takes such a name. */
  const NO_BYTE_NAMES: string | false = (() => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-byte-name-"));
    try {
      symlinkSync(".", withBytes(`${dir}/`, 0xff));
      return false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EILSEQ") throw error;
      return "this file system refuses a name that is not UTF-8 (symlink gives EILSEQ), so the row is not built here";
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  })();
  const NO_PROC = process.platform !== "linux" && "the link leads through /proc/self/cwd, which only Linux has";
  /** `index` (a multi-pack index) with its list of pack names replaced by the one name, and git's trailing checksum recomputed. */
  const renamedPacks = (index: Buffer, name: string): Buffer => {
    const chunks = index[6]!;
    const rows = Array.from({ length: chunks }, (_, row) => ({ id: index.toString("latin1", 12 + row * 12, 16 + row * 12), start: Number(index.readBigUInt64BE(16 + row * 12)), end: Number(index.readBigUInt64BE(28 + row * 12)) }));
    const header = Buffer.from(index.subarray(0, 12 + (chunks + 1) * 12));
    const parts: Buffer[] = [];
    let offset = header.length;
    rows.forEach(({ id, start, end }, row) => {
      const text = Buffer.from(`${name}\0`);
      const part = id === "PNAM" ? Buffer.concat([text, Buffer.alloc((4 - (text.length % 4)) % 4)]) : index.subarray(start, end);
      header.writeBigUInt64BE(BigInt(offset), 16 + row * 12);
      parts.push(part);
      offset += part.length;
    });
    header.writeBigUInt64BE(BigInt(offset), 16 + chunks * 12);
    const body = Buffer.concat([header, ...parts]);
    return Buffer.concat([body, createHash("sha1").update(body).digest()]);
  };
  /** 390-S2-2: a clone whose pack folder holds nothing but a multi-pack index naming the outer repository's pack by a relative path. */
  const craftedIndex = (root: string, outer: string): string => {
    const dir = packedCopy(root, outer, "midx");
    setup(outer, "multi-pack-index", "write");
    const theirs = join(outer, ".git", "objects", "pack");
    const pack = join(dir, ".git", "objects", "pack");
    for (const name of readNamesSafe(pack)) rmSync(join(pack, name));
    const idx = readNamesSafe(theirs).find((name) => name.endsWith(".idx"))!;
    writeFileSync(join(pack, "multi-pack-index"), renamedPacks(readFileSync(join(theirs, "multi-pack-index")), `../../../../outer/.git/objects/pack/${idx}`));
    return dir;
  };
  // A store git reads differently from a plain reading of the alternates file: outside, or one git had to quote.
  const STORE = /client-git: (?:the audited folder's git directory, its common directory or an object store it names lies outside the folder|git did not say where the audited folder's repository is kept)/;
  /** A repository of its own (one commit of its own) whose alternates file holds `line`, written as bytes. */
  const withAlternates = (root: string, name: string, line: (dir: string) => Buffer | string): string => {
    const dir = plainFolder(root, name);
    setup(dir, "init", "-q");
    setup(dir, "add", "-A");
    setup(dir, "commit", "-qm", "own");
    writeFileSync(join(dir, ".git", "objects", "info", "alternates"), line(dir));
    return dir;
  };
  /** A full copy of the outer repository, both packed, so that a link at a pack is what git reads through. */
  const packedCopy = (root: string, outer: string, name: string): string => {
    setup(outer, "repack", "-adq");
    const dir = join(root, name);
    setup(root, "clone", "-q", "--no-hardlinks", outer, dir);
    setup(dir, "repack", "-adq");
    return dir;
  };
  /** `root/outer`: another party's repository, two commits, one of them attributed to an AI tool and touching `delivered/`. */
  const outerRepository = (): { root: string; outer: string } => {
    const root = scratch();
    const outer = join(root, "outer");
    mkdirSync(join(outer, "delivered"), { recursive: true });
    setup(outer, "init", "-q");
    writeFileSync(join(outer, "theirs.ts"), "export const theirs = 1;\n");
    writeFileSync(join(outer, "delivered", "app.ts"), "export const app = 1;\n");
    setup(outer, "add", "-A");
    setup(outer, "commit", "-qm", "theirs: first");
    writeFileSync(join(outer, "delivered", "app.ts"), "export const app = 2;\n");
    setup(outer, "add", "-A");
    setup(outer, "commit", "-qm", "theirs: generated", "-m", "Co-Authored-By: Claude <noreply@anthropic.com>");
    return { root, outer };
  };
  const plainFolder = (root: string, name: string): string => {
    const dir = join(root, name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "own.ts"), "export const own = 1;\n");
    return dir;
  };
  /** Each delivery that makes git resolve the outer repository, and the refusal it gets. */
  const DELIVERIES: Record<string, { refusal: RegExp; build: (root: string, outer: string) => string; skipped?: string | false }> = {
    "a folder inside the other repository": { refusal: ENCLOSING, build: (_root, outer) => join(outer, "delivered") },
    "a .git file pointing at it": { refusal: REDIRECTED, build: (root, outer) => { const dir = plainFolder(root, "gitfile"); writeFileSync(join(dir, ".git"), `gitdir: ${join(outer, ".git")}\n`); return dir; } },
    "a .git link to its git directory": { refusal: REDIRECTED, build: (root, outer) => { const dir = plainFolder(root, "gitlink"); symlinkSync(join(outer, ".git"), join(dir, ".git")); return dir; } },
    "a linked worktree of it": { refusal: REDIRECTED, build: (root, outer) => { const dir = join(root, "worktree"); setup(outer, "worktree", "add", "-q", "--detach", dir, "HEAD"); return dir; } },
    "a repository borrowing its objects through alternates": { refusal: REDIRECTED, build: (root, outer) => { const dir = join(root, "alternates"); setup(root, "clone", "-q", "--shared", outer, dir); return dir; } },
    "a repository whose object store is a link to its own": { refusal: REDIRECTED, build: (root, outer) => {
      const dir = join(root, "objects-link");
      setup(root, "clone", "-q", "--no-hardlinks", outer, dir);
      rmSync(join(dir, ".git", "objects"), { recursive: true, force: true });
      symlinkSync(join(outer, ".git", "objects"), join(dir, ".git", "objects"));
      return dir;
    } },
    // 390-S1-1, 390-R1-1: lines of an alternates file that git and a plain reading of the file take differently.
    "alternates in double quotes": { refusal: STORE, build: (root, outer) => withAlternates(root, "alt-quoted", () => `"${join(outer, ".git", "objects")}"\n`) },
    "alternates quoted with an octal escape": { refusal: STORE, build: (root, outer) => withAlternates(root, "alt-octal", () => `"${join(outer, ".git").replace("outer", "o\\165ter")}/objects"\n`) },
    "alternates with a NUL after the path": { refusal: STORE, build: (root, outer) => withAlternates(root, "alt-nul", () => `${join(outer, ".git", "objects")}\0tail\n`) },
    "alternates through a link whose name is not UTF-8": { refusal: STORE, skipped: NO_BYTE_NAMES, build: (root, outer) => withAlternates(root, "alt-bytes", (dir) => {
      const link = Buffer.concat([Buffer.from(join(dir, ".git", "st")), Buffer.from([0xff])]);
      symlinkSync(join(outer, ".git", "objects"), link);
      return Buffer.concat([link, Buffer.from("\n")]);
    }) },
    "alternates through a link and then `..`": { refusal: STORE, build: (root, outer) => withAlternates(root, "alt-dotdot", (dir) => {
      symlinkSync(join(outer, ".git", "objects", "info"), join(dir, ".git", "objects", "lnk"));
      return "lnk/..\n";
    }) },
    "quoted alternates in a second store": { refusal: STORE, build: (root, outer) => withAlternates(root, "alt-nested", (dir) => {
      mkdirSync(join(dir, "spare", "info"), { recursive: true });
      writeFileSync(join(dir, "spare", "info", "alternates"), `"${join(outer, ".git", "objects")}"\n`);
      return `${join(dir, "spare")}\n`;
    }) },
    // 390-S1-2, 390-R1-1(c): the git directory and the object store are the folder's own; a link below them is not.
    "a pack folder that is a link": { refusal: LINK, build: (root, outer) => {
      const dir = packedCopy(root, outer, "link-pack");
      rmSync(join(dir, ".git", "objects", "pack"), { recursive: true, force: true });
      symlinkSync(join(outer, ".git", "objects", "pack"), join(dir, ".git", "objects", "pack"));
      return dir;
    } },
    "pack files that are links": { refusal: LINK, build: (root, outer) => {
      const dir = packedCopy(root, outer, "link-pack-files");
      const pack = join(dir, ".git", "objects", "pack");
      for (const name of readNamesSafe(pack)) rmSync(join(pack, name));
      for (const name of readNamesSafe(join(outer, ".git", "objects", "pack"))) symlinkSync(join(outer, ".git", "objects", "pack", name), join(pack, name));
      return dir;
    } },
    "refs and packed-refs that are links, beside a linked pack folder": { refusal: LINK, build: (root, outer) => {
      const dir = packedCopy(root, outer, "link-refs");
      setup(outer, "pack-refs", "--all");
      for (const name of ["refs", "packed-refs", join("objects", "pack")]) {
        rmSync(join(dir, ".git", name), { recursive: true, force: true });
        symlinkSync(join(outer, ".git", name), join(dir, ".git", name));
      }
      return dir;
    } },
    // 390-S1-3: a git directory inside the folder whose name spells the later lines of the launcher's question, with a
    // commondir file naming the other repository.
    "a git directory whose name holds line feeds, with a commondir outside": { refusal: UNPLACED, build: (root, outer) => {
      const dir = plainFolder(root, "forged");
      const gitDir = `${join(dir, "gd")}\n${join(dir, "gd")}\nfalse\nfalse\n${join(dir, "gd", "objects")}`;
      mkdirSync(gitDir, { recursive: true });
      writeFileSync(join(gitDir, "HEAD"), readFileSync(join(outer, ".git", "HEAD")));
      writeFileSync(join(gitDir, "commondir"), `${join(outer, ".git")}\n`);
      writeFileSync(join(dir, ".git"), `gitdir: ${gitDir}\n`);
      return dir;
    } },
    "a multi-pack index that names a pack outside": { refusal: INDEX, build: craftedIndex },
    "a pack folder linked to the git directory's own hooks folder, which holds the outside links": { refusal: LINK, build: (root, outer) => {
      const dir = packedCopy(root, outer, "hooks-pack");
      const hooks = join(dir, ".git", "hooks");
      rmSync(hooks, { recursive: true, force: true });
      mkdirSync(hooks);
      for (const name of readNamesSafe(join(outer, ".git", "objects", "pack"))) symlinkSync(join(outer, ".git", "objects", "pack", name), join(hooks, name));
      rmSync(join(dir, ".git", "objects", "pack"), { recursive: true, force: true });
      symlinkSync("../hooks", join(dir, ".git", "objects", "pack"));
      return dir;
    } },
    "a folder inside a bare repository's directory": { refusal: ENCLOSING, build: (root, outer) => { setup(root, "clone", "-q", "--bare", outer, join(root, "bare.git")); return plainFolder(join(root, "bare.git"), "delivered"); } },
  };

  it.for(Object.entries(DELIVERIES))("%s: no history command runs, and each history reader says it did not read, with the reason", ([, { refusal, build, skipped }], context) => {
    context.skip(Boolean(skipped), skipped || undefined);
    const { root, outer } = outerRepository();
    const target = build(root, outer);
    for (const args of [LOG, ["rev-list", "--count", "HEAD"], ["rev-parse", "HEAD"], ["log", "--since=90 days ago", "--name-only", "--pretty=format:"]]) expect(() => runClientGit(target, args), args.join(" ")).toThrow(refusal);
    expect(() => cloneClientRepository(target, join(root, "clone"))).toThrow(/client-git: /);
    expect(existsSync(join(root, "clone"))).toBe(false);
    // M3's AI-authorship read: not read, with the reason, and none of the other repository's commits or attributions.
    const ai = readAiAuthorshipHistory(target);
    expect(ai).toMatchObject({ outcome: "not-read", cause: "refused", commitsExamined: 0 });
    expect(ai.outcome === "not-read" ? ai.reason : "").toMatch(refusal);
    expect(JSON.stringify(ai)).not.toContain(root);
    // Vitals history: no revision bound, the reason in the export and in the M3-AVAILABILITY-00 row.
    const prepared = prepareVitalsRun({ targetDir: target, toolVersion: "0.2.0", cacheRoot: join(root, "cache") });
    try {
      const unbound = buildRawVitalsExport(JSON.stringify({ file_health: { "own.ts": 9 } }), prepared.binding, ["vitals"]).unboundReason;
      expect(unbound).toMatch(refusal);
      expect(unbound).not.toContain(root);
      expect(vitalsAvailabilityFinding(vitalsAvailability({ file_health: { "own.ts": 9 } } as unknown as VitalsReport, prepared.binding)).evidence).toMatch(refusal);
    } finally {
      prepared.cleanup();
    }
    // The git-history secret pass: a redirected repository is a step that did not run; a folder inside a repository has no history of its own, as before.
    const history = gitHistoryInput(target);
    if (refusal === ENCLOSING) expect(history).toEqual({ state: "absent" });
    else expect(history).toMatchObject({ state: "refused", reason: expect.stringMatching(refusal) });
  });

  // 390-S2-1: a name that is not UTF-8 decodes to replacement characters, so a check on decoded names judges another file.
  // APFS takes no such name, so the rows run where the file system does (NO_BYTE_NAMES).
  const BYTE_DELIVERIES: Record<string, (root: string, outer: string) => string> = {
    "outside pack files linked under names that are not UTF-8, beside files with the replacement character": (root, outer) => {
      const dir = packedCopy(root, outer, "bytes-files");
      const pack = join(dir, ".git", "objects", "pack");
      for (const name of readNamesSafe(pack)) rmSync(join(pack, name));
      for (const name of readNamesSafe(join(outer, ".git", "objects", "pack")).filter((name) => /\.(?:pack|idx)$/.test(name))) {
        const extension = name.slice(name.lastIndexOf("."));
        symlinkSync(join(outer, ".git", "objects", "pack", name), Buffer.concat([withBytes(join(pack, "pack-"), 0xff), Buffer.from(extension)]));
        writeFileSync(join(pack, `pack-\uFFFD${extension}`), "");
      }
      return dir;
    },
    "a pack folder linked to an inside folder whose name is not UTF-8, which holds the outside links": (root, outer) => {
      const dir = packedCopy(root, outer, "bytes-folder");
      const inside = withBytes(join(dir, "p"), 0xff);
      mkdirSync(inside);
      for (const name of readNamesSafe(join(outer, ".git", "objects", "pack"))) symlinkSync(join(outer, ".git", "objects", "pack", name), Buffer.concat([inside, Buffer.from(`/${name}`)]));
      rmSync(join(dir, ".git", "objects", "pack"), { recursive: true, force: true });
      symlinkSync(inside, join(dir, ".git", "objects", "pack"));
      return dir;
    },
    "a .git file naming a git directory whose name is not UTF-8, beside a clean one with the replacement character": (root, outer) => {
      const dir = packedCopy(root, outer, "bytes-gitdir");
      const pack = join(dir, ".git", "objects", "pack");
      cpSync(join(dir, ".git"), join(dir, "gd\uFFFD"), { recursive: true });
      rmSync(pack, { recursive: true, force: true });
      symlinkSync(join(outer, ".git", "objects", "pack"), pack);
      renameSync(join(dir, ".git"), withBytes(join(dir, "gd"), 0xff));
      writeFileSync(join(dir, ".git"), Buffer.concat([Buffer.from("gitdir: "), withBytes("gd", 0xff), Buffer.from("\n")]));
      return dir;
    },
  };
  it.for(Object.entries(BYTE_DELIVERIES))("%s: refused, though plain git reads the other repository", ([, build], context) => {
    context.skip(Boolean(NO_BYTE_NAMES), NO_BYTE_NAMES || undefined);
    const { root, outer } = outerRepository();
    const target = build(root, outer);
    expect(setup(target, ...LOG)).toContain("theirs: generated");
    expect(() => runClientGit(target, LOG)).toThrow(LINK);
    expect(readAiAuthorshipHistory(target)).toMatchObject({ outcome: "not-read", cause: "refused", commitsExamined: 0 });
    expect(gitHistoryInput(target)).toMatchObject({ state: "refused", reason: expect.stringMatching(LINK) });
  });

  // 390-S3-1: `/proc/self/cwd` is the audited folder for git and the folder Harvey was started from for Harvey, so the
  // link leads nowhere here and into the other repository there.
  const PROC_LINKS: Record<string, readonly string[]> = { "the pack folder": ["objects/pack"], "the pack folder and the refs": ["objects/pack", "refs", "packed-refs"] };
  it.for(Object.entries(PROC_LINKS))("%s linked through git's own working directory: refused, though plain git reads the other repository", ([, links], context) => {
    context.skip(Boolean(NO_PROC), NO_PROC || undefined);
    const { root, outer } = outerRepository();
    const target = packedCopy(root, outer, "proc-links");
    setup(outer, "pack-refs", "--all");
    for (const link of links) {
      rmSync(join(target, ".git", link), { recursive: true, force: true });
      symlinkSync(`/proc/self/cwd/../outer/.git/${link}`, join(target, ".git", link));
      expect(existsSync(join(target, ".git", link)), link).toBe(false);
    }
    expect(setup(target, ...LOG)).toContain("theirs: generated");
    expect(() => runClientGit(target, LOG)).toThrow(/^client-git: the audited folder's git directory was not read to its end/);
    expect(readAiAuthorshipHistory(target)).toMatchObject({ outcome: "not-read", cause: "refused", commitsExamined: 0 });
    expect(gitHistoryInput(target)).toMatchObject({ state: "refused" });
  });

  it("reads a repository whose link is absolute, stays inside the folder and passes a name that only begins like /proc", () => {
    const { root, outer } = outerRepository();
    const target = packedCopy(root, outer, "proc-like");
    const pack = join(target, ".git", "objects", "pack");
    mkdirSync(join(target, "proc", "dev"), { recursive: true });
    renameSync(pack, join(target, "proc", "dev", "pack"));
    symlinkSync(join(target, "proc", "dev", "pack"), pack);
    expect(runClientGit(target, LOG).trim().split("\n")).toHaveLength(2);
  });

  // GitLab #3829: the link leads to a decoy inside the target from the folder Harvey was started from, and into the other
  // repository from the audited folder, where git runs. `above` is the target's path below the folder Harvey starts from.
  const STARTS: Record<string, { start: (root: string, target: string) => string; above: string }> = {
    "a folder inside the target": { start: (_root, target) => join(target, "a"), above: "" },
    "the folder holding the target": { start: (root) => join(root, "x"), above: "tgt/" },
    "a folder further above": { start: (root) => root, above: "x/tgt/" },
  };
  const NOT_TO_ITS_END = /^client-git: the audited folder's git directory was not read to its end/;
  /** `root/x/tgt`, a repository of its own, where `<above>decoy` is a harmless copy of its git directory from Harvey's starting folder and the other repository from the target. */
  const decoyTarget = (start: (root: string, target: string) => string, above: string): { root: string; target: string; from: string } => {
    const { root, outer } = outerRepository();
    mkdirSync(join(root, "x"));
    const target = packedCopy(root, outer, join("x", "tgt"));
    setup(outer, "pack-refs", "--all");
    setup(target, "pack-refs", "--all");
    mkdirSync(join(target, "a"));
    const from = start(root, target);
    cpSync(join(target, ".git"), join(from, `${above}decoy`), { recursive: true });
    mkdirSync(join(target, above), { recursive: true });
    symlinkSync(join(outer, ".git"), join(target, `${above}decoy`));
    return { root, target, from };
  };
  const startedFrom = (from: string, read: () => void): void => {
    const cwd = process.cwd();
    try {
      process.chdir(from);
      read();
    } finally {
      process.chdir(cwd);
    }
  };
  /** Runs `read` with a git that answers `count-objects` with `stores` as given, and hands every other command to the real one. */
  const olderGit = (root: string, stores: string[], read: () => void): void => {
    const real = (process.env.PATH ?? "").split(delimiter).map((dir) => join(dir, "git")).find((path) => existsSync(path))!;
    const bin = join(root, "bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "git"), `#!/bin/sh\ncase " $* " in *" count-objects "*) printf 'alternate: %s\\n' ${stores.map((store) => `'${store}'`).join(" ")} ;; *) exec '${real}' "$@" ;; esac\n`);
    chmodSync(join(bin, "git"), 0o755);
    withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` }, read);
  };
  const DECOY_ROWS = Object.entries(STARTS).flatMap(([start, where]) => Object.entries({ ...PROC_LINKS, "the pack folder, through a link in the working tree,": ["objects/pack"] }).map(([name, links]) => [name, start, where, links] as const));
  it.for(DECOY_ROWS)("%s linked through /proc/self/cwd to a decoy, Harvey started from %s: refused, though plain git reads the other repository", ([name, , { start, above }, links], context) => {
    context.skip(Boolean(NO_PROC), NO_PROC || undefined);
    const { target, from } = decoyTarget(start, above);
    for (const link of links) {
      const via = `/proc/self/cwd/${above}decoy/${link}`;
      rmSync(join(target, ".git", link), { recursive: true, force: true });
      if (name.includes("working tree")) symlinkSync(via, join(target, "hop"));
      symlinkSync(name.includes("working tree") ? "../../hop" : via, join(target, ".git", link));
    }
    expect(setup(target, ...LOG)).toContain("theirs: generated");
    startedFrom(from, () => {
      expect(existsSync(join(target, ".git", links[0]!))).toBe(true);
      expect(() => runClientGit(target, LOG)).toThrow(NOT_TO_ITS_END);
    });
  });

  // 390-S5-1: git 2.34.1 prints an alternates store as the file wrote it, and git 2.43.0 prints it resolved, so the rows run with a stand-in that
  // answers the one question as the older git does (MEASURED 2026-12-27 on both) and passes every other command on.
  const STORE_LINES: Record<string, { build: (target: string, via: string) => string; printed: (target: string, via: string) => string[] }> = {
    "an absolute line through /proc/self/cwd": { build: (_target, via) => `${via}/objects`, printed: (_target, via) => [`${via}/objects`] },
    "an absolute line through /proc/thread-self/cwd": { build: (_target, via) => `${via.replace("/self/", "/thread-self/")}/objects`, printed: (_target, via) => [`${via.replace("/self/", "/thread-self/")}/objects`] },
    "a relative line through a link in the working tree": { build: (target, via) => { symlinkSync(via, join(target, "hop")); return "../../hop/objects"; }, printed: (target) => [join(target, "hop", "objects")] },
    "a relative line through a linked hooks folder": { build: (target, via) => { rmSync(join(target, ".git", "hooks"), { recursive: true, force: true }); symlinkSync(via, join(target, ".git", "hooks")); return "../hooks/objects"; }, printed: (target) => [join(target, ".git", "hooks", "objects")] },
    "a nested alternates file": {
      build: (target, via) => { mkdirSync(join(target, "store", "info"), { recursive: true }); writeFileSync(join(target, "store", "info", "alternates"), `${via}/objects\n`); return join(target, "store"); },
      printed: (target, via) => [join(target, "store"), `${via}/objects`],
    },
  };
  const STORE_ROWS = Object.entries(STARTS).flatMap(([start, where]) => Object.entries(STORE_LINES).map(([name, line]) => [name, start, where, line] as const));
  it.for(STORE_ROWS)("alternates, %s to a decoy, Harvey started from %s, with a git that prints the store unresolved: refused", ([, , { start, above }, { build, printed }], context) => {
    context.skip(Boolean(NO_PROC), NO_PROC || undefined);
    const { root, target, from } = decoyTarget(start, above);
    const via = `/proc/self/cwd/${above}decoy`;
    writeFileSync(join(target, ".git", "objects", "info", "alternates"), `${build(target, via)}\n`);
    olderGit(root, printed(target, via), () => startedFrom(from, () => expect(() => runClientGit(target, LOG)).toThrow(UNPLACED)));
  });

  it("reads a repository whose alternates stay inside the folder, with a git that prints the stores unresolved", () => {
    const { root, outer } = outerRepository();
    const target = packedCopy(root, outer, "alt-inside");
    mkdirSync(join(target, "store", "info"), { recursive: true });
    mkdirSync(join(target, "second"));
    symlinkSync("store", join(target, "hop"));
    renameSync(join(target, ".git", "objects", "pack"), join(target, "second", "pack"));
    writeFileSync(join(target, "store", "info", "alternates"), `${join(target, "second")}\n`);
    writeFileSync(join(target, ".git", "objects", "info", "alternates"), "../../hop\n");
    olderGit(root, [join(target, "hop"), join(target, "second")], () => expect(runClientGit(target, LOG).trim().split("\n")).toHaveLength(2));
  });

  // 390-S5-2: the work of resolving links is counted over the whole check. Each of `links` links leads through one chain of
  // `chain` links padded with `pairs` `a/..` pairs: about 2 * pairs * chain steps a link (12,000 and 62,000), so all of them
  // pass the 1,000,000 a check may take. The first shape fits macOS; the second needs a link text of 4,078 bytes.
  const NO_LONG_LINKS: string | false = (() => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-long-link-"));
    try {
      symlinkSync(`${"a/../".repeat(815)}end`, join(dir, "long"));
      return false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENAMETOOLONG") throw error;
      return "this system refuses the long link text (on macOS a link text of 1,024 bytes gives ENAMETOOLONG, and stat through 33 links gives ELOOP)";
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  })();
  const PADDED_CHAINS: Record<string, { pairs: number; chain: number; links: number; skipped?: string | false }> = {
    "sized for macOS": { pairs: 200, chain: 30, links: 100 },
    "with the longest link text": { pairs: 815, chain: 38, links: 30, skipped: NO_LONG_LINKS },
  };
  it.for(Object.entries(PADDED_CHAINS))("stops at its count of path steps when many links share one padded chain %s", ([, { pairs, chain: length, links, skipped }], context) => {
    context.skip(Boolean(skipped), skipped || undefined);
    const { root, outer } = outerRepository();
    const target = packedCopy(root, outer, "padded");
    const chain = join(target, "chain");
    mkdirSync(join(chain, "a"), { recursive: true });
    writeFileSync(join(chain, "end"), "");
    for (let link = 0; link < length; link += 1) symlinkSync(`${"a/../".repeat(pairs)}${link === length - 1 ? "end" : `l${link + 1}`}`, join(chain, `l${link}`));
    symlinkSync("../../chain/l0", join(target, ".git", "info", "k0"));
    expect(runClientGit(target, LOG).trim().split("\n"), "one such link is read").toHaveLength(2);
    for (let link = 1; link < links; link += 1) symlinkSync("../../chain/l0", join(target, ".git", "info", `k${link}`));
    expect(() => runClientGit(target, LOG)).toThrow(NOT_TO_ITS_END);
  });

  it("reads a repository with 20,000 links that stay inside, far below that count", () => {
    const { root, outer } = outerRepository();
    const target = packedCopy(root, outer, "many-links");
    for (let link = 0; link < 20_000; link += 1) symlinkSync("../../theirs.ts", join(target, ".git", "info", `k${link}`));
    expect(runClientGit(target, LOG).trim().split("\n")).toHaveLength(2);
  });

  it("reads a repository whose own names are not UTF-8, and does not clone one through a decoded path", (context) => {
    context.skip(Boolean(NO_BYTE_NAMES), NO_BYTE_NAMES || undefined);
    const { root, outer } = outerRepository();
    const dir = packedCopy(root, outer, "own-bytes");
    writeFileSync(withBytes(join(dir, ".git", "refs", "heads", "b"), 0xff), readFileSync(join(dir, ".git", "refs", "heads", readNamesSafe(join(dir, ".git", "refs", "heads"))[0]!)));
    expect(runClientGit(dir, LOG).trim().split("\n")).toHaveLength(2);
    // The clean git directory's name is not UTF-8; the one its decoded name points at leads outside.
    const pack = join(dir, "gd\uFFFD", "objects", "pack");
    cpSync(join(dir, ".git"), join(dir, "gd\uFFFD"), { recursive: true });
    rmSync(pack, { recursive: true, force: true });
    symlinkSync(join(outer, ".git", "objects", "pack"), pack);
    renameSync(join(dir, ".git"), withBytes(join(dir, "gd"), 0xff));
    writeFileSync(join(dir, ".git"), Buffer.concat([Buffer.from("gitdir: "), withBytes("gd", 0xff), Buffer.from("\n")]));
    expect(runClientGit(dir, LOG).trim().split("\n")).toHaveLength(2);
    expect(() => cloneClientRepository(dir, join(root, "clone"))).toThrow(/is not UTF-8, so a clone would be made from another path/);
    expect(existsSync(join(root, "clone"))).toBe(false);
  });

  // 390-S2-2: the check refuses the crafted index for the gits a clone or a scanner starts; the setting covers the launcher's own.
  it("lets no launcher child read a multi-pack index, and reads a repository that has an ordinary one", () => {
    const { root, outer } = outerRepository();
    const crafted = craftedIndex(root, outer);
    expect(setup(crafted, ...LOG)).toContain("theirs: generated");
    const config = Object.fromEntries(OVERRIDES);
    expect(config["core.multiPackIndex"]).toBe("false");
    expect(() => setup(crafted, "-c", `core.multiPackIndex=${config["core.multiPackIndex"]}`, ...LOG)).toThrow(/bad object HEAD/);
    // `outer` holds the ordinary index craftedIndex wrote.
    expect(existsSync(join(outer, ".git", "objects", "pack", "multi-pack-index"))).toBe(true);
    expect(runClientGit(outer, LOG).trim().split("\n")).toHaveLength(2);
    // One that counts more names than it holds is refused: the bytes after the list read as names, or run out.
    const path = join(outer, ".git", "objects", "pack", "multi-pack-index");
    const cut = Buffer.from(readFileSync(path));
    cut.writeUInt32BE(1_000_000, 8);
    chmodSync(path, 0o644);
    writeFileSync(path, cut);
    expect(() => runClientGit(outer, LOG)).toThrow(/a multi-pack index in the audited folder's object store|git directory was not read to its end/);
  });

  // 390-R2-1: git reads no commit from the hooks or the LFS files, and an operator's template folder links hooks into every clone.
  it.each([
    ["a hook that is a link", (git: string, elsewhere: string) => { mkdirSync(join(git, "hooks"), { recursive: true }); symlinkSync(join(elsewhere, "pre-commit"), join(git, "hooks", "pre-commit")); }],
    ["a hooks folder that is a link", (git: string, elsewhere: string) => { rmSync(join(git, "hooks"), { recursive: true, force: true }); symlinkSync(elsewhere, join(git, "hooks")); }],
    ["an lfs folder that is a link", (git: string, elsewhere: string) => symlinkSync(elsewhere, join(git, "lfs"))],
  ] as const)("reads a repository with %s to a place outside the folder, but not a folder of that name under refs", (_name, link) => {
    const { root, outer } = outerRepository();
    const elsewhere = join(root, "elsewhere");
    mkdirSync(elsewhere);
    writeFileSync(join(elsewhere, "pre-commit"), "#!/bin/sh\nexit 0\n");
    link(join(outer, ".git"), elsewhere);
    expect(runClientGit(outer, LOG).trim().split("\n")).toHaveLength(2);
    expect(readAiAuthorshipHistory(outer)).toMatchObject({ outcome: "read", commitsExamined: 2 });
    expect(gitHistoryInput(outer)).toEqual({ state: "root" });
    for (const name of ["hooks", "lfs"]) {
      const under = join(outer, ".git", "refs", "heads", name);
      symlinkSync(elsewhere, under);
      expect(() => runClientGit(outer, LOG), name).toThrow(LINK);
      rmSync(under);
    }
  });

  it("reads a repository in a folder with an accent that borrows from a store inside it, and one with thousands of stray pack files", () => {
    const { root, outer } = outerRepository();
    const accent = join(root, "caf\u00e9");
    setup(root, "clone", "-q", "--no-hardlinks", outer, accent);
    mkdirSync(join(accent, "spare"));
    writeFileSync(join(accent, ".git", "objects", "info", "alternates"), `${join(accent, "spare")}\n`);
    expect(runClientGit(accent, LOG).trim().split("\n")).toHaveLength(2);
    // Each stray file is one warning of count-objects, over 1 MiB of them in all.
    const pack = join(accent, ".git", "objects", "pack");
    for (let index = 0; index < 6_000; index++) writeFileSync(join(pack, `stray-${"x".repeat(180)}-${index}`), "");
    expect(runClientGit(accent, LOG).trim().split("\n")).toHaveLength(2);
  });

  it("M3's reduced-tier churn log stops with the reason and prints none of the other repository's files", () => {
    const { root, outer } = outerRepository();
    const target = DELIVERIES["a .git file pointing at it"]!.build(root, outer);
    const path = (process.env.PATH ?? "").split(delimiter).filter((dir) => dir && !existsSync(join(dir, "vitals_cli.py"))).join(delimiter);
    const run = spawnSync(TSX, [join(PROJECT_ROOT, "src", "cli", "hotspot-scan.ts"), target], { cwd: PROJECT_ROOT, encoding: "utf8", env: cleanCiEnv({ HOME: root, PATH: path }), timeout: 120_000 });
    expect(run.status, run.stderr).toBe(1);
    expect(run.stderr).toMatch(REDIRECTED);
    expect(`${run.stdout}${run.stderr}`).not.toContain("theirs.ts");
    expect(`${run.stdout}${run.stderr}`).not.toContain("delivered/app.ts");
  });

  it("reads a repository of its own, a git directory inside the folder a .git file names, and alternates inside the folder", () => {
    const { root, outer } = outerRepository();
    expect(runClientGit(outer, LOG).trim().split("\n")).toEqual(["theirs: generated", "theirs: first"]);
    expect(readAiAuthorshipHistory(outer)).toMatchObject({ outcome: "read", commitsExamined: 2 });
    // A `.git` file is not refused for being a file: only for where it points.
    const moved = join(root, "moved");
    setup(root, "clone", "-q", "--no-hardlinks", outer, moved);
    renameSync(join(moved, ".git"), join(moved, ".gitdata"));
    writeFileSync(join(moved, ".git"), "gitdir: .gitdata\n");
    expect(runClientGit(moved, LOG).trim().split("\n")).toHaveLength(2);
    // An alternates file naming a store inside the folder, and one naming a store that is not there, are read past as git reads them.
    mkdirSync(join(moved, "spare-objects"));
    writeFileSync(join(moved, ".gitdata", "objects", "info", "alternates"), `${join(moved, "spare-objects")}\n../../missing-objects\n`);
    expect(runClientGit(moved, LOG).trim().split("\n")).toHaveLength(2);
    writeFileSync(join(moved, ".gitdata", "objects", "info", "alternates"), `${join(moved, "spare-objects")}\n`);
    mkdirSync(join(moved, "spare-objects", "info"));
    writeFileSync(join(moved, "spare-objects", "info", "alternates"), `${join(outer, ".git", "objects")}\n`);
    expect(() => runClientGit(moved, LOG)).toThrow(REDIRECTED);
  });

  it("reads a linked worktree, and a folder inside a repository, only when the run names that repository as reviewed", () => {
    const { root, outer } = outerRepository();
    const worktree = DELIVERIES["a linked worktree of it"]!.build(root, outer);
    const inside = join(outer, "delivered");
    const stranger = join(root, "stranger");
    mkdirSync(stranger);
    setup(stranger, "init", "-q");
    for (const target of [worktree, inside]) {
      expect(() => runClientGit(target, LOG), target).toThrow(/client-git: /);
      // Naming some other repository reviews nothing here.
      expect(() => withEnv({ HARVEY_REVIEWED_REPOSITORY: stranger }, () => runClientGit(target, LOG)), target).toThrow(/client-git: /);
      expect(() => withEnv({ HARVEY_REVIEWED_REPOSITORY: "outer" }, () => runClientGit(target, LOG)), target).toThrow(/client-git: /);
      expect(withEnv({ HARVEY_REVIEWED_REPOSITORY: outer }, () => runClientGit(target, LOG)).trim().split("\n"), target).toEqual(["theirs: generated", "theirs: first"]);
    }
    expect(withEnv({ HARVEY_REVIEWED_REPOSITORY: outer }, () => readAiAuthorshipHistory(inside))).toMatchObject({ outcome: "read", commitsExamined: 2 });
    // Naming a repository names its own git directory: another repository nested in its working tree is not read under its name.
    const nested = join(outer, "nested");
    mkdirSync(nested);
    setup(nested, "init", "-q");
    writeFileSync(join(nested, "n.ts"), "export const n = 1;\n");
    setup(nested, "add", "-A");
    setup(nested, "commit", "-qm", "nested: a third repository");
    const pointing = plainFolder(outer, "pointing");
    writeFileSync(join(pointing, ".git"), `gitdir: ${join(nested, ".git")}\n`);
    expect(() => withEnv({ HARVEY_REVIEWED_REPOSITORY: outer }, () => runClientGit(pointing, LOG))).toThrow(REDIRECTED);
    // A link below the git directory that stays inside the folder is the folder's own data, and is read.
    const own = packedCopy(root, outer, "own-links");
    renameSync(join(own, ".git", "objects", "pack"), join(own, "packs"));
    symlinkSync(join(own, "packs"), join(own, ".git", "objects", "pack"));
    expect(runClientGit(own, LOG).trim().split("\n")).toHaveLength(2);
    // A folder whose name ends in a blank is placed like any other.
    const blank = join(root, "ends in a blank ");
    setup(root, "clone", "-q", "--no-hardlinks", outer, blank);
    expect(runClientGit(blank, LOG).trim().split("\n")).toHaveLength(2);
  });

  it("gives no child the parent's variables that point git at another repository", () => {
    const { root, outer } = outerRepository();
    const plain = plainFolder(root, "plain");
    const redirect = { GIT_DIR: join(outer, ".git"), GIT_WORK_TREE: plain, GIT_COMMON_DIR: join(outer, ".git"), GIT_OBJECT_DIRECTORY: join(outer, ".git", "objects"), GIT_ALTERNATE_OBJECT_DIRECTORIES: join(outer, ".git", "objects"), GIT_INDEX_FILE: join(outer, ".git", "index"), GIT_NAMESPACE: "x" };
    withEnv(redirect, () => {
      expect(() => runClientGit(plain, LOG)).toThrow(/not a git repository/);
      expect(readAiAuthorshipHistory(plain)).toMatchObject({ outcome: "not-read", cause: "no-git" });
    });
  });

  it("lets a work-tree inventory read use the repository that holds the folder, and no history command with it", () => {
    const { outer } = outerRepository();
    const inside = join(outer, "delivered");
    expect(runClientGit(inside, ["ls-files", "-z"], { repository: "work-tree-inventory" }).split("\0").filter(Boolean)).toEqual(["app.ts"]);
    const scope = resolveScanScope(inside);
    try {
      expect(scope.gitRefusal).toBeUndefined();
      expect(readNamesSafe(scope.scanDir)).toEqual(["app.ts"]);
    } finally {
      scope.cleanup();
    }
    // No commit of that repository is read with it: no history, no commit id, no comparison with a commit.
    for (const args of [LOG, ["rev-list", "--count", "HEAD"], ["rev-parse", "HEAD"], ["rev-parse", "--is-inside-work-tree", "HEAD"], ["diff-index", "HEAD"], ["status", "--porcelain"]]) {
      expect(() => runClientGit(inside, args, { repository: "work-tree-inventory" }), args.join(" ")).toThrow(/is not a work-tree inventory read/);
    }
  });

  // The rule is in the launcher, so a new reader gets it without asking. What can go around it is the inventory option,
  // and every caller that passes it is listed here with what it reads.
  it("lists every caller of the work-tree inventory option", () => {
    const REVIEWED_INVENTORY: Record<string, number> = {
      // Which files git tracks under the target, to mirror them into the scan's copy: rev-parse --is-inside-work-tree, ls-files.
      "src/scan/scan-scope.ts": 1,
      // The same membership question for the verified source copy: rev-parse, ls-files.
      "src/cli/verified-source-policy.ts": 1,
      // Which files git tracks under the target, so the M6 packet takes from a build folder what that copy holds: ls-files.
      "src/cli/simplify-scan.ts": 1,
      // The fix tier's two guards against Harvey being its own target: rev-parse --git-common-dir of the target and of Harvey's own folder.
      "src/fix/execute.ts": 1,
      "src/fix/transport.ts": 1,
    };
    const { code } = firstPartyFiles(PROJECT_ROOT);
    const found = Object.fromEntries(code.filter((path) => path !== LAUNCHER && !/\.test\.[cm]?tsx?$/.test(path))
      .map((path) => [path, readFileSync(resolve(PROJECT_ROOT, path), "utf8").split("work-tree-inventory").length - 1] as const).filter(([, count]) => count > 0));
    expect(found).toEqual(REVIEWED_INVENTORY);
    const launcher = readFileSync(resolve(PROJECT_ROOT, LAUNCHER), "utf8");
    // The check sits in the one function that prepares every client-checkout command, and the option's list names no command that reads a commit.
    expect(launcher).toMatch(/function prepare\([^]*?ownRepositoryRefusal\(root, env\)[^]*?\n}\n/);
    expect(/const INVENTORY_READS: readonly string\[\] = \[([^\]]*)\]/.exec(launcher)?.[1]).toBe('"rev-parse --is-inside-work-tree", "rev-parse --show-toplevel", "rev-parse --git-common-dir", "ls-files"');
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
  "src/cli/dry-run.ts#buildScratchTarget": { count: 5, reason: `${HARVEY_CREATED}: git init over a copy of --target that takes no .git entry at any depth (src/cli/dry-run.test.ts), whatever directory --target names` },
  "src/cli/dry-run.ts#generateDryRun": { count: 1, reason: `${HARVEY_CREATED}: write-tree in the repository buildScratchTarget initialised, which holds no .git of the target` },
  "src/cli/environment-dependency-census.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/cli/escape-rate.ts#<module>": { count: 1, reason: `${HARVEY_REPO}: merge counts on origin/main` },
  "src/cli/genai-admission-census.ts#<module>": { count: 4, reason: `${HARVEY_CREATED}: init, remote add, the pinned fetch and its log; the --local checkout's log goes through src/client-git.ts` },
  "src/cli/genai-admission-census.ts#tallyFor": { count: 6, reason: `${HARVEY_CREATED}: the pinned full-history clone and its blame` },
  "src/cli/path-scope-census.ts#git": { count: 1, reason: HARVEY_REPO },
  "src/cli/review-replay.ts#git": { count: 1, reason: `${HARVEY_REPO}: a checkout of Harvey at a replay case's commits` },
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
  "src/fix/transport.ts#gitCommonDir": { count: 1, reason: `${VIA_LAUNCHER} (rev-parse --git-common-dir)` },
  "src/fix/transport.ts#pushFixBranch": { count: 1, reason: "the client's checkout, handed to this file's default runner, which pushes through src/client-git.ts pushClientCommit: from a clone Harvey makes, over https or ssh only, with the operator's credentials and none of the client's configuration (GitLab #2413)" },
  "src/guard-mutation-shards.ts#executeShard": { count: 3, reason: `${HARVEY_REPO}: a shared clone of Harvey's own checkout, hooksPath /dev/null` },
  "src/guard-mutation-shards.ts#runGuardMutationShards": { count: 2, reason: HARVEY_REPO },
  "src/heavy-test-plan.mjs#main": { count: 3, reason: HARVEY_REPO },
  "src/history-publication-inspection.ts#git": { count: 1, reason: `${HARVEY_REPO}: the history Harvey is about to publish (GitLab #1378)` },
  "src/history-publication-inspection.ts#readObjects": { count: 1, reason: `${HARVEY_REPO}: cat-file --batch of the history Harvey is about to publish` },
  "src/local-verify.ts#changedPaths": { count: 2, reason: HARVEY_REPO },
  "src/local-verify.ts#main": { count: 1, reason: HARVEY_REPO },
  "src/prepush.ts#git": { count: 1, reason: `${HARVEY_REPO}: the merge base, the common directory and core.hooksPath of the checkout being pushed or installed into (GitLab #3779)` },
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
  "tools/sample-app-history.mjs#run": { count: 1, reason: `${HARVEY_REPO} (read only: status and ls-files of the sample app's folder) and ${HARVEY_CREATED} (init, add, commit and rm of the generated history), every child with an environment built from nothing, no hooks, no template and no global or system configuration (tools/sample-app-history.test.ts)` },
  "tools/sample-neutral-root.mjs#main": { count: 1, reason: `${HARVEY_REPO} (read only: rev-parse HEAD before copying its tracked files into the neutral-root container, GitLab#3118)` },
  "tools/sample-neutral-root.mjs#tar": { count: 1, reason: `${HARVEY_REPO} (read only: git archive of HEAD's tracked files for the neutral-root image and container, GitLab#3118)` },
};
/** Rule 2: shell, CI YAML and Python files, with the number of lines that start git. */
const REVIEWED_TEXT: Review = {
  ".github/workflows/ci.yml": { count: 1, reason: `${CI}: lists the files a pull request changed in the job's own checkout, to decide whether the runtime-feed check runs (GitLab #2721), against the base test-deps diff-base prints, which fails the job when none resolves (GitLab #2722)` },
  ".github/workflows/epic-builder-web.yml": { count: 1, reason: `${CI}: lists the files a pull request's merge commit changed against its first parent in the job's own checkout, to decide whether the epic-builder-web build runs (GitLab#2876)` },
  ".github/actions/prepare/action.yml": { count: 1, reason: `${CI}: one url rewrite in the job's own global configuration (GitLab #2721); the comparison base is read from the event payload since GitLab #2722` },
  ".gitlab-ci.yml": { count: 4, reason: `${CI}: url rewrites in the job's own global configuration` },
  "ci/gitlab/bootstrap-runtime.sh": { count: 1, reason: `${CI}: git is named in the list of binaries the runtime must have; nothing is run in a repository` },
  "ci/gitlab/deploy-production.sh": { count: 1, reason: CI },
  "ci/gitlab/effectiveness-digest-gate.sh": { count: 1, reason: `${CI}: lists the files a merge request changed in the job's own checkout` },
  "ci/gitlab/empty-store-install-falsifier.sh": { count: 2, reason: CI },
  "ci/gitlab/install-vitals.sh": { count: 3, reason: `${CI}: a pinned clone of Vitals the job makes itself` },
  "ci/gitlab/prepare-unprivileged.sh": { count: 1, reason: CI },
  "ci/gitlab/run-genai-census.sh": { count: 3, reason: `${CI}: two throwaway repositories in temporary directories, made by one helper, that the planted-failure control and its twin census (GitLab#2879)` },
  "ci/gitlab/run-heavy-shard.sh": { count: 3, reason: CI },
  "ci/gitlab/run-scored-source-gates.sh": { count: 3, reason: CI },
  "src/__fixtures__/vitals-recapture/seed.py": { count: 4, reason: `${HARVEY_CREATED}: the corpus repository the seed builds itself` },
  "src/scan/rules/semgrep/secrets.yml": { count: 2, reason: "prose in two rule messages (`git history`), never a command" },
  "tools/corpus-pin-fetch-falsifier.sh": { count: 2, reason: `${HARVEY_CREATED}: an empty throwaway repository that fetches a corpus pin` },
  "tools/vercel-install-falsifier.sh": { count: 6, reason: `${HARVEY_REPO}: reads and archives a revision of the checkout the script sits in (GitLab #1902)` },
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

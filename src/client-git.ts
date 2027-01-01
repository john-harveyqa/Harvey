// GitLab #2348: the one place Harvey starts git with a client's checkout as the repository. A checkout delivered with
// its `.git` directory carries a `.git/config` the client wrote, and git runs commands that file names: core.fsmonitor
// on `status`, `ls-files` and `diff-index`, a filter driver's clean, smudge or process command, a diff driver's textconv
// or external command, hooks (files in `.git/hooks` or core.hooksPath, and since git 2.54 `hook.<name>.command` entries
// in the configuration itself), a signature program, and a partial clone's upload-pack or ssh command. MEASURED before
// this change (git 2.54.0) through the real hotspot-scan, static-detect and fix tier: each ran a planted marker command.
//
// Two rules:
//   1. In the client's own repository Harvey runs only commands that read (READS): rev-parse, ls-files, status,
//      diff-index, log, check-attr and rev-list. The review gate's runner (storedObjectsGit, GitLab #2639) also takes
//      GATE_READS in a checkout of Harvey's own repository, a diff only between two commits. Per githooks(5) the hook events are fired by commands that write the index (post-index-change),
//      update a reference (reference-transaction) or check out (post-checkout); none of these does, with optional locks
//      off. Anything that writes (checkout, apply, the fix commit) runs only in a repository this process cloned from the
//      client with cloneClientRepository: a clone copies no configuration, hook or include from its source.
//      The review gate's recomputed merge (automaticMergeDifference, GitLab #3495) writes only in a bare repository made for it.
//   2. Every git child here, read or write:
//      - has a deadline (deadlineMs, GitLab #4089), and one that passes it is refused with a reason, never read as empty;
//      - is refused unless the installed git is first shown to honour the overrides below (git 2.31 added the
//        GIT_CONFIG_COUNT channel; older git would ignore it silently and protect nothing);
//      - reads no system or global configuration and gets an empty HOME Harvey owns, so no operator file is reachable
//        through `~` and a client `~/` path expands harmlessly; the operator's own safe.directory entries and global
//        excludes file (data, never a program) are carried over expanded;
//      - gets OVERRIDES git ranks above any configuration file, plus, for every command the repository's own
//        configuration (with its includes, read in the same repository context the command runs in, by `git config`,
//        which runs none of them) names: an empty filter, diff or merge command, a disabled hook, a refused protocol;
//      - is refused when the client's core.worktree moves the working tree away from the checkout;
//      - in a client checkout, is refused unless the repository git resolves is the audited folder's own (GitLab #3114,
//        ownRepositoryRefusal): its top level is the folder, and its git directory, common directory, object store and
//        every alternate object store lie inside it, or inside the one repository the operator named as reviewed;
//      - runs only a reviewed subcommand, with the flags that keep a diff from an external diff or textconv and
//        diff-index out of submodules;
//      - gets an environment built here, never the parent's, so no HARVEY_* or engagement variable and no GIT_DIR,
//        GIT_EXEC_PATH or GIT_CONFIG_PARAMETERS from the parent reaches it;
//      - in the repository takes it as its working directory, so the folder's name is in no argv (GitLab #3660); a clone
//        starts in the filesystem root, outside its source.
// One child keeps the operator's configuration on purpose: the fix tier's live push (pushClientCommit), which needs the
// operator's credentials. It runs in a clone Harvey makes, so the client's configuration is not in play (GitLab #2413).
// So does the `remote -v` that push starts in the same clone, only when the push URL holds an encoded slash, to learn the
// URL the operator's rewrite rules give; its output is compared and never printed.
// The fix commit takes only the operator's name and email from it, read outside any repository (GitLab #2442).
// src/client-git.test.ts proves each with a marker command and fails on a git child started in first-party code
// anywhere but here, except where a reviewed row says the repository is Harvey's own or one Harvey created.
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { accessSync, closeSync, constants, existsSync, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, readlinkSync, readSync, realpathSync, rmSync, writeFileSync, type Stats } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import { clientChildEnv } from "./client-child-env.js";
import { isSpecialFile, readByteEntriesSafe, readRegularFileText, statSafe } from "./fs-walk.js";
import { gitRefusalSummary, pushLineWithoutClientText, withoutClientText } from "./scan/git-refusal.js";
import { redactSecretsWithoutQuotedValues } from "./secret-redact.js";
import { REMOVED_BY_LINE, redactTerminalLine, redactTerminalText } from "./terminal-controls.js";

const GIT = "git";
// 398-S2-1: a clone's upload-pack runs in the client's repository, and git strips GIT_CONFIG_COUNT from its environment,
// so none of OVERRIDES reaches it; settings given with -c travel in GIT_CONFIG_PARAMETERS, which upload-pack and any
// fetch it starts inherit. They do not close a partial clone's lazy fetch from there (GitLab #2421): protocol.allow is
// only the default for a protocol with no setting of its own, so a client `protocol.ext.allow=always` (or `file`, with a
// `remote.origin.uploadpack`) still lets that fetch run the program the client names. MEASURED 2026-12-01 on git 2.54.0
// with an upload-pack that lazy-fetches (GIT_NO_LAZY_FETCH=0): both ran through cloneClientRepository and
// checkoutClientCommit. An upload-pack with the CVE-2024-32465 fix does not lazy-fetch; with any other git, a source that
// names a promisor remote is not cloned (lazyFetchRefusal).
// `--strict` (408-S1-1): upload-pack serves exactly the git directory cloneSourceGitDir named, with no search of its own.
const UPLOAD_PACK = "git -c protocol.allow=never -c core.sshCommand=false -c core.fsmonitor=false upload-pack --strict";
const MINIMUM_GIT: readonly [number, number] = [2, 31];
/** The first release of each maintenance line whose upload-pack refuses to lazy-fetch (CVE-2024-32465, 2024-05-14); every line after 2.45 has it. */
const LAZY_FETCH_FIXED: Readonly<Record<string, number>> = { "2.39": 4, "2.40": 2, "2.41": 1, "2.42": 2, "2.43": 4, "2.44": 1, "2.45": 1 };

/** Settings git ranks above every configuration file (the environment pairs lose only to `git -c`, which only Harvey passes). */
export const OVERRIDES: readonly (readonly [string, string])[] = [
  ["core.fsmonitor", "false"],
  // Not commands. A client-supplied index can carry an untracked cache that hides files from status; and a path is
  // printed as its own UTF-8 bytes, not quoted octal, so a line-based reader (the reduced tier's churn log) matches a
  // non-ASCII file name instead of dropping it.
  ["core.untrackedCache", "false"],
  ["core.quotePath", "false"],
  // 390-S2-2: a multi-pack index holds pack names git joins to the pack folder without refusing `..`, so a crafted one
  // opens a pack anywhere on the machine. git then reads each pack's own index, which an ordinary repository keeps.
  ["core.multiPackIndex", "false"],
  ["core.hooksPath", "/dev/null"],
  ["core.pager", "cat"],
  ["core.editor", ":"],
  ["sequence.editor", ":"],
  ["core.askPass", ""],
  ["core.sshCommand", "false"],
  ["core.gitProxy", ""],
  ["core.alternateRefsCommand", ""],
  ["credential.helper", ""],
  // Every transport refused, and a client `protocol.<name>.allow` is overridden by name below: a partial clone's lazy
  // fetch would otherwise reach the client's remote (its uploadpack, its sshCommand) to read a missing object.
  ["protocol.allow", "never"],
  ["diff.external", ""],
  ["diff.submodule", "short"],
  ["diff.ignoreSubmodules", "all"],
  ["status.submoduleSummary", "false"],
  ["submodule.recurse", "false"],
  ["log.showSignature", "false"],
  ["gpg.program", "false"],
  ["gpg.openpgp.program", "false"],
  ["gpg.x509.program", "false"],
  ["gpg.ssh.program", "false"],
  ["gc.auto", "0"],
  ["maintenance.auto", "false"],
];

/**
 * The keys a client names its own commands under (each one its configuration sets is neutralised), and the two it can
 * redirect a command with: core.worktree (checked against the checkout) and core.excludesfile (the client's own, then
 * kept instead of the operator's). git prints section and variable names in lower case. A name may be empty (495-S1-1):
 * `[filter ""] clean = …` is the driver a `filter=` attribute with no value selects, and `[hook ""]` a configured hook,
 * and git runs either; MEASURED on git 2.54.0 through status, `log -p` and `hook run`.
 */
const NAMED_KEYS = "^((filter|diff|merge)\\..*\\.(clean|smudge|process|required|command|textconv|driver)|protocol\\..*\\.allow|hook\\..*\\.(command|event|enabled)|core\\.(worktree|excludesfile))$";
/**
 * 35-S1-1: the review gate's runner also empties a diff driver's `algorithm`, which outranks `diff.algorithm` (git 2.42
 * and later) and so chose the alignment range-diff's own log printed; MEASURED on git 2.54.0, an empty value leaves
 * GATE_TEXT's `diff.algorithm` in force. A client checkout keeps its drivers' algorithms.
 */
const GATE_NAMED_KEYS = "^((filter|diff|merge)\\..*\\.(clean|smudge|process|required|command|textconv|driver)|diff\\..*\\.algorithm|protocol\\..*\\.allow|hook\\..*\\.(command|event|enabled)|core\\.(worktree|excludesfile))$";

/** Subcommands that only read; they may run in the client's own repository. The flags follow the subcommand's name. */
const READS: Readonly<Record<string, readonly string[]>> = {
  "rev-parse": [],
  "ls-files": [],
  status: [],
  "diff-index": ["--ignore-submodules=all"],
  log: ["--no-ext-diff", "--no-textconv"],
  "check-attr": [],
  // GitLab #2420: the fix tier's check that a commit's whole tree is present (`--objects --missing=print`).
  "rev-list": [],
};
/**
 * GitLab #2639: the review gate's further reads of a checkout of Harvey's own repository, accepted by storedObjectsGit
 * only, never in a client's checkout (495-R1-1). range-diff takes the two flags for its own diff; the `log` it starts for
 * each range does not, and its textconv is stopped by the overrides. A diff must compare two commits (gateDiffRefusal):
 * one against the working tree rewrites the index, even with optional locks off. `--ignore-submodules=none` (495-R3-3):
 * a `submodule.<name>.ignore`, in the configuration or the checkout's .gitmodules, hid a submodule pointer change from
 * the diff, and only the command line ranks above it.
 */
const GATE_READS: Readonly<Record<string, readonly string[]>> = {
  ...READS,
  "merge-base": [],
  "ls-tree": [],
  "cat-file": [],
  // 35-S1-1: on the command line the algorithm outranks a diff driver's own (MEASURED on git 2.54.0).
  diff: ["--no-ext-diff", "--no-textconv", "--ignore-submodules=none", "--diff-algorithm=myers"],
  "range-diff": ["--no-ext-diff", "--no-textconv"],
};
/** Subcommands that write; they run only in a repository this process cloned (cloneClientRepository). */
const WRITES: Readonly<Record<string, readonly string[]>> = {
  checkout: [],
  apply: [],
  // GitLab #2442: the fix commit (buildFixCommit), made on an index file of its own. commit-tree fires no hook.
  "read-tree": [],
  "write-tree": [],
  "commit-tree": ["--no-gpg-sign"],
};

// Neither can make git run anything: GIT_CEILING_DIRECTORIES only stops repository discovery early, and git's own
// ownership test hook only makes it refuse a repository (src/scan/git-refusal-disclosure.test.ts drives the refusal
// disclosure through it).
const PASSED_VARIABLES = ["TMPDIR", "TZ", "GIT_CEILING_DIRECTORIES", "GIT_TEST_ASSUME_DIFFERENT_OWNER"] as const;
const neutralCwd = (): string => parse(process.execPath).root;

/**
 * GitLab #4089: git opens files of a repository by name (a loose ref, .gitignore, .gitattributes, a nested .git/HEAD, a
 * file its configuration names) and waits for ever on a FIFO there, and no list of names covers them all. So every git
 * child started for a checkout is killed after this long, and its caller gets a refusal, never an empty answer. The
 * operator raises it for a repository whose history takes longer to read.
 */
const GIT_DEADLINE_VARIABLE = "HARVEY_GIT_DEADLINE_SECONDS";
const GIT_DEADLINE_SECONDS = 300;
/** A command that passed its deadline here, by working directory and argv, with that deadline: asked again, it is refused without a second wait. */
const EXPIRED = new Map<string, number>();

function deadlineMs(): number {
  const raw = process.env[GIT_DEADLINE_VARIABLE];
  if (!raw) return GIT_DEADLINE_SECONDS * 1000;
  const seconds = Number(raw);
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > 86_400) throw new Error(`client-git: ${GIT_DEADLINE_VARIABLE} is not a whole number of seconds from 1 to 86400`);
  return seconds * 1000;
}

/** What a child that passed its deadline is thrown as: a refusal like any other of the launcher's (ownRepositoryRefusalKind), so each caller discloses it. The reason names no path. */
function deadlineError(child: string, ms: number, requested: string = child): Error {
  const which = requested === child ? "" : ` while preparing \`git ${requested}\``;
  const reason = `client-git: \`git ${child}\` did not finish within ${ms / 1000} s${which}, so Harvey stopped it and what \`git ${requested}\` reads is not assessed (a named pipe, socket or device where git reads a file makes it wait for ever)`;
  return Object.assign(new Error(reason), { code: "ETIMEDOUT", ownRepository: "redirected", gitDeadline: { child, ms } });
}
const deadlineOf = (error: unknown): { child: string; ms: number } | undefined => (error as { gitDeadline?: { child: string; ms: number } } | null)?.gitDeadline;

/** Whether `error` is a git child of this launcher passing its deadline, for a caller that otherwise reads a failed command as an empty answer. */
export function gitDeadlinePassed(error: unknown): boolean {
  return deadlineOf(error) !== undefined;
}

function absolutePathEntries(path: string | undefined): string {
  return (path ?? "").split(delimiter).filter((entry) => entry !== "" && isAbsolute(entry)).join(delimiter);
}

interface OperatorGit {
  home: string;
  safeDirectories: readonly string[];
  excludesFile?: string;
  refusal?: string;
  /** Set with `refusal` when this git is shown not to honour the overrides; absent when that is not known (GitLab #4126). */
  notHonoured?: true;
  /** Why the operator's own settings were not read (GitLab #4110). A scanner's git takes none of them, so it is not `refusal`. */
  unread?: string;
  version?: readonly [number, number, number];
  /** Whether its upload-pack lazy-fetches (uploadPackLazyFetch); `fallback` is why the version rule answered instead of the probe. */
  lazyFetch?: { lazy: boolean; fallback?: string };
}
/** What is read from the operator's own git, once for each value of the variables that choose that git and its configuration. */
const OPERATOR: Record<string, OperatorGit> = {};
/** Repositories this process cloned from a client checkout: the only ones a writing subcommand may run in. */
const OWN_CLONES: string[] = [];

// A missing git is thrown as git's own ENOENT, which callers read as "no repository"; any other failure is no answer.
const operatorRead = (args: string[], failed?: (how: string) => void): string | undefined => {
  try {
    return execFileSync(GIT, args, { cwd: neutralCwd(), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  } catch (error) {
    if ((error as { code?: unknown }).code === "ENOENT") throw error;
    failed?.(readFailure(error));
    return undefined;
  }
};

/** How a git child failed: its exit status, or else the spawn error code or the signal that ended it. */
function readFailure(error: unknown): string {
  const { status, code, signal } = error as { status?: unknown; code?: unknown; signal?: unknown };
  return typeof status === "number" ? `git exited ${status}` : String(code ?? signal ?? "error");
}

/**
 * The operator's safe.directory entries and global excludes file, expanded (`--type=path`) in the operator's own
 * environment outside any repository, and an empty HOME for the children; then the proof that this git honours the
 * override channel: its version, and core.hooksPath reading back as the override sets it.
 */
function operatorGit(): OperatorGit {
  const key = JSON.stringify(["PATH", "HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"].map((name) => process.env[name]));
  const known = OPERATOR[key];
  if (known) return known;
  // `config --get` exits 1 for an unset key; a read that failed any other way is no answer, not "not set" (GitLab #4110).
  let unreadSetting: string | undefined;
  const setting = (key: string, ...flags: string[]): string | undefined => operatorRead(["config", "--type=path", ...flags, key], (how) => {
    if (how !== "git exited 1") unreadSetting ??= `git config ${flags.at(-1)} ${key}: ${how}`;
  });
  const safeDirectories = (setting("safe.directory", "--null", "--get-all") ?? "").split("\0").filter(Boolean);
  // GitLab #2439: callers read ENOENT as "no git installed", so a missing TMPDIR must not reach them as one.
  let home: string;
  try {
    home = mkdtempSync(join(tmpdir(), "harvey-git-home-"));
  } catch (error) {
    const { code, syscall } = error as { code?: unknown; syscall?: unknown };
    throw new Error(`client-git: the empty HOME for git's children was not made (${String(code ?? "error")} from ${String(syscall ?? "mkdtemp")} in the temporary folder); Harvey runs no git command in a client checkout without it`);
  }
  // One exit handler removes every HOME made here, however many keys the process sees.
  if (Object.keys(OPERATOR).length === 0) process.once("exit", () => {
    for (const { home } of Object.values(OPERATOR)) rmSync(home, { recursive: true, force: true });
  });
  const configured = setting("core.excludesFile", "--get")?.trim();
  const xdg = join(process.env.XDG_CONFIG_HOME || join(process.env.HOME ?? "", ".config"), "git", "ignore");
  const excludesFile = configured || (process.env.HOME && existsSync(xdg) ? xdg : undefined);
  const operator: OperatorGit = { home, safeDirectories, ...(excludesFile ? { excludesFile } : {}) };
  // A version that was not read is not an old one (GitLab #4087).
  let unread = "it printed no version number";
  const version = /git version (\d+)\.(\d+)(?:\.(\d+))?/.exec(operatorRead(["version"], (how) => { unread = how; }) ?? "");
  const [major, minor] = version ? [Number(version[1]), Number(version[2])] : [0, 0];
  if (version) operator.version = [major, minor, Number(version[3] ?? 0)];
  if (!version) {
    operator.refusal = `client-git: the version of this git is not known (git version: ${unread}), so it is not known to honour the overrides that stop a client checkout's configuration from running commands; Harvey runs no git command in a client checkout without that`;
  } else if (major < MINIMUM_GIT[0] || (major === MINIMUM_GIT[0] && minor < MINIMUM_GIT[1])) {
    operator.notHonoured = true;
    operator.refusal = `client-git: git ${major}.${minor} is older than ${MINIMUM_GIT.join(".")}, which would ignore the overrides that stop a client checkout's configuration from running commands; Harvey runs no git command in a client checkout with it`;
  } else {
    let hooksPath: string | undefined;
    // `config --get` exits 1 for an unset key, which is the channel ignored; any other failure is no answer (GitLab #4078).
    let unanswered: string | undefined;
    try {
      hooksPath = execFileSync(GIT, ["config", "--get", "core.hooksPath"], { cwd: neutralCwd(), env: gitEnv(operator, [], false), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch (error) {
      if ((error as { status?: unknown }).status !== 1) unanswered = readFailure(error);
    }
    if (unanswered !== undefined) operator.refusal = `client-git: the read that shows this git (${major}.${minor}) honours the configuration override channel failed (git config --get core.hooksPath: ${unanswered}), so that is not known; Harvey runs no git command in a client checkout without it`;
    else if (hooksPath !== "/dev/null") {
      operator.notHonoured = true;
      operator.refusal = `client-git: this git (${major}.${minor}) did not honour the configuration override channel (core.hooksPath read back as ${JSON.stringify(hooksPath ?? "")}, not /dev/null); Harvey runs no git command in a client checkout with it`;
    }
  }
  if (unreadSetting !== undefined) operator.unread = `client-git: the operator's own git configuration was not read (${unreadSetting}), so its safe.directory entries and global excludes file are not known; Harvey runs no git command in a client checkout without them`;
  OPERATOR[key] = operator;
  return operator;
}

/** Whether this git's upload-pack refuses to lazy-fetch, judged on its version: the fallback when the probe (uploadPackLazyFetch) shows nothing. */
function lazyFetchFixed(version: OperatorGit["version"]): boolean {
  if (version === undefined) return false;
  const [major, minor, patch] = version;
  if (major !== 2) return major > 2;
  if (minor > 45) return true;
  const fixed = LAZY_FETCH_FIXED[`${major}.${minor}`];
  return fixed !== undefined && patch >= fixed;
}

/**
 * Whether the repository at `source` names a promisor remote: a partial clone's extensions.partialClone or a
 * remote.<name>.promisor, read with its includes and in its own repository context, as upload-pack reads them. Any value
 * counts, so the answer errs toward a partial clone.
 */
function namesPromisor(source: string, operator: OperatorGit): boolean {
  try {
    return run(["config", "--null", "--name-only", "--get-regexp", "^(extensions\\.partialclone|remote\\..+\\.promisor)$"], gitEnv(operator, [], true), { cwd: resolve(source) }) !== "";
  } catch (error) {
    if ((error as { status?: number }).status !== 1) throw error;
    return false;
  }
}

/**
 * The git directory a clone of the client checkout `source` reads, resolved once so the lazy-fetch check and the clone
 * judge the same repository (408-S1-1). `git clone <path>` searches `<path>/.git`, `<path>`, `<path>.git/.git` and
 * `<path>.git` in turn, so a source that is no repository's top level could be served by a `<path>.git` sibling the client
 * committed, while a check run with `-C <path>` reads the enclosing repository. Only a work tree's top level or a git
 * directory itself is accepted; the clone is then given that git directory, and refused when it holds a `.git` of its
 * own, which the same search would try first. The reasons name no path.
 */
function cloneSourceGitDir(source: string): string {
  const root = resolve(source);
  const [gitDirBytes = "", insideGitDir] = runClientGit(root, ["rev-parse", "--absolute-git-dir", "--is-inside-git-dir"], { encoding: "latin1" }).split("\n");
  // 390-S2-1: the clone is given this path as text, which for a name that is not UTF-8 would be another directory's.
  const gitDir = toBuffer(gitDirBytes).toString("utf8");
  if (bytePath(gitDir) !== gitDirBytes) throw new Error("client-git: the name of the client's git directory, or of a folder above it, is not UTF-8, so a clone would be made from another path; Harvey does not clone it");
  const topLevel = insideGitDir === "true" ? real(gitDir) === real(root) : runClientGit(root, ["rev-parse", "--show-cdup"]).trim() === "";
  if (!topLevel || gitDir === "") throw new Error("client-git: the path to clone is not a repository's top level or git directory; Harvey clones only that, so that git's own search for a repository beside it (a `<path>.git` sibling) is never what is cloned");
  if (existsSync(join(gitDir, ".git"))) throw new Error("client-git: the client's git directory holds a .git entry of its own, which a clone would read instead of the repository; Harvey does not clone it");
  return gitDir;
}

/** The environment and argv of a clone of a repository at `gitDir` (cloneClientRepository's, and the lazy-fetch probe's). */
function cloneEnv(operator: OperatorGit): Record<string, string> {
  const env = gitEnv(operator, [], false);
  const index = Number(env.GIT_CONFIG_COUNT);
  env[`GIT_CONFIG_KEY_${index}`] = "protocol.file.allow";
  env[`GIT_CONFIG_VALUE_${index}`] = "always";
  env.GIT_CONFIG_COUNT = String(index + 1);
  return env;
}
const cloneArgv = (gitDir: string, destination: string, flags: readonly string[], uploadPack: string = UPLOAD_PACK): string[] => ["--no-pager", "clone", "--quiet", "--upload-pack", uploadPack, ...flags, "--", gitDir, resolve(destination)];

const shellQuoted = (text: string): string => `'${text.replaceAll("'", "'\\''")}'`;
// A tag whose target is another tag that is missing: upload-pack peels it, so it needs the target, and an upload-pack that
// lazy-fetches asks the promisor remote for it.
const PROBE_TAG = `object 1111111111111111111111111111111111111111\ntype tag\ntag harvey-lazy-fetch-probe\ntagger harvey <harvey@localhost> 0 +0000\n\nprobe\n`;

/**
 * GitLab #2441: whether this git's upload-pack lazy-fetches, shown by what it does, so a distribution's backport of the
 * CVE-2024-32465 fix under an older version string is accepted. Harvey builds a repository of its own that names a
 * promisor remote whose upload-pack is a shell command writing a marker, with PROBE_TAG under a ref, and clones it as
 * cloneClientRepository clones a client's, but with GIT_NO_LAZY_FETCH removed from the clone's environment: the fix is
 * upload-pack switching lazy fetch off when its caller left the variable unset, and TruffleHog's clone runs without it
 * (413-R1-1, 413-S1-1: git 2.45.0 honours the variable but has no such default, so a leg run with it set to 1 passed
 * 2.45.0). The same clone with GIT_NO_LAZY_FETCH=0 must write the marker (a git with the fix lazy-fetches only then,
 * one without it always), or the probe shows nothing; a clone that did not exit by itself shows nothing either.
 * MEASURED 2026-12-01 with this recipe: on git 2.54.0 the marker ran 0 times with the variable unset and once with it
 * set to 0; under a stand-in modelled on 2.45.0 (the variable defaults to 0 when unset) it ran once with the variable
 * unset. Returns the answer, or why the probe shows nothing; names no path.
 */
function probeUploadPack(operator: OperatorGit): boolean | string {
  const root = mkdtempSync(join(tmpdir(), "harvey-lazy-fetch-probe-"));
  try {
    const env = gitEnv(operator, [], false);
    const source = join(root, "source");
    run(["init", "--quiet", source], env);
    run(["-C", source, "-c", "user.name=harvey", "-c", "user.email=harvey@localhost", "commit", "--quiet", "--allow-empty", "--message", "probe"], env);
    const tag = run(["-C", source, "hash-object", "-t", "tag", "--literally", "-w", "--stdin"], env, { input: PROBE_TAG }).trim();
    run(["-C", source, "update-ref", "refs/tags/harvey-lazy-fetch-probe", tag], env);
    for (const [key, value] of [["core.repositoryformatversion", "1"], ["extensions.partialClone", "origin"], ["remote.origin.promisor", "true"], ["remote.origin.url", root], ["protocol.file.allow", "always"]] as const) {
      run(["-C", source, "config", key, value], env);
    }
    const marked = (lazyFetch: "0" | "unset"): number | undefined => {
      const marker = join(root, `marker-${lazyFetch}`);
      writeFileSync(marker, "");
      run(["-C", source, "config", "remote.origin.uploadpack", `echo ran >> ${shellQuoted(marker)}; false`], env);
      const unset = cloneEnv(operator);
      delete unset.GIT_NO_LAZY_FETCH;
      try {
        run(cloneArgv(join(source, ".git"), join(root, `clone-${lazyFetch}`), ["--no-hardlinks", "--no-checkout"]), lazyFetch === "unset" ? unset : { ...unset, GIT_NO_LAZY_FETCH: lazyFetch }, { timeout: 60_000 });
      } catch (error) {
        // An upload-pack with the fix may fail the clone; a clone killed or never started shows nothing.
        if (typeof (error as { status?: unknown }).status !== "number") return undefined;
      }
      return readFileSync(marker, "utf8").split("\n").filter(Boolean).length;
    };
    const ran = marked("unset");
    const control = marked("0");
    if (ran === undefined || control === undefined) return "the probe's clone did not finish";
    if (control === 0) return "the probe's own lazy fetch did not run with GIT_NO_LAZY_FETCH=0, so it shows nothing about this git";
    return ran > 0;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Whether this git's upload-pack lazy-fetches: the probe's answer once per git, else the version rule's. */
function uploadPackLazyFetch(operator: OperatorGit): NonNullable<OperatorGit["lazyFetch"]> {
  if (operator.lazyFetch === undefined) {
    let probe: boolean | string;
    try {
      probe = probeUploadPack(operator);
    } catch (error) {
      const { code, status } = error as { code?: unknown; status?: unknown };
      probe = `the probe was not built (${typeof status === "number" ? `git exited ${status}` : String(code ?? "error")})`;
    }
    operator.lazyFetch = typeof probe === "boolean" ? { lazy: probe } : { lazy: !lazyFetchFixed(operator.version), fallback: probe };
  }
  return operator.lazyFetch;
}

function lazyFetchRefusalAt(gitDir: string, operator: OperatorGit): string | undefined {
  if (!namesPromisor(gitDir, operator)) return undefined;
  const judged = uploadPackLazyFetch(operator);
  if (!judged.lazy) return undefined;
  const version = operator.version ? operator.version.join(".") : "an unidentified version";
  const why = judged.fallback === undefined
    ? `lacks the fix for CVE-2024-32465: its upload-pack fetched a missing object from the promisor remote of a repository Harvey built to test it`
    : `predates the fix for CVE-2024-32465 (2.39.4, 2.40.2, 2.41.1, 2.42.2, 2.43.4, 2.44.1, 2.45.1 or later), judged on its version because ${judged.fallback}`;
  return `client-git: the client's repository is a partial clone (its configuration names a promisor remote), and this git (${version}) ${why}: a clone's upload-pack would fetch a missing object through the client's own remote configuration and run the program it names, so Harvey does not clone it with this git`;
}

/**
 * Why `source` must not be cloned with the git on PATH, or undefined when it may: it names a promisor remote, and this
 * git's upload-pack would lazy-fetch a missing object through the client's own remote configuration (GitLab #2421). The
 * reason names no path. Throws ENOENT when no git is installed, and a refusal when `source` is not a repository's top
 * level (cloneSourceGitDir).
 */
export function lazyFetchRefusal(source: string): string | undefined {
  const operator = operatorGit();
  if (!uploadPackLazyFetch(operator).lazy) return undefined;
  return lazyFetchRefusalAt(cloneSourceGitDir(source), operator);
}

/** Whether `error` is the launch of git itself finding no git on PATH (GitLab #2439): an ENOENT from any other call is not. */
export function gitNotInstalled(error: unknown): boolean {
  const { code, syscall } = error as { code?: unknown; syscall?: unknown };
  return code === "ENOENT" && typeof syscall === "string" && /^spawn(?:Sync)? /.test(syscall);
}

/**
 * Why the git on PATH must not be trusted with OVERRIDES, or undefined when it honours them; GitLab #2422 holds a
 * scanner's git to the same check. `notHonoured` is true for a git shown not to (older than 2.31, or the override channel
 * read back wrong) and false when that is not known (a failed version read or hooks-path read, GitLab #4126). Throws
 * ENOENT when no git is installed (gitNotInstalled).
 */
export function overrideChannelRefusal(): { reason: string; notHonoured: boolean } | undefined {
  const { refusal: reason, notHonoured = false } = operatorGit();
  return reason === undefined ? undefined : { reason, notHonoured };
}

/** The operator's git for a command in a client checkout, refused unless it is shown to honour OVERRIDES and its operator's settings were read. */
function usableGit(): OperatorGit {
  const operator = operatorGit();
  const why = operator.refusal ?? operator.unread;
  if (why) throw new Error(why);
  return operator;
}

function gitEnv(operator: OperatorGit, named: readonly string[], clientExcludes: boolean): Record<string, string> {
  const env: Record<string, string> = {
    // An empty PATH is one empty entry, which names the working directory, and that is the client's folder (GitLab #3660);
    // with no PATH the operator's own reads search these two.
    PATH: absolutePathEntries(process.env.PATH) || "/usr/bin:/bin",
    HOME: operator.home,
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_ASKPASS: "",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_NO_LAZY_FETCH: "1",
    GIT_PROTOCOL_FROM_USER: "0",
    GIT_PAGER: "cat",
    GIT_EDITOR: ":",
    GIT_SEQUENCE_EDITOR: ":",
  };
  for (const name of PASSED_VARIABLES) {
    const value = process.env[name];
    if (value) env[name] = value;
  }
  const hooks = [...new Set(named.filter((key) => key.startsWith("hook.")).map((key) => key.slice("hook.".length, key.lastIndexOf("."))))];
  const pairs: (readonly [string, string])[] = [
    ...OVERRIDES,
    ...operator.safeDirectories.map((value) => ["safe.directory", value] as const),
    ...(operator.excludesFile && !clientExcludes ? [["core.excludesFile", operator.excludesFile] as const] : []),
    ...named.filter((key) => !/^(hook|core)\./.test(key)).map((key) => [key, key.endsWith(".required") ? "false" : key.startsWith("protocol.") ? "never" : ""] as const),
    // `event` empty resets the hook's event list; `enabled` false disables it (git help hook).
    ...hooks.flatMap((name) => [[`hook.${name}.event`, ""], [`hook.${name}.command`, ""], [`hook.${name}.enabled`, "false"]] as const),
  ];
  pairs.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  env.GIT_CONFIG_COUNT = String(pairs.length);
  return env;
}

// GitLab #2494: git echoes a client's own configuration value in its refusal, and Node puts a failed child's whole stderr
// in the thrown error's message and on its enumerable fields, which an uncaught throw, a log line or a copied
// `error.message` then prints. The error a caller sees names the subcommand and carries git's first line through the same
// redaction every probe uses (src/scan/git-refusal.ts); the raw `stderr` and `stdout` stay readable for the callers that
// classify a failure by them (gitProbeRefusal) but are not enumerable, so they print nowhere by themselves.
function refusal(repo: string, label: string, failure: { status?: number | string | null; signal?: string | null; stderr: string; stdout: string; note?: string }, destination: readonly string[] = [], login = ""): Error {
  const first = failure.stderr.trim() || failure.note || "git failed without a diagnostic";
  const exit = failure.status === undefined || failure.status === null ? failure.signal ?? "no status" : failure.status;
  // `apply` runs only in Harvey's own clone, on Harvey's own diff, whose files its message names. It also reads the
  // client's tracked .gitattributes there and can quote it (GitLab #4276).
  const printable = label === "apply" ? failure.stderr.trim() : withoutClientText(failure.stderr, fixedText(repo), label);
  const summary = (label === "push" ? pushSummary(failure.stderr, repo, destination, login) : undefined) ?? gitRefusalSummary(printable || first, repo);
  const error = Object.assign(new Error(`git ${label} failed (exit ${exit}): ${summary}`), { code: failure.status ?? failure.signal });
  if (typeof failure.status === "number") Object.assign(error, { status: failure.status });
  // `printable` is what a caller may print of git's stderr (gitProbeRefusal); `stderr` is for classifying only.
  return Object.defineProperties(error, { stderr: { value: failure.stderr, enumerable: false }, stdout: { value: failure.stdout, enumerable: false }, printable: { value: printable, enumerable: false } });
}

/** What git's message may name beside its own words: the repository, and the entries of its Git directory Harvey knows by a fixed name. */
function fixedText(repo: string): ReadonlySet<string> {
  const inGitDir = [...Object.keys(RETURNS), "config.worktree"];
  const entries = [".git", ".gitattributes", ".gitignore", ".gitmodules", ...inGitDir.map((entry) => `.git/${entry}`)];
  // A clone's upload-pack runs inside the client's git directory and writes "./packed-refs".
  const names = [...entries, ...[...entries, ...inGitDir].map((entry) => `./${entry}`)];
  return new Set(["/dev/null", ...names, ...[repo, real(repo)].flatMap((root) => [root, ...names.map((name) => join(root, name))])]);
}

// 461-R1-1, 461-R2-1: a failed push says why across several lines, and which one holds the reason depends on the failure
// (git 2.54.0): a refused ref prints `To <url>` and then ` ! [rejected] <src> -> <branch> (fetch first)`; ssh prints its
// own reason (`Permission denied (publickey).`, an unknown host) before git's generic `fatal: Could not read from remote
// repository.`; a hook decline prints the hook's `remote:` lines before ` ! [remote rejected] … (pre-receive hook
// declined)`. So no one line is picked: every line is read but the `To <url>` header, git's `hint:` advice and the empty
// or rule-only `remote:` lines. Each has its escapes and control characters removed and goes through
// pushLineWithoutClientText (GitLab #4160) and then the same summary as any git refusal (so no URL credential or local
// path prints), joined on one line. Past PUSH_SUMMARY_LIMIT characters the ` ! ` status lines are kept and the rest is
// cut from the end, which says so.
const PUSH_SUMMARY_LIMIT = 600;
const UNPRINTED = "[a line Harvey does not print]";
/**
 * GitLab #4160: the push URL as git writes it, longest first: as it is, without its user part, each with and without a
 * trailing slash. An scp-like `user@host:path` loses its user the same way.
 */
function destinationForms(url: string, path: string): readonly string[] {
  const bare = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(url) ? url.replace(/^([^:]+:\/\/)[^/]*@/, "$1") : url.replace(/^[^@/:]*@/, "");
  const forms = [url, bare].map((form) => form.replace(/\/+$/, "")).flatMap((form) => [`${form}/`, form]);
  // A server names the repository by its path alone, quoted.
  return [...new Set([...forms, `'${path}'`])].filter((form) => form.length > 2).sort((a, b) => b.length - a.length);
}
/** The user part of a push URL as git hands it to ssh, percent-decoded; "" when there is none. */
function pushLogin(url: string): string {
  const authority = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(url)?.[1] ?? "";
  const login = authority.slice(0, Math.max(authority.lastIndexOf("@"), 0));
  return login.replace(/(?:%[0-9A-Fa-f]{2})+/g, (bytes) => Buffer.from(bytes.replaceAll("%", ""), "hex").toString());
}
// The shapes of the lines a failed push prints as the server wrote them.
const AS_WRITTEN = /^(?:remote:|! \[(?:rejected|remote rejected|remote failure)\]|error: remote unpack failed:)/;
function pushSummary(stderr: string, repo: string, destination: readonly string[], login: string): string | undefined {
  // ssh starts its refused-login line with the login, cuts a long one before the words the row goes by and escapes some
  // characters. So for a login that starts like a line printed as written, no line of those shapes prints.
  const mimicked = AS_WRITTEN.test(login.trimStart());
  const byLine = (read: (line: string) => string) => (text: string): string => text.split("\n").map(read).join("\n");
  const redacted = byLine((line) => redactSecretsWithoutQuotedValues(line));
  // Second layer: what is left of the push URL in a server's or curl's own words is replaced where it is spelled as here.
  const hidden = (line: string): string => destination.reduce((text, form) => text.replaceAll(form, form.startsWith("'") ? "'[withheld]'" : "[withheld]"), line);
  const shown = (line: string): string => {
    if (line === "" || /^(?:To \S|hint:)/.test(line) || /^remote:[\s=*-]*$/.test(line)) return "";
    const printable = pushLineWithoutClientText(line);
    if (printable === undefined || (mimicked && printable === line && AS_WRITTEN.test(line))) return UNPRINTED;
    // The redaction reads the line first: a spelling replaced before it can cut the scheme or key it goes by. Where both
    // would change the line, neither result shows what the other hid.
    const read = gitRefusalSummary(printable, repo);
    const replaced = hidden(printable);
    if (replaced === printable) return read;
    return read === printable ? replaced : UNPRINTED;
  };
  const summary = byLine((line) => shown(line.trim()));
  // The summary of a line redacts it by itself, so each line is given to it as git wrote it.
  return redactTerminalText(stderr, { redact: (text) => text, read: redacted }, { removes: REMOVED_BY_LINE, within: redacted, rewrite: summary, cut: pushExcerpt }) || undefined;
}
function pushExcerpt(summaries: string): string {
  const lines = summaries.split("\n").filter((line) => line !== "").filter((line, at, all) => line !== UNPRINTED || all[at - 1] !== UNPRINTED);
  const whole = lines.join(" | ");
  if (whole.length <= PUSH_SUMMARY_LIMIT) return whole;
  const status = lines.filter((line) => line.startsWith("! "));
  const room = Math.max(0, PUSH_SUMMARY_LIMIT - status.join(" | ").length);
  const reasons = lines.filter((line) => !line.startsWith("! ")).join(" | ");
  return [...status, `${reasons.slice(0, room)}… [cut at ${PUSH_SUMMARY_LIMIT} characters]`].join(" | ");
}

const subcommandOf = (argv: readonly string[]): string => (argv.includes("-C") ? argv[argv.indexOf("-C") + 2] : argv.find((arg) => arg !== "--no-pager")) ?? "command";

/**
 * git's own refusal of a `-C` folder, made here for a repository passed as the working directory: Node reports a missing
 * one as `spawn git ENOENT`, which callers read as no git installed (gitNotInstalled).
 */
function assertEnterable(root: string, label: string): void {
  let why: string | undefined;
  try {
    // The trailing `/.` makes a file answer ENOTDIR.
    accessSync(`${root}${sep}.`, constants.X_OK);
  } catch (error) {
    const { code } = error as { code?: unknown };
    why = code === "ENOENT" ? "No such file or directory" : code === "ENOTDIR" ? "Not a directory" : String(code);
  }
  if (why !== undefined) throw refusal(root, label, { status: 128, stderr: `fatal: cannot change to '${root}': ${why}\n`, stdout: "" });
}

/**
 * `cwd` is the client repository a command runs in. It is the child's working directory and never a `-C` argument: argv is
 * readable by every local user, and a folder's name can be a value Harvey holds (GitLab #3660). git is still found on
 * PATH's absolute entries alone.
 */
const run = (argv: string[], env: Record<string, string>, options: ClientGitOptions & { cwd?: string } = {}): string => {
  if (options.cwd !== undefined) assertEnterable(options.cwd, subcommandOf(argv));
  const timeout = options.timeout ?? deadlineMs();
  const key = JSON.stringify([options.cwd, argv]);
  if (timeout <= (EXPIRED.get(key) ?? 0)) throw deadlineError(subcommandOf(argv), EXPIRED.get(key)!);
  try {
    return execFileSync(GIT, argv, {
      cwd: options.cwd ?? neutralCwd(),
      env,
      encoding: options.encoding ?? "utf8",
      stdio: [options.input === undefined ? "ignore" : "pipe", "pipe", options.stderr ?? "pipe"],
      ...(options.input === undefined ? {} : { input: options.input }),
      ...(options.maxBuffer === undefined ? {} : { maxBuffer: options.maxBuffer }),
      timeout,
      killSignal: "SIGKILL",
    }) ?? "";
  } catch (error) {
    if ((error as { code?: unknown }).code === "ETIMEDOUT") {
      EXPIRED.set(key, timeout);
      throw deadlineError(subcommandOf(argv), timeout);
    }
    throw summarized(error, options.cwd ?? argv[argv.indexOf("-C") + 1] ?? "", subcommandOf(argv));
  }
};

/** What execFileSync threw, as the error a caller may print: see `refusal`. A child that never ran is returned as it was. */
function summarized(error: unknown, repo: string, label: string, destination: readonly string[] = [], login = ""): unknown {
  const failure = error as { status?: number | null; signal?: string | null; code?: string; stderr?: unknown; stdout?: unknown };
  // A child that never ran (ENOENT, a refused spawn) has no git text to hide, and callers match on its code.
  if (failure.stderr === undefined || failure.stderr === null) return error;
  return refusal(repo, label, { status: failure.status ?? failure.code, signal: failure.signal ?? null, stderr: String(failure.stderr), stdout: String(failure.stdout ?? "") }, destination, login);
}

/** The directory holding the `.git` entry git discovers from `path`, or undefined when there is none. */
function checkoutOf(path: string, holds: (marker: string) => boolean = existsSync): string | undefined {
  for (let dir = path; ; dir = dirname(dir)) {
    if (holds(join(dir, ".git"))) return dir;
    if (dirname(dir) === dir) return undefined;
  }
}

const within = (path: string, base: string): boolean => path === base || path.startsWith(base.endsWith(sep) ? base : `${base}${sep}`);
const real = (path: string): string => {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
};

/** One argument shape of a command: each argument exactly, `COUNT` for `-n<digits>`, `PATHS` for one or more pathspecs. */
type Shape = readonly (string | typeof COUNT | typeof PATHS)[];
const COUNT = /^-n\d+$/;
const PATHS = Symbol("paths");
const matches = (shape: Shape, command: readonly string[]): boolean => (shape.at(-1) === PATHS ? command.length >= shape.length : command.length === shape.length)
  && shape.every((part, at) => part === PATHS || (typeof part === "string" ? part === command[at] : part.test(command[at]!)));

// Where the repository is. None resolves a revision or opens the index.
const PLACE: readonly Shape[] = [
  ...["--show-toplevel", "--show-cdup", "--show-prefix", "--is-inside-work-tree", "--git-common-dir"].map((flag) => ["rev-parse", flag]),
  ["rev-parse", "--absolute-git-dir", "--is-inside-git-dir"],
];
const IS_SHALLOW: Shape = ["rev-parse", "--is-shallow-repository"];
const HEAD_ID: readonly Shape[] = [["rev-parse", "HEAD"], ["rev-parse", "--verify", "--quiet", "HEAD"]];
const COMMIT_COUNT: readonly Shape[] = [["rev-list", "--count", "HEAD"], ["rev-list", "--count", "HEAD", "--", "."]];
const TRACKED: Shape = ["ls-files", "-z"];
const IGNORED: Shape = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", PATHS];
const COMMIT_FORMAT = "--format=tformat:%H%x00%ct%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00";
const WINDOW: Shape = ["log", "--no-walk", "--stdin", "--name-only", "--format=tformat:%x00%H"];
// The logs that list each commit's files, and those that do not.
const NAME_LOGS: readonly Shape[] = [["log", "--since=90 days ago", "--name-only", "--pretty=format:"], WINDOW, [...WINDOW, "--", "."]];
const COMMIT_LOGS: readonly Shape[] = [["log", COUNT, COMMIT_FORMAT, "HEAD"], ["log", COUNT, COMMIT_FORMAT, "HEAD", "--", "."], ["log", "-1", "--format=%H"]];
// `clone` is cloneClientRepository's copy of a path; `clone file://` is the question asked for a scanner's own clone.
const CLONE: Shape = ["clone"];
const SCANNER_CLONE: Shape = ["clone", "file://"];

// GitLab #4029: git opens each of these by name and waits for ever on a FIFO. Beside each are the only commands a caller
// may start while it is one; every other command, and a caller that names none, is refused. A shape is listed only where it returned
// with the entry a FIFO on the layouts of src/special-files-read.test.ts, which runs every listed shape on them: a history
// with a merge, a tag, a renamed file and an added submodule, configuration with a conditional include and the branch held
// only in packed-refs, and a sparse index. Other layouts and settings are covered only by the deadline every git child has
// (deadlineMs), as are loose refs, the work tree's .gitignore and .gitattributes files and a nested .git/HEAD, which are
// not checked here (GitLab #4089).
const RETURNS: Readonly<Record<string, readonly Shape[]>> = {
  HEAD: [],
  commondir: [],
  config: [],
  "objects/info/alternates": [],
  // A conditional include makes git resolve the branch while it reads configuration, before any command.
  "packed-refs": [],
  // git loads .gitmodules through the index to list a changed submodule, and TruffleHog reads the index after its clone.
  index: [...PLACE, IS_SHALLOW, ...HEAD_ID, ...COMMIT_COUNT, ...COMMIT_LOGS, CLONE],
  shallow: [...PLACE, ...HEAD_ID, TRACKED, IGNORED],
  "info/exclude": [...PLACE, IS_SHALLOW, ...HEAD_ID, ...COMMIT_COUNT, TRACKED, ...NAME_LOGS, ...COMMIT_LOGS, CLONE, SCANNER_CLONE],
  // No `log` here: git reads attributes to compare a file that was renamed and edited.
  "info/attributes": [...PLACE, IS_SHALLOW, ...HEAD_ID, ...COMMIT_COUNT, TRACKED, IGNORED],
  "info/grafts": [...PLACE, IS_SHALLOW, ...HEAD_ID, TRACKED, IGNORED],
};

/** git passes over a `.git` that is neither a file nor a folder with a HEAD, which may itself be a link that leads nowhere. */
function isGitMarker(marker: string): boolean {
  try {
    const at = statSafe(marker);
    return at?.isFile() === true || (at?.isDirectory() === true && lstatSync(join(marker, "HEAD"), { throwIfNoEntry: false }) !== undefined);
  } catch {
    return true;
  }
}

/**
 * The path git opens from a `.git` or `commondir` file: it drops only the line ends, so one that ends in a space keeps it,
 * and it reads no further than the first NUL.
 */
const namedPath = (text: string): string => text.replace(/[\r\n]+$/, "").split("\0")[0]!;

/**
 * GitLab #4160: whether git dies on `path`: a name too long for the file system, or more symbolic links than git
 * follows (it refuses the 34th; MEASURED on git 2.43.0). git's own message then quotes the path, which the client wrote.
 * Each step is one lstat, a name too long ends the walk, and so does the 34th link.
 */
function gitDiesOn(path: string): boolean {
  const pending = path.split(sep).reverse();
  let at = "";
  let links = 0;
  try {
    while (pending.length > 0) {
      const step = pending.pop()!;
      if (step === "" || step === ".") continue;
      if (step === "..") {
        at = at.slice(0, Math.max(0, at.lastIndexOf(sep)));
        continue;
      }
      const next = `${at}${sep}${step}`;
      if (!lstatSync(next).isSymbolicLink()) {
        at = next;
        continue;
      }
      if (++links > 33) return true;
      const target = readlinkSync(next);
      if (isAbsolute(target)) at = "";
      pending.push(...target.split(sep).reverse());
    }
  } catch (error) {
    // Any other failure (a missing entry, a permission) is git's to report.
    return (error as { code?: unknown }).code === "ENAMETOOLONG";
  }
  return false;
}

/**
 * What is wrong with the first entry of `folder`'s Git metadata that `command` may not be started beside: a FIFO, socket or
 * device, a check that failed, or a `commondir` that names a path git dies on. The entry is named from the audited folder, and no filesystem error's message is repeated,
 * since it quotes a path the client wrote.
 */
function specialGitMetadata(folder: string, command: readonly string[]): string | undefined {
  const root = real(folder);
  const firstIn = (dir: string): { entry: string; found: string } | undefined => {
    for (const [entry, shapes] of Object.entries(RETURNS)) {
      if (shapes.some((shape) => matches(shape, command))) continue;
      try {
        if (isSpecialFile(join(dir, entry))) return { entry, found: "is not a regular file (a FIFO, socket or device)" };
      } catch {
        return { entry, found: "could not be checked" };
      }
    }
    return undefined;
  };
  // With no `.git` git would use, a folder holding these is a repository to it (a bare one).
  if (!isGitMarker(join(root, ".git"))) {
    const bare = firstIn(root);
    if (bare !== undefined && (bare.entry === "HEAD" || existsSync(join(root, "objects")))) return `${bare.entry} ${bare.found}`;
  }
  const checkout = checkoutOf(root, isGitMarker);
  if (checkout === undefined) return undefined;
  const marker = join(checkout, ".git");
  let gitDir = marker;
  let common: string | undefined;
  let unopened = false;
  try {
    if (statSafe(marker)?.isFile()) {
      const pointer = readRegularFileText(marker);
      if (!pointer.startsWith("gitdir: ")) return undefined;
      gitDir = resolve(checkout, namedPath(pointer.slice("gitdir: ".length)));
    }
    if (statSafe(join(gitDir, "commondir"))?.isFile()) {
      const named = namedPath(readRegularFileText(join(gitDir, "commondir")));
      common = resolve(gitDir, named);
      // Not `common`: resolve() drops a `x/..` that git walks.
      unopened = gitDiesOn(isAbsolute(named) ? named : `${gitDir}${sep}${named}`);
    }
  } catch {
    // git's own read of it gives the answer.
  }
  if (unopened) return `${gitDir === marker ? ".git/commondir" : "commondir in the Git directory that .git names"} names a path git does not open (too long, or through too many symbolic links)`;
  for (const dir of new Set([gitDir, common ?? gitDir])) {
    const first = firstIn(dir);
    if (first !== undefined) return `${dir === marker ? `.git/${first.entry}` : `${first.entry} in the Git directory that .git names`} ${first.found}`;
  }
  return undefined;
}

/** Why `command` is not started in the repository at `repo`, or undefined when its metadata stops nothing. No command asks about every entry. */
export function gitMetadataRefusal(repo: string, command: readonly string[]): string | undefined {
  const special = specialGitMetadata(resolve(repo), command);
  if (special === undefined) return undefined;
  const refused = command[0] === undefined ? "runs no git command in this checkout" : `does not run \`git ${command[0]}\` in this checkout`;
  return `client-git: ${special}, so Harvey ${refused}`;
}

function refuseSpecialGitMetadata(root: string, command: readonly string[]): void {
  const reason = gitMetadataRefusal(root, command);
  if (reason !== undefined) throw Object.assign(new Error(reason), { ownRepository: "redirected" });
}

/** The command's argv, after refusing a subcommand Harvey has not reviewed (in `reads`) and a write outside its own clones. */
function reviewedArgv(root: string, args: readonly string[], reads: Readonly<Record<string, readonly string[]>> = READS): string[] {
  const [subcommand, ...rest] = args;
  const read = subcommand === undefined || !Object.hasOwn(reads, subcommand) ? undefined : reads[subcommand];
  const write = subcommand === undefined || !Object.hasOwn(WRITES, subcommand) ? undefined : WRITES[subcommand];
  if (read === undefined && write === undefined) throw new Error(`client-git: \`${subcommand ?? "(none)"}\` is not a subcommand Harvey runs in a client checkout; add it to READS in src/client-git.ts (a command that only reads) with the flags that keep it from running client-named commands`);
  if (write !== undefined && !OWN_CLONES.some((clone) => within(real(root), clone))) throw new Error(`client-git: \`${subcommand}\` writes, and runs only in a repository Harvey cloned from the client (cloneClientRepository), never in the client's own`);
  return ["--no-pager", subcommand!, ...(read ?? write)!, ...rest];
}

/** Everything a command needs before it starts: the refusals, then its argv, environment and working directory. Runs nothing it reads. */
function prepare(repo: string, args: readonly string[], repository?: ClientGitOptions["repository"]): { argv: string[]; env: Record<string, string>; root: string } {
  const root = resolve(repo);
  const argv = reviewedArgv(root, args);
  if (repository === "work-tree-inventory" && !INVENTORY_READS.includes(args.join(" ").replace(/^ls-files( .*)?$/, "ls-files"))) throw new Error(`client-git: \`${args.slice(0, 2).join(" ")}\` is not a work-tree inventory read (the \`repository\` option): only ${INVENTORY_READS.join(", ")} run in a repository that is not the audited folder's own, so that no commit of it is read`);
  const env = namingRequest(args[0]!, () => {
    const env = repositoryEnv(root, NAMED_KEYS, args);
    // The one inventory read that asks only where a repository is kept: the fix tier compares that place with Harvey's own.
    if (repository !== "work-tree-inventory" || args.join(" ") !== "rev-parse --git-common-dir") {
      const refused = repository === "work-tree-inventory" ? inventoryRefusal(root, env) : ownRepositoryRefusal(root, env);
      if (refused) throw Object.assign(new Error(refused.reason), { ownRepository: refused.kind });
    }
    return env;
  });
  return { argv, env, root };
}

/** `before`, with a deadline one of its children passed reported under the command the caller asked for, which is what went unread. */
function namingRequest<T>(requested: string, before: () => T): T {
  try {
    return before();
  } catch (error) {
    const passed = deadlineOf(error);
    throw passed === undefined ? error : deadlineError(passed.child, passed.ms, requested);
  }
}

/**
 * GitLab #3114: the commands a caller may run in whatever repository holds the folder (`repository:
 * "work-tree-inventory"`): where the repository is, and which files its index lists. None names a commit, so no
 * history and no commit id is read from a repository that is not the audited folder's own. GitLab #3763: that repository
 * may stand above the folder, never be one the folder only points to (inventoryRefusal).
 */
const INVENTORY_READS: readonly string[] = ["rev-parse --is-inside-work-tree", "rev-parse --show-toplevel", "rev-parse --git-common-dir", "ls-files"];

/** The operator names here the one repository, by its top level, that a run may read although the audited folder does not hold it: the repository above a sub-folder target, or the main repository of a linked worktree. */
export const REVIEWED_REPOSITORY_VARIABLE = "HARVEY_REVIEWED_REPOSITORY";

/**
 * 390-S2-1: a path held as its bytes, one character per byte (latin1), as `run` returns git's reply with that encoding. A
 * name that is not UTF-8 decodes to replacement characters, which name another file or none, so the check below would
 * judge a path git does not open. Every path of the check is one of these; only a file system call turns it to a Buffer.
 */
const bytePath = (path: string): string => Buffer.from(path, "utf8").toString("latin1");
const toBuffer = (path: string): Buffer => Buffer.from(path, "latin1");
const realByteTarget = (path: string): string => realpathSync.native(toBuffer(path), "buffer").toString("latin1");
/** `path` resolved, or undefined when it does not resolve: such a path is not placed. */
const realBytes = (path: string): string | undefined => {
  try {
    return realByteTarget(path);
  } catch {
    return undefined;
  }
};

/**
 * GitLab #3829: whether resolving `path` from the real folder `dir` enters `/proc` or `/dev`. Such a path can name
 * another file in each process (`/proc/self/cwd` is the folder Harvey was started from here, and the audited folder in
 * git's own process), so what it resolves to here is not what git opens. The chain is followed link by link, because the
 * resolved path no longer shows the way. `/dev/shm` is an ordinary file system a checkout may lie on. A second proc file
 * system mounted under another name is not recognised. Throws when a step is missing or not readable.
 *
 * Also true when `budget` is spent (390-S5-2): each step of the path, and of every link text on the way, takes one from
 * it before anything resolves the path, so the work ends there when many links share one long chain.
 */
function resolvesPerProcess(dir: string, path: string, budget: { steps: number }): boolean {
  const pending = path.split(sep).reverse();
  let at = isAbsolute(path) ? "" : dir;
  for (let links = 0; pending.length > 0; ) {
    const step = pending.pop()!;
    budget.steps -= 1;
    if (budget.steps < 0) return true;
    if (step === "" || step === ".") continue;
    if (step === "..") {
      at = at.slice(0, Math.max(0, at.lastIndexOf(sep)));
      continue;
    }
    const next = `${at}${sep}${step}`;
    if (/^\/(?:proc(?:\/|$)|dev\/(?!shm(?:\/|$)))/.test(next)) return true;
    if (!lstatSync(toBuffer(next)).isSymbolicLink()) {
      at = next;
      continue;
    }
    links += 1;
    if (links > 40) return true;
    const target = readlinkSync(toBuffer(next), { encoding: "buffer" }).toString("latin1");
    if (isAbsolute(target)) at = "";
    pending.push(...target.split(sep).reverse());
  }
  return false;
}

/**
 * 390-S5-1: a path git printed, resolved, or undefined when it is not placed. git before some version between 2.34.1 and
 * 2.43.0 prints an alternates store as the file wrote it (MEASURED 2026-12-27 on both), so the path may still lead
 * through a link or `/proc`, and is held to the same rule as a link the walk meets.
 */
const printedPath = (path: string, budget: { steps: number }): string | undefined => {
  try {
    return !isAbsolute(path) || resolvesPerProcess("", path, budget) ? undefined : realByteTarget(path);
  } catch {
    return undefined;
  }
};

const sameDirectory = (a: string, b: string): boolean => {
  const [realA, realB] = [realBytes(a), realBytes(b)];
  if (realA !== undefined && realA === realB) return true;
  // By device and inode as well (the rule of gitRepoRootStatus): git prints the case it recorded on a case-insensitive disk.
  const [x, y] = [statSafe(toBuffer(a)), statSafe(toBuffer(b))];
  return x !== undefined && y !== undefined && x.dev === y.dev && x.ino === y.ino;
};

/** How many entries, and how deep, the link walk below reads before it gives up and the repository is refused. */
const LINK_WALK = { entries: 2_000_000, depth: 64 } as const;
/** 390-S5-2: how many path steps one check resolves, over the paths git prints and every link of the walk together. A link inside the folder takes about as many as its text has parts. */
const RESOLVE_STEPS = 1_000_000;
/**
 * 390-R2-1: what the walk leaves out, directly under the git directory and the common directory only: the hooks (never
 * run here) and Git LFS's own files. git reads no commit from either, and an operator's template folder puts linked
 * hooks into every clone. A folder of that name anywhere else, or reached through a link, is walked.
 */
const HOLDS_NO_HISTORY: readonly string[] = ["hooks", "lfs"];
/** The most bytes of pack names read from one multi-pack index: over 300,000 names of the length git writes. */
const PACK_NAMES_LIMIT = 16 * 1024 * 1024;

/**
 * 390-S2-2: whether the multi-pack index at `path` names a pack by anything but a file name. The override above keeps the
 * launcher's children from reading the file, but a scanner's clone of the target starts an upload-pack that drops that
 * setting (MEASURED 2026-12-26 on git 2.43.0: `git clone file://` gave the outside commits with it in the environment). git reads as many NUL-ended names as the header counts, from the start of the
 * PNAM chunk. A file that does not start as a multi-pack index is one git ignores; one whose names are not read to
 * their end is "unplaced".
 */
function packNamesLeaving(path: Buffer): "index" | "unplaced" | undefined {
  // Without blocking, so that a FIFO of that name does not hang the audit.
  const file = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(file);
    if (!stat.isFile()) return undefined;
    const at = (offset: number, length: number): Buffer => {
      const into = Buffer.alloc(Math.max(0, Math.min(length, stat.size - offset)));
      let filled = 0;
      for (let got = -1; filled < into.length && got !== 0; filled += got) got = readSync(file, into, filled, into.length - filled, offset + filled);
      return into.subarray(0, filled);
    };
    const header = at(0, 12);
    if (header.subarray(0, 4).toString("latin1") !== "MIDX") return undefined;
    if (header.length < 12) return "unplaced";
    const [chunks, packs] = [header[6]!, header.readUInt32BE(8)];
    const table = at(12, chunks * 12);
    if (table.length < chunks * 12) return "unplaced";
    let named = false;
    for (let row = 0; row < table.length; row += 12) {
      if (table.subarray(row, row + 4).toString("latin1") !== "PNAM") continue;
      named = true;
      const offset = table.readBigUInt64BE(row + 4);
      if (offset > BigInt(stat.size)) return "unplaced";
      const names = at(Number(offset), PACK_NAMES_LIMIT);
      let start = 0;
      for (let name = 0; name < packs; name++) {
        const end = names.indexOf(0, start);
        if (end === -1) return "unplaced";
        if (/[/\\]/.test(names.toString("latin1", start, end))) return "index";
        start = end + 1;
      }
    }
    return named ? undefined : "unplaced";
  } finally {
    closeSync(file);
  }
}

/**
 * Whether what lies below `gitDirs` (a git directory, a common directory) and `stores` (object stores) leads git out of
 * `roots`: "outside" when a link does, "index" when a multi-pack index names a pack by a path, "unplaced" when an entry
 * there was not readable or the walk passed LINK_WALK or spent `budget`, undefined when everything stays inside. git follows a link at
 * `objects/pack`, at a pack or loose object file, at `refs`, `packed-refs`, `HEAD` or `shallow` like any path, so a git
 * directory that lies inside the folder can still hand it another repository's commits (390-S1-2). Nothing is followed
 * while listing; a link that stays inside and names a directory is walked in turn. A link that resolves to nothing here
 * is "unplaced", as is one whose target's stat fails and one that resolves through /proc or /dev: that is another path in
 * git's own process, so git may read through a link that is dead for Harvey (390-S3-1) or harmless for it (GitLab #3829).
 * Every path is a bytePath.
 */
function linkLeaving(gitDirs: readonly string[], stores: readonly string[], roots: readonly string[], budget: { steps: number }): "outside" | "index" | "unplaced" | undefined {
  const seen = new Set<string>();
  const pending = [...gitDirs.map((dir) => ({ dir, depth: 0, top: true })), ...stores.map((dir) => ({ dir, depth: 0, top: false }))];
  let entries = 0;
  try {
    for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
      // A git directory is listed once more when a link names it: only its own listing leaves anything out.
      const key = `${next.top ? "top" : "any"}:${next.dir}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (next.depth > LINK_WALK.depth) return "unplaced";
      const listed = readByteEntriesSafe(toBuffer(next.dir));
      entries += listed.length;
      if (entries > LINK_WALK.entries) return "unplaced";
      for (const entry of listed) {
        const name = entry.name.toString("latin1");
        if (next.top && HOLDS_NO_HISTORY.includes(name)) continue;
        const path = `${next.dir.endsWith(sep) ? next.dir : `${next.dir}${sep}`}${name}`;
        let directory = entry.isDirectory;
        let target = path;
        if (entry.isSymbolicLink) {
          try {
            if (resolvesPerProcess(next.dir, name, budget)) return "unplaced";
            target = realByteTarget(path);
          } catch {
            return "unplaced";
          }
          if (!roots.some((root) => within(target, root))) return "outside";
          const stat = statSafe(toBuffer(target));
          if (stat === undefined) return "unplaced";
          directory = stat.isDirectory();
        }
        if (directory) pending.push({ dir: target, depth: next.depth + 1, top: false });
        else if (/^multi-pack-index/i.test(name)) {
          const names = packNamesLeaving(toBuffer(target));
          if (names) return names;
        }
      }
    }
  } catch {
    return "unplaced";
  }
  return undefined;
}

/**
 * GitLab #3114: why the repository git resolves from the audited folder `root` is not that folder's own, or undefined
 * when it is. `git -C <folder>` reads whatever repository it finds: one above the folder, one a `.git` file or link
 * points at, the main repository of a linked worktree, or objects borrowed through an alternates file. Its history is
 * then another repository's, and a report built on it states that repository's commits, paths and authors as the
 * client's. So before a command runs:
 *   - the repository's top level is the folder (`enclosing` when it is above it);
 *   - its git directory, its common directory (a worktree's `commondir`), its object store and every other store git
 *     says it reads (alternates, nested ones included) lie inside the folder, so does the target of every link below
 *     them but the hooks and LFS files, and no multi-pack index there names a pack by a path (`redirected` otherwise).
 * git's answers are read as bytes, and every path is compared and opened as bytes (390-S2-1).
 * The one exception is a repository the operator names by its top level in REVIEWED_REPOSITORY_VARIABLE: it may be the
 * top level, and its own `.git` may hold those directories. Each command pays three short git children and one
 * listing of the git directory (lstat per entry; the only file read is a multi-pack index's list of names). The parent's GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR, GIT_OBJECT_DIRECTORY
 * and GIT_ALTERNATE_OBJECT_DIRECTORIES never reach a child (gitEnv builds its environment), and a moved core.worktree is
 * refused in repositoryEnv. A repository this process cloned borrows the client's objects on purpose and is not judged.
 * A folder that is no repository at all throws git's own answer, as before. The reasons name no path.
 */
function ownRepositoryRefusal(root: string, env: Record<string, string>): { kind: "enclosing" | "redirected"; reason: string } | undefined {
  if (OWN_CLONES.some((clone) => within(real(root), clone))) return undefined;
  const unplaced = { kind: "redirected", reason: "client-git: git did not say where the audited folder's repository is kept, so it was not shown to be the folder's own; Harvey reads no repository it has not placed" } as const;
  const folder = realBytes(bytePath(root));
  let resolved: string;
  try {
    resolved = run(["--no-pager", "rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir", "--is-bare-repository", "--is-inside-git-dir", "--git-path", "objects"], env, { cwd: root, encoding: "latin1" });
  } catch (error) {
    // No repository: the caller's own command says so, under its own name. Any other failure is no answer, and nothing runs.
    const { status, stderr } = error as { status?: unknown; stderr?: unknown };
    if (status === 128 && String(stderr ?? "").trimStart().startsWith("fatal: not a git repository")) return undefined;
    throw error;
  }
  // 390-S1-3: exactly the five answers, each on its own line. A git directory whose name holds line feeds would write
  // the later answers itself, so a reply of any other shape is no answer.
  const reply = /^([^\n]+)\n([^\n]+)\n(true|false)\n(true|false)\n([^\n]+)\n$/.exec(resolved);
  if (!reply) return unplaced;
  const [, gitDirText = "", commonDirText = "", bare, insideGitDir, objectsText = ""] = reply;
  if (![gitDirText, commonDirText, objectsText].every((path) => isAbsolute(path))) return unplaced;
  const budget = { steps: RESOLVE_STEPS };
  const [gitDir, commonDir, objects] = [printedPath(gitDirText, budget), printedPath(commonDirText, budget), printedPath(objectsText, budget)];
  if (folder === undefined || gitDir === undefined || commonDir === undefined || objects === undefined) return unplaced;
  const named = process.env[REVIEWED_REPOSITORY_VARIABLE];
  const namedTop = named && isAbsolute(named) ? realBytes(bytePath(named)) : undefined;
  // What may be a top level, and what may hold the repository: of a named repository only its own git directory, so
  // that another repository nested in its working tree is not read under its name.
  const tops = [folder, ...(namedTop === undefined ? [] : [namedTop])];
  const namedGitDir = namedTop === undefined ? undefined : realBytes(join(namedTop, ".git"));
  const roots = [folder, ...(namedGitDir === undefined ? [] : [namedGitDir])];
  // No path and no variable name in a reason: it reaches the client deliverable (398-S2-2).
  const enclosing = { kind: "enclosing", reason: "client-git: the audited folder is inside a git repository that starts above it; Harvey reads no repository above the folder it was given unless the run names that repository as a reviewed input" } as const;
  if (bare !== "true" && insideGitDir !== "true") {
    const top = /^([^\n]+)\n$/.exec(run(["--no-pager", "rev-parse", "--show-toplevel"], env, { cwd: root, encoding: "latin1" }))?.[1];
    if (top === undefined || printedPath(top, budget) === undefined) return unplaced;
    if (!tops.some((allowed) => sameDirectory(top, allowed))) {
      const realTop = realBytes(top);
      if (realTop === undefined) return unplaced;
      if (within(folder, realTop)) return enclosing;
      return { kind: "redirected", reason: "client-git: git's working tree for the audited folder is another directory; Harvey reads no repository the delivery only points to" };
    }
  } else if (!roots.some((allowed) => within(gitDir, allowed)) && within(folder, gitDir)) return enclosing;
  const redirected = { kind: "redirected", reason: "client-git: the audited folder's git directory, its common directory or an object store it names lies outside the folder (a `.git` file or link, a linked worktree's pointer, or an alternates file points at another repository); Harvey reads no repository the delivery only points to, unless the run names it as a reviewed input" } as const;
  const inside = (path: string): boolean => roots.some((allowed) => within(path, allowed));
  if (![gitDir, commonDir, objects].every(inside)) return redirected;
  // 390-S1-1: which other stores git reads is git's own answer, never a second reading of the alternates files: it
  // unquotes a line, stops at a NUL, follows a link before `..` and reads nested files by rules of its own. One
  // `alternate:` line per store, nested ones included; a path git had to quote, or one that is not a directory here,
  // is a store Harvey has not placed.
  // git's warnings are dropped: one per stray file in the pack folder, each naming it, they passed the output limit.
  const stores: string[] = [];
  let counted: string;
  try {
    counted = run(["--no-pager", "count-objects", "-v"], env, { cwd: root, encoding: "latin1", stderr: "ignore" });
  } catch (error) {
    if (gitDeadlinePassed(error)) throw error;
    return unplaced;
  }
  for (const line of counted.split("\n")) {
    if (!line.startsWith("alternate: ")) continue;
    const named = line.slice("alternate: ".length);
    const store = printedPath(named, budget);
    if (store === undefined) return unplaced;
    if (!inside(store)) return redirected;
    stores.push(store);
  }
  const link = linkLeaving([gitDir, commonDir], [objects, ...stores], roots, budget);
  if (link === "index") return { kind: "redirected", reason: "client-git: a multi-pack index in the audited folder's object store names a pack by a path instead of a file name, so git would read a pack from another folder; Harvey reads no repository the delivery only points to" };
  if (link === "unplaced") return { kind: "redirected", reason: "client-git: the audited folder's git directory was not read to its end (an entry in it is unreadable, or it holds more entries or deeper folders than Harvey walks), so its links were not shown to stay inside the folder; Harvey reads no repository it has not placed" };
  if (link === "outside") return { kind: "redirected", reason: "client-git: a link inside the audited folder's git directory or object store leads outside the folder (for example a pack folder, a pack or object file, a ref or `HEAD`); Harvey reads no repository the delivery only points to, unless the run names it as a reviewed input" };
  return undefined;
}

/**
 * GitLab #3763: why the list of files git tracks is not asked of the repository git resolves from `root`, or undefined.
 * A repository above the folder may answer, because a target is often a sub-folder of one. One the folder only points to
 * may not: its index lists its own files, so a scan copy built from that list held none of the delivered files and
 * nothing said so. Nor may one kept inside the folder that is another folder's (NESTED). The same pointer in a folder above the target is judged there. A linked worktree above the target
 * keeps its list: git keeps an index for each worktree, and its registration names that worktree back.
 */
function inventoryRefusal(root: string, env: Record<string, string>): ReturnType<typeof ownRepositoryRefusal> {
  const refused = ownRepositoryRefusal(root, env);
  if (refused === undefined) return leadsToNestedRepository(root, env) && !isRegisteredWorktree(root, env) ? NESTED : undefined;
  if (refused.kind !== "enclosing") return refused;
  // Inside a git directory or a bare repository there is no work tree, and git's own answer says so.
  if (run(["--no-pager", "rev-parse", "--is-inside-work-tree"], env, { cwd: root }).trim() !== "true") return undefined;
  const topBytes = /^([^\n]+)\n$/.exec(run(["--no-pager", "rev-parse", "--show-toplevel"], env, { cwd: root, encoding: "latin1" }))?.[1] ?? "";
  const top = toBuffer(topBytes).toString("utf8");
  if (!isAbsolute(top) || bytePath(top) !== topBytes) return refused;
  const above = ownRepositoryRefusal(top, env) ?? (leadsToNestedRepository(top, env) ? NESTED : undefined);
  return above === undefined || isRegisteredWorktree(top, env) ? undefined : above;
}

const NESTED = { kind: "redirected", reason: "client-git: the list of tracked files git keeps for the audited folder is that of another folder in the delivery (a `.git` file or link, or an index that is a link, leads to it); Harvey lists no files from a repository the delivery only points to" } as const;

/**
 * Whether the index git reads for `top` is that of a repository kept inside it: the git directory is, or lies in, the
 * `.git` of a folder below, or its index is a link into another git directory. A git directory kept anywhere else in the
 * folder counts as its own. git is asked only when `top`'s `.git` is not a plain directory that holds its own index.
 */
function leadsToNestedRepository(top: string, env: Record<string, string>): boolean {
  const base = realBytes(bytePath(top));
  if (base === undefined) return false;
  const entry = (path: string): Stats | undefined => lstatSync(toBuffer(path), { throwIfNoEntry: false });
  const own = join(base, ".git"), found = entry(own);
  if (found === undefined || (found.isDirectory() && !entry(join(own, "index"))?.isSymbolicLink())) return false;
  const { gitDir } = gitDirectories(top, env);
  if (gitDir === undefined) return true;
  const index = realBytes(join(gitDir, "index"));
  return (within(gitDir, base) && relative(base, gitDir).split(sep).indexOf(".git") > 0)
    || (index !== undefined && dirname(index) !== gitDir && entry(join(dirname(index), "HEAD")) !== undefined);
}

/** The git directory and the common directory git names for `top`, resolved; undefined when git's answer names none. */
function gitDirectories(top: string, env: Record<string, string>): { gitDir?: string; commonDir?: string } {
  const reply = /^([^\n]+)\n([^\n]+)\n$/.exec(run(["--no-pager", "rev-parse", "--path-format=absolute", "--absolute-git-dir", "--git-common-dir"], env, { cwd: top, encoding: "latin1" }));
  return { gitDir: realBytes(reply?.[1] ?? ""), commonDir: realBytes(reply?.[2] ?? "") };
}

/** Whether `top` is a worktree git registered: its git directory is `worktrees/<name>` of the common directory, holds an index of its own (no link), and its `gitdir` file names `top`'s own `.git` file. */
function isRegisteredWorktree(top: string, env: Record<string, string>): boolean {
  const { gitDir, commonDir } = gitDirectories(top, env);
  const entry = realBytes(bytePath(join(top, ".git")));
  if (gitDir === undefined || commonDir === undefined || entry === undefined || dirname(gitDir) !== join(commonDir, "worktrees")) return false;
  try {
    // Opened without blocking and read only when a file: git does not read this one here, so no deadline covers a FIFO.
    const file = openSync(toBuffer(join(gitDir, "gitdir")), constants.O_RDONLY | constants.O_NONBLOCK);
    let named: string;
    try {
      if (!fstatSync(file).isFile()) return false;
      named = readFileSync(file).toString("latin1").replace(/\r?\n$/, "");
    } finally {
      closeSync(file);
    }
    const index = join(gitDir, "index");
    return realBytes(isAbsolute(named) ? named : join(gitDir, named)) === entry && realBytes(index) === index;
  } catch {
    return false;
  }
}

/** Which kind of ownRepositoryRefusal `error` is, when the launcher threw it: `enclosing` is a folder with no repository of its own. */
export function ownRepositoryRefusalKind(error: unknown): "enclosing" | "redirected" | undefined {
  const kind = (error as { ownRepository?: unknown } | null)?.ownRepository;
  return kind === "enclosing" || kind === "redirected" ? kind : undefined;
}

/** The environment of a command in the repository at `root`, after the refusals that depend on its git and configuration. Runs nothing it reads. */
function repositoryEnv(root: string, keys: string = NAMED_KEYS, command: readonly string[] = []): Record<string, string> {
  const operator = usableGit();
  refuseSpecialGitMetadata(root, command);
  let named: string[] = [];
  try {
    // Without the operator's excludes override, which this read would otherwise list as a key of the client's.
    named = [...new Set(run(["config", "--null", "--name-only", "--get-regexp", keys], gitEnv(operator, [], true), { cwd: root }).split("\0").filter(Boolean))];
  } catch (error) {
    if ((error as { status?: number }).status !== 1) throw error;
  }
  const env = gitEnv(operator, named, named.includes("core.excludesfile"));
  if (named.includes("core.worktree")) {
    const top = real(run(["--no-pager", "rev-parse", "--show-toplevel"], env, { cwd: root }).trim());
    const checkout = checkoutOf(real(root));
    // No path in the message: it reaches the client deliverable as a git refusal (398-S2-2).
    if (checkout === undefined || top !== real(checkout)) throw new Error("client-git: the checkout's core.worktree moves git's working tree outside the checkout; Harvey reads and writes no directory a client's configuration names");
  }
  return env;
}

interface ClientGitOptions {
  input?: string;
  maxBuffer?: number;
  timeout?: number;
  /** stderr is captured by default (it is on a thrown error's `stderr`); "ignore" drops it. */
  stderr?: "pipe" | "ignore";
  /** GitLab #2665: "latin1" returns each byte of stdout as one character, so output that is not UTF-8 compares byte for byte. */
  encoding?: "latin1";
  /**
   * GitLab #3114: "work-tree-inventory" runs one of INVENTORY_READS (where the repository is, which files its index lists) in whatever repository holds
   * the folder, or of one above it, and refuses one the folder only points to (GitLab #3763). src/client-git.test.ts lists every caller that passes it.
   */
  repository?: "work-tree-inventory";
}

/**
 * Run `git <args>` in the client checkout `repo` (or in a clone of it) and return its stdout. It throws as
 * `execFileSync` does (ENOENT when git is absent, a numeric `status` and the captured `stderr` on a non-zero exit), and
 * with a plain Error naming the reason when it refuses. `args` starts with the subcommand.
 */
export function runClientGit(repo: string, args: readonly string[], options: ClientGitOptions = {}): string {
  const { argv, env, root } = prepare(repo, args, options.repository);
  return run(argv, env, { ...options, cwd: root });
}

// GitLab #2639: a repository can change what git reads for an object without changing the object: a replace ref (under
// refs/replace/, which every worktree of a repository shares), a graft file, a shallow file (the commits it lists read
// as having no parents) and a commit-graph file (a commit's parents read from it). Set in the environment, so a git that
// the command starts itself (range-diff's `log`) reads past them too. MEASURED on git 2.54.0: GIT_NO_REPLACE_OBJECTS
// leaves a graft file in force, and a commit missing from a shallow repository then fails the read.
const STORED_OBJECTS: Readonly<Record<string, string>> = { GIT_NO_REPLACE_OBJECTS: "1", GIT_GRAFT_FILE: "/dev/null/grafts", GIT_SHALLOW_FILE: "" };

/**
 * Why a gate `diff` is refused (495-R1-1), or undefined: it must name two commits, as `<a>...<b>`, `<a>..<b>` or `<a> <b>`,
 * with no pathspec, index or outside-repository form. A diff against the working tree refreshes and rewrites the index.
 */
function gateDiffRefusal(args: readonly string[]): string | undefined {
  if (args[0] !== "diff") return undefined;
  const rest = args.slice(1);
  const operands = rest.filter((arg) => !arg.startsWith("-"));
  const twoCommits = operands.length === 2 || (operands.length === 1 && operands[0]!.includes(".."));
  if (twoCommits && !rest.some((arg) => ["--", "--cached", "--staged", "--no-index", "--merge-base"].includes(arg))) return undefined;
  return "client-git: the review gate's diff compares two commits only; a diff against the index or working tree writes the index";
}

/**
 * 495-R3-3: the settings that shape the text the review gate parses from a diff, a `range-diff` (whose own `log -p` reads
 * them too, so they go in the environment rather than as flags) or a listing, pinned to git's defaults. `diff.srcPrefix`
 * and `diff.dstPrefix` named a migration docs/supabase/…, so a High MR read Medium. Every key each row of
 * src/client-git.test.ts (`reads the same text whatever the repository's configuration sets`) plants is either here or
 * leaves the gate's reads unchanged; the MR that added this (!495) lists each. `diff.ignoreSubmodules` undoes OVERRIDES'
 * `all`, which would hide a submodule pointer change from the gate; the gate's diff compares two commits only, so no
 * submodule's repository is opened. A git that does not know a key here ignores it, and the repository's setting with it.
 */
const GATE_TEXT: readonly (readonly [string, string])[] = [
  ["core.commitGraph", "false"],
  ["diff.srcPrefix", "a/"],
  ["diff.dstPrefix", "b/"],
  ["diff.noprefix", "false"],
  ["diff.mnemonicPrefix", "false"],
  ["diff.relative", "false"],
  ["diff.renames", "true"],
  ["diff.renameLimit", "1000"],
  ["diff.orderFile", "/dev/null"],
  ["diff.algorithm", "myers"],
  ["diff.indentHeuristic", "true"],
  // GitLab #2697: with `diff.context=0` the binding's pair diffs and range-diff's own log carried no context, so an
  // inserted line read the same wherever in its function it went; `interHunkContext` fuses hunks a `--unified=0` read splits.
  ["diff.context", "3"],
  ["diff.interHunkContext", "0"],
  ["diff.ignoreSubmodules", "none"],
  ["color.ui", "false"],
  ["color.diff", "false"],
  ["core.abbrev", "auto"],
];

function storedObjectsEnv(env: Record<string, string>): Record<string, string> {
  const pinned: Record<string, string> = { ...env, ...STORED_OBJECTS };
  const start = Number(env.GIT_CONFIG_COUNT);
  GATE_TEXT.forEach(([key, value], offset) => {
    pinned[`GIT_CONFIG_KEY_${start + offset}`] = key;
    pinned[`GIT_CONFIG_VALUE_${start + offset}`] = value;
  });
  pinned.GIT_CONFIG_COUNT = String(start + GATE_TEXT.length);
  return pinned;
}

/**
 * GitLab #2639: runClientGit for a checkout of Harvey's own repository whose `.git` the caller does not trust: the review
 * gate's reads of a merge request's checkout, and of the main checkout it runs from, which as a worktree shares that
 * `.git`. The same refusals, environment and overrides as a client checkout, and every object read as it is stored
 * (STORED_OBJECTS); it also takes GATE_READS, a diff only between two commits. The runner reads the repository's configuration on its first command and keeps that environment for
 * the rest. Each command returns stdout (decoded as UTF-8, or one character per byte with `{ encoding: "latin1" }`), or
 * undefined when git exits non-zero; a refusal, or no git installed, throws. `{ input }` is written to its stdin (the
 * gate's `cat-file --batch`, GitLab #2750).
 */
export function storedObjectsGit(repo: string, options: Pick<ClientGitOptions, "maxBuffer"> = {}): (args: readonly string[], read?: Pick<ClientGitOptions, "encoding" | "input">) => string | undefined {
  const root = resolve(repo);
  let env: Record<string, string> | undefined;
  return (args, read = {}) => {
    const refused = gateDiffRefusal(args);
    if (refused) throw new Error(refused);
    const argv = reviewedArgv(root, args, GATE_READS);
    // Asked on every call: the environment is read once, and each command waits on its own entries.
    refuseSpecialGitMetadata(root, args);
    env ??= namingRequest(args[0]!, () => storedObjectsEnv(repositoryEnv(root, GATE_NAMED_KEYS, args)));
    try {
      return run(argv, env, { ...options, ...read, cwd: root });
    } catch (error) {
      if (typeof (error as { status?: unknown }).status === "number") return undefined;
      throw error;
    }
  };
}

/** What the fetch needs to reach a remote, beside the launcher's own environment: the ssh agent, the proxies and the certificate stores. No credential helper and no global configuration. */
const FETCH_TRANSPORT = ["SSH_AUTH_SOCK", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "SSL_CERT_FILE", "SSL_CERT_DIR"] as const;
/** Ranked after the launcher's overrides, which refuse every transport and ssh itself: https, ssh without a prompt, and a local path, and nothing a fetch does beside the one ref. */
const FETCH_CONFIG: readonly (readonly [string, string])[] = [
  ["protocol.https.allow", "always"],
  ["protocol.ssh.allow", "always"],
  ["protocol.file.allow", "always"],
  ["core.sshCommand", "ssh -oBatchMode=yes"],
  ["credential.interactive", "false"],
  ["fetch.recurseSubmodules", "false"],
  ["fetch.writeCommitGraph", "false"],
];
const FETCH_TIMEOUT_MS = 120_000;

/**
 * GitLab #2614 (operator ruling 2026-12-07): fetch `refs/heads/main` from the one URL the remote "origin" of `repo`
 * names, for the review gate, where `repo` is the checkout the gate runs from, never the one under review. Returns the
 * commit fetched; its objects are then in `repo`'s object store, and nothing else of `repo` changes.
 *
 * 394-S1-1: git obeys a configuration section whose remote NAME is the URL it is given (its own `url`, and an
 * `uploadpack` program it starts through a shell), and a pull request's worktree shares `repo`'s configuration. So the
 * fetch runs in an empty bare repository made here and removed before this returns, which has no configuration, hook or
 * remote of its own and writes its objects to `repo`'s object directory (GIT_OBJECT_DIRECTORY); the two refs written
 * (main as fetched, and the commit `repo` has checked out, so that only what `repo` lacks is sent) are that repository's. Of `repo`'s configuration only the value of `remote.origin.url` is read, as data: no
 * `url.*.insteadOf` rule, no `remote.*` setting and no credential helper of `repo` applies, and the remote's program is
 * named on the command line. A path that is not absolute is read from `repo`. The environment is storedObjectsGit's
 * (no hook, no prompt, no global configuration) with https, ssh in batch mode and a local path as the only transports,
 * and the fetch stops after FETCH_TIMEOUT_MS. 394-S1-2: that URL is still the shared configuration's, so what is
 * fetched proves nothing about main; the caller holds a commit it was given (--main-sha) and uses this only to get its
 * objects. Throws when the remote names no single URL or the fetch fails, with git's reason summarised as every launcher
 * error is.
 */
export function fetchOriginMain(repo: string): string {
  const root = resolve(repo);
  const operator = usableGit();
  let urls: string[] = [];
  try {
    urls = run(["config", "--null", "--get-all", "remote.origin.url"], gitEnv(operator, [], true), { cwd: root }).split("\0").filter(Boolean);
  } catch (error) {
    if ((error as { status?: number }).status !== 1) throw error;
  }
  if (urls.length !== 1 || urls[0]!.startsWith("-")) throw new Error(`client-git: the checkout's remote "origin" names ${urls.length === 0 ? "no" : urls.length === 1 ? "an option, not a" : "more than one"} URL, so there is no one place to fetch main from`);
  const url = /^[A-Za-z][A-Za-z0-9+.-]*:|^[^/]*:/.test(urls[0]!) || isAbsolute(urls[0]!) ? urls[0]! : resolve(root, urls[0]!);
  const objects = storedObjectsGit(root)(["rev-parse", "--path-format=absolute", "--git-path", "objects"])?.replace(/\n$/, "");
  if (!objects || !isAbsolute(objects) || objects.includes("\n")) throw new Error("client-git: the checkout's object store was not found");
  const scratch = mkdtempSync(join(tmpdir(), "harvey-fetch-"));
  try {
    run(["init", "--quiet", "--bare", "--template=", "--object-format=sha1", scratch], gitEnv(operator, [], false));
    const env: Record<string, string> = { ...storedObjectsEnv(gitEnv(operator, [], false)), GIT_OBJECT_DIRECTORY: objects };
    for (const name of FETCH_TRANSPORT) {
      const value = process.env[name];
      if (value) env[name] = value;
    }
    const start = Number(env.GIT_CONFIG_COUNT);
    FETCH_CONFIG.forEach(([key, value], offset) => {
      env[`GIT_CONFIG_KEY_${start + offset}`] = key;
      env[`GIT_CONFIG_VALUE_${start + offset}`] = value;
    });
    env.GIT_CONFIG_COUNT = String(start + FETCH_CONFIG.length);
    // 394-R2-1: a repository with no ref offers the remote nothing, and the remote then sends all of main, into a second
    // full pack, on every run. One ref here, naming the commit `repo` has checked out, lets git offer what `repo`'s store
    // holds. Not for a shallow `repo`: this repository does not know where that history stops, and the pack the remote
    // then sends does not resolve; there the whole of main is fetched, as before.
    // The shallow file is looked for by name: storedObjectsGit reads history with that file out of force.
    const shallow = storedObjectsGit(root)(["rev-parse", "--path-format=absolute", "--git-path", "shallow"])?.replace(/\n$/, "");
    const whole = shallow !== undefined && isAbsolute(shallow) && !existsSync(shallow);
    const held = whole ? storedObjectsGit(root)(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])?.trim() : undefined;
    if (held && /^[0-9a-f]{40}$/.test(held)) run(["--no-pager", "-C", scratch, "update-ref", "--no-deref", "refs/harvey/held", held], env);
    run(["--no-pager", "-C", scratch, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--upload-pack", "git-upload-pack", url, "+refs/heads/main:refs/harvey/main"], env, { timeout: FETCH_TIMEOUT_MS });
    const tip = run(["--no-pager", "-C", scratch, "rev-parse", "--verify", "--quiet", "refs/harvey/main^{commit}"], env).trim();
    if (!/^[0-9a-f]{40}$/.test(tip)) throw new Error("client-git: the fetch of main left no commit");
    return tip;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

/**
 * GitLab #3495: how the commit `result` of `repo` differs from the merge git itself makes of `ours` and `theirs`:
 * `conflicts`, the paths git left unmerged, and `differing`, every path whose content or mode in `result` is not the
 * automatic merge's. A string is why there is no answer.
 *
 * `git merge-tree --write-tree` writes the trees it makes, and a repository's configuration and attributes choose merge
 * drivers and rename rules. So it runs in an empty bare repository made here, which borrows the repository's object
 * directory (objects/info/alternates) and has no configuration, attributes, refs or grafts of its own; that repository is
 * removed before this returns, and `repo` is only read. Git also reads what else a borrowed object directory holds, so the
 * merge runs under storedObjectsGit's whole environment, GATE_TEXT's settings included. MEASURED 2026-12-24 on git 2.54.0:
 * those settings gave the same answer as git's defaults on the last 400 merges of Harvey's main.
 */
export function automaticMergeDifference(repo: string, ours: string, theirs: string, result: string): { conflicts: string[]; differing: string[] } | string {
  if ([ours, theirs, result].some((id) => !/^[0-9a-f]{40}$/.test(id))) return "a commit of the merge is not named by a full sha";
  const operator = operatorGit();
  const objects = storedObjectsGit(repo)(["rev-parse", "--path-format=absolute", "--git-path", "objects"])?.replace(/\n$/, "");
  if (!objects || !isAbsolute(objects) || objects.includes("\n")) return "the repository's object store was not found";
  const scratch = mkdtempSync(join(tmpdir(), "harvey-merge-"));
  try {
    run(["init", "--quiet", "--bare", "--template=", "--object-format=sha1", scratch], gitEnv(operator, [], false));
    writeFileSync(join(scratch, "objects", "info", "alternates"), `${objects}\n`);
    let merged: string;
    try {
      merged = run(["--no-pager", "-C", scratch, "merge-tree", "--write-tree", "--no-messages", "--name-only", "-z", ours, theirs], storedObjectsEnv(gitEnv(operator, [], false)));
    } catch (error) {
      // Exit 1 is a merge with conflicts, whose tree and paths are on stdout; any other failure is no answer.
      if (gitDeadlinePassed(error)) throw error;
      const { status, stdout } = error as { status?: unknown; stdout?: unknown };
      if (status !== 1) return `git ${operator.version?.join(".") ?? "of an unidentified version"} did not answer \`merge-tree --write-tree\` (it needs git 2.38 or later and every object of both commits)`;
      merged = String(stdout);
    }
    const [tree = "", ...conflicts] = merged.split("\0");
    if (!/^[0-9a-f]{40}$/.test(tree) || conflicts.pop() !== "") return "git merge-tree answered in an unexpected shape";
    const differing = storedObjectsGit(scratch, { maxBuffer: 64 * 1024 * 1024 })(["diff", "--name-only", "-z", "--no-renames", tree, result]);
    if (differing === undefined) return "the automatic merge was not compared with the merge commit: git diff failed";
    return { conflicts, differing: differing.split("\0").filter(Boolean) };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

/**
 * runClientGit for a caller that must not block on the command itself. It rejects with an Error carrying `code` (the exit
 * status, or the signal's name), `stdout` and `stderr`, or with the spawn error (ENOENT when git is absent).
 */
export function runClientGitAsync(repo: string, args: readonly string[], options: Pick<ClientGitOptions, "input" | "maxBuffer" | "timeout" | "repository"> = {}): Promise<string> {
  return new Promise((done, fail) => {
    const { argv, env, root } = prepare(repo, args, options.repository);
    // spawn, not execFile, which always opens a stdin pipe: with no input the child gets none (the hosted run of !398
    // crashed ending the stdin of a git that had already exited). With input, a child that exits before reading all of
    // it makes the write fail (EPIPE); that must not end this process, and the child's exit status decides the result.
    const child = spawn(GIT, argv, {
      cwd: root,
      env,
      stdio: [options.input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    });
    const timeout = options.timeout ?? deadlineMs();
    // Not spawn's own `timeout`: "close" waits for the pipes, which a process git started can still hold after git is killed.
    let expired = false;
    const timer = setTimeout(() => {
      expired = true;
      child.kill("SIGKILL");
      child.stdout?.destroy();
      child.stderr?.destroy();
    }, timeout);
    const limit = options.maxBuffer ?? 1024 * 1024;
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let size = 0;
    let overflow = false;
    const collect = (into: Buffer[]) => (chunk: Buffer): void => {
      size += chunk.length;
      if (size > limit) {
        overflow = true;
        child.kill();
      } else into.push(chunk);
    };
    child.stdout?.on("data", collect(out));
    child.stderr?.on("data", collect(err));
    child.on("error", (error) => {
      clearTimeout(timer);
      fail(error);
    });
    child.on("close", (status, signal) => {
      clearTimeout(timer);
      if (expired) return fail(deadlineError(subcommandOf(argv), timeout));
      const [stdout, stderr] = [Buffer.concat(out).toString("utf8"), Buffer.concat(err).toString("utf8")];
      if (status === 0 && !overflow) return done(stdout);
      fail(refusal(repo, subcommandOf(argv), { status, signal, stderr, stdout, ...(overflow ? { note: "output passed maxBuffer" } : {}) }));
    });
    if (options.input !== undefined) {
      child.stdin?.on("error", () => {});
      child.stdin?.end(options.input);
    }
  });
}

/**
 * Kills the processes whose arguments hold `mark`, and what they started: an upload-pack run as a program of its own does
 * not repeat its parent's settings. A table that is not read is said, never thrown: the refusal follows.
 */
function endMarked(mark: string, unseen: string): void {
  let table: string;
  try {
    table = execFileSync("/bin/ps", ["-A", "-ww", "-o", "pid=,ppid=,args="], { env: { LC_ALL: "C" }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5_000, maxBuffer: 16 * 1024 * 1024 });
  } catch {
    process.stderr.write(`client-git: the process table was not read, so ${unseen} may still be running\n`);
    return;
  }
  const rows = table.split("\n").flatMap((line) => {
    const match = /^\s*(\d+)\s+(\d+)\s(.*)$/.exec(line);
    return match ? [{ pid: Number(match[1]), ppid: Number(match[2]), args: match[3]! }] : [];
  });
  const marked = new Set(rows.filter((row) => row.args.includes(mark)).map((row) => row.pid));
  // A set holds each process once and is walked as it grows, so this is at most one pass over the table for each.
  for (const pid of marked) for (const row of rows) if (row.ppid === pid) marked.add(row.pid);
  for (const pid of marked) {
    if (pid <= 1 || pid === process.pid) continue;
    try {
      process.kill(pid, "SIGKILL");
    } catch (error) {
      // ESRCH: it ended since the listing. EPERM (macOS): it has ended and waits to be reaped.
      const { code } = error as { code?: unknown };
      if (code !== "ESRCH" && code !== "EPERM") throw error;
    }
  }
}

/**
 * Clone the client checkout `source` into `destination` (a directory Harvey owns, empty or absent), reading only its
 * objects and refs; afterwards `destination` is a repository the writing subcommands may run in. The local `file`
 * transport is the one protocol allowed. The clone is started outside the source, so the source's configuration is not
 * the command's, and a clone copies no configuration, hook or include from its source. `shared` borrows the source's
 * object store (objects/info/alternates) instead of copying it; `checkout: false` leaves the work tree empty.
 */
export function cloneClientRepository(source: string, destination: string, options: { shared?: boolean; checkout?: boolean } = {}): string {
  const operator = usableGit();
  refuseSpecialGitMetadata(source, ["clone"]);
  const gitDir = namingRequest("clone", () => cloneSourceGitDir(source));
  const lazyFetch = namingRequest("clone", () => lazyFetchRefusalAt(gitDir, operator));
  if (lazyFetch) throw new Error(lazyFetch);
  const flags = [options.shared ? "--shared" : "--no-hardlinks", ...(options.checkout === false ? ["--no-checkout"] : [])];
  const timeout = deadlineMs();
  // GitLab #4089: a clone's upload-pack is a process of its own that waits on the pipe after git is killed (MEASURED on git
  // 2.43.0), so it is marked with a setting no other process has and ended by that. The clone stays in the caller's process
  // group (as in src/probe-exec.ts, GitLab #2604), so what stops the run's group still reaches all of it (561-R1-1).
  const mark = `harvey.clonerun=${randomUUID()}`;
  try {
    execFileSync(GIT, cloneArgv(gitDir, destination, flags, UPLOAD_PACK.replace(/^git /, `git -c ${mark} `)), { cwd: neutralCwd(), env: cloneEnv(operator), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout, killSignal: "SIGKILL" });
  } catch (error) {
    if ((error as { code?: unknown }).code === "ETIMEDOUT") {
      endMarked(mark, "the clone's upload-pack");
      throw deadlineError("clone", timeout);
    }
    throw summarized(error, gitDir, "clone");
  }
  OWN_CLONES.push(real(resolve(destination)));
  return gitDir;
}

/**
 * The fix tier's disposable checkout of `commit`: a clone of the client's repository that borrows its objects, with
 * `commit` checked out detached. Nothing is written into the client's own repository, so no hook, filter or
 * core.worktree of its configuration is in play; the caller removes `destination`.
 *
 * It refuses a commit whose tree is not all in the client's repository (GitLab #2420): a partial clone holds only the
 * files it has fetched, the clone reaches no remote for the rest, and `git checkout` then prints an error for each
 * missing file and still exits 0, leaving a work tree without them (MEASURED 2026-12-01, git 2.54.0).
 */
export async function checkoutClientCommit(source: string, destination: string, commit: string): Promise<void> {
  const gitDir = cloneClientRepository(source, destination, { shared: true, checkout: false });
  const objects = await runClientGitAsync(destination, ["rev-list", "--objects", "--no-walk", "--missing=print", commit], { maxBuffer: 256 * 1024 * 1024 });
  const missing = objects.split("\n").filter((line) => line.startsWith("?")).length;
  if (missing > 0) {
    const partial = namesPromisor(gitDir, operatorGit());
    throw new Error(`client-git: ${missing} object(s) of the commit's tree are not in the client's repository${partial ? ", which is a partial clone (its configuration names a promisor remote): Harvey fetches nothing from the client's remote, so the files it never fetched are absent" : ""}; Harvey checks out no incomplete tree to verify a fix against`);
  }
  await runClientGitAsync(destination, ["checkout", "--quiet", "--detach", commit]);
}

/** The verified diff on its baseline, everything the fix commit is made from; `date` is git's `<seconds> <offset>`. */
export interface FixCommitRecipe {
  baseline: string;
  diff: string;
  message: string;
  date: string;
}

/** The operator's author and committer as `[name, email]`, from their own configuration or GIT_AUTHOR_* and GIT_COMMITTER_*; never a guessed one. */
function operatorIdentity(): { author: readonly [string, string]; committer: readonly [string, string] } {
  const ident = (variable: string): readonly [string, string] => {
    const match = /^(.*) <([^<>]*)> \d+ [+-]\d{4}$/.exec(operatorRead(["-c", "user.useConfigOnly=true", "var", variable])?.trim() ?? "");
    if (!match) throw new Error(`client-git: the operator's git identity is not set (${variable} has no configured user.name and user.email), so Harvey makes no fix commit; set them in the operator's git configuration`);
    return [match[1]!, match[2]!];
  };
  return { author: ident("GIT_AUTHOR_IDENT"), committer: ident("GIT_COMMITTER_IDENT") };
}

/**
 * GitLab #2442: commit `recipe.diff` on `recipe.baseline` in `clone` (a repository cloneClientRepository made), with the
 * operator's identity and `recipe.date`, and return the commit's id. It is made on an index file of its own from the
 * baseline's tree (`apply --cached`), so the clone's index, work tree and HEAD are left as they were, and the same recipe
 * gives the same commit in any clone of the repository: the live push rebuilds it that way (pushClientCommit).
 */
export function buildFixCommit(clone: string, recipe: FixCommitRecipe): string {
  const { author, committer } = operatorIdentity();
  const scratch = mkdtempSync(join(tmpdir(), "harvey-fix-index-"));
  const own = (args: readonly string[], extra: Record<string, string>, options: ClientGitOptions = {}): string => {
    const { argv, env, root } = prepare(clone, args);
    return run(argv, { ...env, GIT_INDEX_FILE: join(scratch, "index"), ...extra }, { ...options, cwd: root }).trim();
  };
  try {
    const baseline = own(["rev-parse", "--verify", "--quiet", `${recipe.baseline}^{commit}`], {});
    own(["read-tree", baseline], {});
    own(["apply", "--cached", "-"], {}, { input: recipe.diff });
    const tree = own(["write-tree"], {});
    return own(["commit-tree", tree, "-p", baseline, "-F", "-"], {
      GIT_AUTHOR_NAME: author[0], GIT_AUTHOR_EMAIL: author[1], GIT_AUTHOR_DATE: recipe.date,
      GIT_COMMITTER_NAME: committer[0], GIT_COMMITTER_EMAIL: committer[1], GIT_COMMITTER_DATE: recipe.date,
    }, { input: recipe.message });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

// ---- The fix tier's live delivery (GitLab #2413) ---------------------------------------------------------------------
// A push needs what the launcher withholds from every other child: the operator's credential helpers and ssh setup
// (global configuration, HOME, SSH_AUTH_SOCK) and a network transport. It gets them, and nothing of the client's
// configuration: it runs in a clone Harvey makes (cloneClientRepository copies no configuration, hook or include from the
// client's repository), to the one push URL the checkout's remote "origin" names, read as data and accepted only as an
// https or ssh URL, with every other protocol refused. The client's url.<base>.insteadOf and pushInsteadOf rewrites are
// not applied (the operator's own are, from their global configuration). gh is pointed at the repository with GH_REPO
// and started outside the checkout, so it reads no repository there. MEASURED before this change (git 2.54.0): a push
// from the client's checkout to a local bare remote ran its pre-push hook and its remote.origin.receivepack, and gh,
// started in the checkout, ran its core.fsmonitor through `git status` and saw the parent's HARVEY_* variables.

/** Operator variables a push or gh is given beside clientChildEnv's allowlist: the ssh agent, the operator's own ssh, askpass and git configuration choices, and the proxies. */
const OPERATOR_TRANSPORT = [
  "SSH_AUTH_SOCK", "SSH_AGENT_PID", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_TERMINAL_PROMPT",
  "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM",
  "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
] as const;
/** What gh reads to authenticate and to find its host and configuration. */
const OPERATOR_GH = ["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", "GH_CONFIG_DIR", "GH_PROMPT_DISABLED"] as const;
/** Command-line settings of the push: they rank above the operator's own configuration. */
const PUSH_CONFIG = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always"];

const operatorEnv = (names: readonly string[], grants: Record<string, string | undefined> = {}): Record<string, string> =>
  clientChildEnv(process.env, { ...Object.fromEntries(names.map((name) => [name, process.env[name]])), ...grants });

// git decodes an ssh URL before it looks for the host, under each of its three names for ssh.
const sshEncodedSlash = (url: string): boolean => /^(?:ssh|git\+ssh|ssh\+git):\/\/[^/?#]*%2f/i.test(url);

/**
 * GitLab #4160: whether git or curl would take part of a URL's user name or password for its host. git decodes `%XX` in
 * an ssh URL and then ends the host at the first `/`, so `%2F` moves it there (MEASURED on git 2.43.0: `%3F` and `%23`
 * do not); curl ends it at the first raw `/`, `?` or `#`. An `@` after such a raw
 * mark is taken as the user part's own when the mark is `?` or `#`, or when what stands before it names no `@` and no
 * dotted host.
 */
function movesHost(url: string): boolean {
  const parts = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)(.*)$/s.exec(url);
  if (!parts) return false;
  const [, authority = "", rest = ""] = parts;
  if (sshEncodedSlash(url)) return true;
  return rest.includes("@") && (!rest.startsWith("/") || !/[@.]/.test(authority));
}

function decodedPath(pathname: string): string {
  try {
    return decodeURIComponent(pathname);
  } catch {
    // Node's own message is "URI malformed", which does not say what was malformed.
    throw new Error("client-git: the path of the checkout's remote \"origin\" push URL holds a percent-encoded byte that is not valid UTF-8; Harvey pushes to no such URL");
  }
}

/** The one push URL of the client checkout's remote "origin", as host and repository path; the reason names no URL, which can hold a credential. */
function originPushTarget(repo: string, operator: OperatorGit): { url: string; host: string; path: string } {
  const values = (key: string): string[] => {
    try {
      return run(["config", "--null", "--get-all", key], gitEnv(operator, [], true), { cwd: resolve(repo) }).split("\0").filter(Boolean);
    } catch (error) {
      if ((error as { status?: number }).status !== 1) throw error;
      return [];
    }
  };
  const pushUrls = values("remote.origin.pushurl");
  const urls = pushUrls.length > 0 ? pushUrls : values("remote.origin.url");
  if (urls.length !== 1) throw new Error(`client-git: the checkout's remote "origin" names ${urls.length === 0 ? "no" : "more than one"} push URL; Harvey pushes a fix branch to exactly one`);
  const url = urls[0]!;
  // git prints a push error a line at a time, with `?` for a control character, and decodes `%XX` before it sends a path.
  if (/[\p{Cc}\u2028\u2029]|%(?:[01][0-9A-Fa-f]|7[Ff])/u.test(url)) throw new Error("client-git: the checkout's remote \"origin\" push URL holds a line break or other control character, written out or percent-encoded; Harvey pushes to no such URL");
  if (movesHost(url)) throw new Error("client-git: the checkout's remote \"origin\" push URL holds a slash, question mark or hash where its user name or password stands (written out, or a slash percent-encoded in an ssh URL), so git or curl could take part of that for the host; Harvey pushes to no such URL");
  const host = /^[A-Za-z0-9][A-Za-z0-9.-]*$/;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(url)) {
    let parsed: URL | undefined;
    try {
      parsed = new URL(url);
    } catch { /* refused below */ }
    if (parsed && ["https:", "ssh:"].includes(parsed.protocol) && host.test(parsed.hostname)) return { url, host: parsed.hostname, path: decodedPath(parsed.pathname) };
  } else {
    // scp-like `[user@]host:path`: no `::` (a remote helper's address), and a host that starts with a letter or digit, never an option's `-`.
    const scp = /^(?:[A-Za-z0-9._~+-]+@)?([^@:/]+):([^:\s][^\s]*)$/.exec(url);
    if (scp && !url.includes("::") && host.test(scp[1]!)) return { url, host: scp[1]!, path: scp[2]! };
  }
  throw new Error("client-git: the checkout's remote \"origin\" push URL is not an https or ssh URL; Harvey pushes a fix branch over https or ssh only, so that no transport the client's configuration names runs");
}

/**
 * Whether git accepts `branch` as a branch name (git-check-ref-format). No accepted name holds a colon, so none names a
 * second ref where it is written into a refspec, which git splits at its last colon.
 */
export function isGitBranchName(branch: string): boolean {
  if (branch.startsWith("-") || branch.endsWith(".") || branch.includes("..") || branch.includes("@{")) return false;
  // What git refuses: space, controls, DEL and these seven. `!-}` is printable ASCII but for `~`.
  if (/[^!-}\u0080-\uffff]|[~^:?*[\\]/.test(branch)) return false;
  return branch.split("/").every((part) => part !== "" && !part.startsWith(".") && !part.endsWith(".lock"));
}

/**
 * Push the fix commit `fixCommit` to `refs/heads/<branch>` of the one push URL the client checkout's remote "origin"
 * names. The push runs in a clone Harvey makes, with the operator's credential and ssh setup, over https or ssh only; the
 * clone is removed afterwards. GitLab #2442: the clone the fix was verified in is gone, so the commit is rebuilt there from
 * `recipe` (buildFixCommit) and pushed only when it is `fixCommit` itself, byte for byte what was verified. Throws as
 * execFileSync does, or with the reason it refuses.
 */
export function pushClientCommit(repo: string, fixCommit: string, recipe: FixCommitRecipe, branch: string): void {
  if (recipe.baseline.startsWith("-")) throw new Error("client-git: a push source starting with '-' is refused");
  if (!isGitBranchName(branch)) throw new Error(`client-git: refusing to push a branch name git would not accept or that names a second ref: ${redactTerminalLine(branch)}`);
  const operator = usableGit();
  const { url, path } = originPushTarget(repo, operator);
  const baseline = runClientGit(repo, ["rev-parse", "--verify", "--quiet", `${recipe.baseline}^{commit}`]).trim();
  const scratch = mkdtempSync(join(tmpdir(), "harvey-push-"));
  try {
    const clone = join(scratch, "repo");
    cloneClientRepository(repo, clone, { shared: true, checkout: false });
    const commit = buildFixCommit(clone, { ...recipe, baseline });
    if (commit !== fixCommit) throw new Error(`client-git: the fix commit rebuilt from the baseline and the verified diff is ${commit}, not the verified ${fixCommit} (the baseline, the operator's git identity or the diff changed since verification); Harvey pushes only the commit it verified`);
    // GitLab #4207: an http(s) transport helper outlives a killed git (MEASURED on git 2.43.0 against a stalled server). Its
    // arguments repeat the remote's name and none of git's -c settings, so the name is what marks this push's processes.
    const remote = `harvey-fix-${randomUUID()}`;
    // The URL can hold a credential the client wrote into it, so it travels in the environment, never in the argv.
    const env = { ...operatorEnv(OPERATOR_TRANSPORT), GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: `remote.${remote}.url`, GIT_CONFIG_VALUE_0: url };
    // GitLab #2504 (433-S1-1): git hides a URL's user and password in its push error but prints its query, which a client
    // can fill with a token, and the error names this temporary clone. The error is summarised as every other launcher
    // error is (refusal), so neither reaches the operator's terminal through an uncaught throw.
    const timeout = deadlineMs();
    // The operator's url.<base>.insteadOf rules can turn an https URL, where an encoded slash in the login is harmless,
    // into an ssh one, where git decodes it and hands ssh part of the login as the host. A rule keeps the rest of the URL,
    // so only a URL holding %2F is asked about. `remote get-url` refuses a remote configured only in the environment;
    // `remote -v` lists it (MEASURED on git 2.43.0).
    if (/%2f/i.test(url)) {
      const listed = run([...PUSH_CONFIG, "--no-pager", "-C", clone, "remote", "-v"], env).split("\n");
      const used = listed.find((line) => line.startsWith(`${remote}\t`) && line.endsWith(" (push)"))?.slice(remote.length + 1, -" (push)".length);
      if (used === undefined) throw new Error("client-git: git did not report the URL it would push to, so Harvey does not push");
      if (sshEncodedSlash(used)) throw new Error("client-git: the URL git would push to for the checkout's remote \"origin\", after your url.<base>.insteadOf rules, is an ssh URL with a slash percent-encoded where its user name or password stands, so ssh would take part of that for the host; Harvey pushes to no such URL");
    }
    try {
      execFileSync(GIT, [...PUSH_CONFIG, "--no-pager", "-C", clone, "push", "--quiet", "--no-verify", remote, `${commit}:refs/heads/${branch}`], { cwd: neutralCwd(), env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout, killSignal: "SIGKILL" });
    } catch (error) {
      // Not deadlineError: a push waits on the network or a credential prompt, and the remote may have taken the branch.
      if ((error as { code?: unknown }).code === "ETIMEDOUT") {
        endMarked(remote, "the push's transport helper");
        // ssh is git's own child and carries no mark, so the message never says the transfer stopped.
        throw new Error(`client-git: \`git push\` did not finish within ${timeout / 1000} s, so Harvey stopped git. The transfer may still complete (a program git started, such as ssh, can still be sending, and the remote may already hold the data): before pushing again, look on the remote itself for the branch ${branch} at commit ${commit}`);
      }
      throw summarized(error, clone, "push", destinationForms(url, path), pushLogin(url));
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

/**
 * The whole environment of the fix tier's gh child: clientChildEnv's allowlist, the operator's gh and transport
 * variables, and GH_REPO, so gh names the client's repository without reading one. GH_REPO is the operator's own when set,
 * otherwise `<host>/<owner>/<repo>` from the push URL the client checkout's remote "origin" names, with GH_HOST pinned to
 * the host that URL was checked against.
 */
export function operatorGhEnv(repo: string): Record<string, string> {
  if (process.env.GH_REPO) return operatorEnv([...OPERATOR_TRANSPORT, ...OPERATOR_GH], { GH_REPO: process.env.GH_REPO });
  const { host, path } = originPushTarget(repo, usableGit());
  // 408-S1-2: `gh api` sends the request to its own host whatever host GH_REPO names, so a push URL on any other host
  // would have the draft pull request, finding text and all, posted with the operator's token to a same-named repository
  // the client never named. GH_HOST is never set from the client's URL: gh would then send the operator's enterprise
  // token to a host the client chose.
  const ghHost = process.env.GH_HOST || "github.com";
  if (host.toLowerCase() !== ghHost.toLowerCase()) throw new Error(`client-git: the checkout's remote "origin" push URL is not on the host gh sends its requests to (${process.env.GH_HOST ? "GH_HOST" : "github.com, as no GH_HOST is set"}), so the draft pull request would go to a repository of the same name there; Harvey does not start gh. Set GH_REPO (and GH_HOST for that host) to open it`);
  const name = /^\/?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/.exec(path);
  if (!name) throw new Error("client-git: the checkout's remote \"origin\" push URL does not name an <owner>/<repository> pair for gh; set GH_REPO to the repository the draft pull request belongs to");
  // GitLab #2443: with no GH_HOST, gh uses the only host its own hosts.yml names, not github.com. MEASURED 2026-12-01 (gh
  // 2.92.0, a logging proxy, the real openDraftPr): an operator signed in only to ghe.corp.example, on a github.com
  // client, sent `CONNECT ghe.corp.example:443`. So gh is given the host the URL was compared with, which is the
  // operator's GH_HOST or github.com, never one taken from the client's URL.
  return operatorEnv([...OPERATOR_TRANSPORT, ...OPERATOR_GH], { GH_REPO: `${host}/${name[1]}/${name[2]}`, GH_HOST: ghHost });
}

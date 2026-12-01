// GitLab #2348: the one place Harvey starts git with a client's checkout as the repository. A checkout delivered with
// its `.git` directory carries a `.git/config` the client wrote, and git runs commands that file names: core.fsmonitor
// on `status`, `ls-files` and `diff-index`, a filter driver's clean, smudge or process command, a diff driver's textconv
// or external command, hooks (files in `.git/hooks` or core.hooksPath, and since git 2.54 `hook.<name>.command` entries
// in the configuration itself), a signature program, and a partial clone's upload-pack or ssh command. MEASURED before
// this change (git 2.54.0) through the real hotspot-scan, static-detect and fix tier: each ran a planted marker command.
//
// Two rules:
//   1. In the client's own repository Harvey runs only commands that read: rev-parse, ls-files, status, diff-index, log
//      and check-attr. Per githooks(5) the hook events are fired by commands that write the index (post-index-change),
//      update a reference (reference-transaction) or check out (post-checkout); none of these does, with optional locks
//      off. Anything that writes (checkout, apply) runs only in a repository this process cloned from the client with
//      cloneClientRepository: a clone copies no configuration, hook or include from its source.
//   2. Every git child here, read or write:
//      - is refused unless the installed git is first shown to honour the overrides below (git 2.31 added the
//        GIT_CONFIG_COUNT channel; older git would ignore it silently and protect nothing);
//      - reads no system or global configuration and gets an empty HOME Harvey owns, so no operator file is reachable
//        through `~` and a client `~/` path expands harmlessly; the operator's own safe.directory entries and global
//        excludes file (data, never a program) are carried over expanded;
//      - gets OVERRIDES git ranks above any configuration file, plus, for every command the repository's own
//        configuration (with its includes, read in the same repository context the command runs in, by `git config`,
//        which runs none of them) names: an empty filter, diff or merge command, a disabled hook, a refused protocol;
//      - is refused when the client's core.worktree moves the working tree away from the checkout;
//      - runs only a reviewed subcommand, with the flags that keep a diff from an external diff or textconv and
//        diff-index out of submodules;
//      - gets an environment built here, never the parent's, so no HARVEY_* or engagement variable and no GIT_DIR,
//        GIT_EXEC_PATH or GIT_CONFIG_PARAMETERS from the parent reaches it, and starts in the filesystem root.
// src/client-git.test.ts proves each with a marker command and fails on a git child started in first-party code
// anywhere but here, except where a reviewed row says the repository is Harvey's own or one Harvey created.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, isAbsolute, join, parse, resolve, sep } from "node:path";

const GIT = "git";
// 398-S2-1: a clone's upload-pack runs in the client's repository, and git strips GIT_CONFIG_COUNT from its environment,
// so none of OVERRIDES reaches it. A partial clone's lazy fetch from there would run the client's promisor transport on
// a git whose upload-pack does not refuse that itself (before 2.45.1). Settings given with -c travel in
// GIT_CONFIG_PARAMETERS, which upload-pack and the fetch it would start both inherit.
const UPLOAD_PACK = "git -c protocol.allow=never -c core.sshCommand=false -c core.fsmonitor=false upload-pack";
const MINIMUM_GIT: readonly [number, number] = [2, 31];

/** Settings git ranks above every configuration file (the environment pairs lose only to `git -c`, which only Harvey passes). */
export const OVERRIDES: readonly (readonly [string, string])[] = [
  ["core.fsmonitor", "false"],
  // Not commands. A client-supplied index can carry an untracked cache that hides files from status; and a path is
  // printed as its own UTF-8 bytes, not quoted octal, so a line-based reader (the reduced tier's churn log) matches a
  // non-ASCII file name instead of dropping it.
  ["core.untrackedCache", "false"],
  ["core.quotePath", "false"],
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
 * kept instead of the operator's). git prints section and variable names in lower case.
 */
const NAMED_KEYS = "^((filter|diff|merge)\\..+\\.(clean|smudge|process|required|command|textconv|driver)|protocol\\..+\\.allow|hook\\..+\\.(command|event|enabled)|core\\.(worktree|excludesfile))$";

/** Subcommands that only read; they may run in the client's own repository. The flags follow the subcommand's name. */
const READS: Readonly<Record<string, readonly string[]>> = {
  "rev-parse": [],
  "ls-files": [],
  status: [],
  "diff-index": ["--ignore-submodules=all"],
  log: ["--no-ext-diff", "--no-textconv"],
  "check-attr": [],
};
/** Subcommands that write; they run only in a repository this process cloned (cloneClientRepository). */
const WRITES: Readonly<Record<string, readonly string[]>> = {
  checkout: [],
  apply: [],
};

// Neither can make git run anything: GIT_CEILING_DIRECTORIES only stops repository discovery early, and git's own
// ownership test hook only makes it refuse a repository (src/scan/git-refusal-disclosure.test.ts drives the refusal
// disclosure through it).
const PASSED_VARIABLES = ["TMPDIR", "TZ", "GIT_CEILING_DIRECTORIES", "GIT_TEST_ASSUME_DIFFERENT_OWNER"] as const;
const neutralCwd = (): string => parse(process.execPath).root;

function absolutePathEntries(path: string | undefined): string {
  return (path ?? "").split(delimiter).filter((entry) => entry !== "" && isAbsolute(entry)).join(delimiter);
}

interface OperatorGit { home: string; safeDirectories: readonly string[]; excludesFile?: string; refusal?: string }
/** What is read from the operator's own git, once for each value of the variables that choose that git and its configuration. */
const OPERATOR: Record<string, OperatorGit> = {};
/** Repositories this process cloned from a client checkout: the only ones a writing subcommand may run in. */
const OWN_CLONES: string[] = [];

// A missing git is thrown as git's own ENOENT, which callers read as "no repository"; any other failure is no answer.
const operatorRead = (args: string[]): string | undefined => {
  try {
    return execFileSync(GIT, args, { cwd: neutralCwd(), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  } catch (error) {
    if ((error as { code?: unknown }).code === "ENOENT") throw error;
    return undefined;
  }
};

/**
 * The operator's safe.directory entries and global excludes file, expanded (`--type=path`) in the operator's own
 * environment outside any repository, and an empty HOME for the children; then the proof that this git honours the
 * override channel: its version, and core.hooksPath reading back as the override sets it.
 */
function operatorGit(): OperatorGit {
  const key = JSON.stringify(["PATH", "HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM"].map((name) => process.env[name]));
  const known = OPERATOR[key];
  if (known) return known;
  const safeDirectories = (operatorRead(["config", "--type=path", "--null", "--get-all", "safe.directory"]) ?? "").split("\0").filter(Boolean);
  // One exit handler removes every HOME made here, however many keys the process sees.
  if (Object.keys(OPERATOR).length === 0) process.once("exit", () => {
    for (const { home } of Object.values(OPERATOR)) rmSync(home, { recursive: true, force: true });
  });
  const home = mkdtempSync(join(tmpdir(), "harvey-git-home-"));
  const configured = operatorRead(["config", "--type=path", "--get", "core.excludesFile"])?.trim();
  const xdg = join(process.env.XDG_CONFIG_HOME || join(process.env.HOME ?? "", ".config"), "git", "ignore");
  const excludesFile = configured || (process.env.HOME && existsSync(xdg) ? xdg : undefined);
  const operator: OperatorGit = { home, safeDirectories, ...(excludesFile ? { excludesFile } : {}) };
  const version = /git version (\d+)\.(\d+)/.exec(operatorRead(["version"]) ?? "");
  const [major, minor] = version ? [Number(version[1]), Number(version[2])] : [0, 0];
  if (major < MINIMUM_GIT[0] || (major === MINIMUM_GIT[0] && minor < MINIMUM_GIT[1])) {
    operator.refusal = `client-git: ${version ? `git ${major}.${minor}` : "an unidentified git"} is older than ${MINIMUM_GIT.join(".")}, which would ignore the overrides that stop a client checkout's configuration from running commands; Harvey runs no git command in a client checkout with it`;
  } else {
    let hooksPath: string | undefined;
    try {
      hooksPath = execFileSync(GIT, ["config", "--get", "core.hooksPath"], { cwd: neutralCwd(), env: gitEnv(operator, [], false), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch { /* read below as not honoured */ }
    if (hooksPath !== "/dev/null") operator.refusal = `client-git: this git (${major}.${minor}) did not honour the configuration override channel (core.hooksPath read back as ${JSON.stringify(hooksPath ?? "")}, not /dev/null); Harvey runs no git command in a client checkout with it`;
  }
  OPERATOR[key] = operator;
  return operator;
}

/**
 * Why the git on PATH must not be trusted with OVERRIDES (it is older than 2.31, or did not read the override channel
 * back), or undefined when it honours them; GitLab #2422 holds a scanner's git to the same check. Throws ENOENT when no
 * git is installed.
 */
export function overrideChannelRefusal(): string | undefined {
  return operatorGit().refusal;
}

function gitEnv(operator: OperatorGit, named: readonly string[], clientExcludes: boolean): Record<string, string> {
  const env: Record<string, string> = {
    PATH: absolutePathEntries(process.env.PATH),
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

const run = (argv: string[], env: Record<string, string>, options: ClientGitOptions = {}): string => execFileSync(GIT, argv, {
  cwd: neutralCwd(),
  env,
  encoding: "utf8",
  stdio: [options.input === undefined ? "ignore" : "pipe", "pipe", options.stderr ?? "pipe"],
  ...(options.input === undefined ? {} : { input: options.input }),
  ...(options.maxBuffer === undefined ? {} : { maxBuffer: options.maxBuffer }),
  ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
}) ?? "";

/** The directory holding the `.git` entry git discovers from `path`, or undefined when there is none. */
function checkoutOf(path: string): string | undefined {
  for (let dir = path; ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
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

/** Everything a command needs before it starts: the refusals, then its argv and environment. Runs nothing it reads. */
function prepare(repo: string, args: readonly string[]): { argv: string[]; env: Record<string, string> } {
  const root = resolve(repo);
  const [subcommand, ...rest] = args;
  const read = subcommand === undefined ? undefined : READS[subcommand];
  const write = subcommand === undefined ? undefined : WRITES[subcommand];
  if (read === undefined && write === undefined) throw new Error(`client-git: \`${subcommand ?? "(none)"}\` is not a subcommand Harvey runs in a client checkout; add it to READS in src/client-git.ts (a command that only reads) with the flags that keep it from running client-named commands`);
  if (write !== undefined && !OWN_CLONES.some((clone) => within(real(root), clone))) throw new Error(`client-git: \`${subcommand}\` writes, and runs only in a repository Harvey cloned from the client (cloneClientRepository), never in the client's own`);
  const operator = operatorGit();
  if (operator.refusal) throw new Error(operator.refusal);
  let named: string[] = [];
  try {
    // Without the operator's excludes override, which this read would otherwise list as a key of the client's.
    named = [...new Set(run(["-C", root, "config", "--null", "--name-only", "--get-regexp", NAMED_KEYS], gitEnv(operator, [], true)).split("\0").filter(Boolean))];
  } catch (error) {
    if ((error as { status?: number }).status !== 1) throw error;
  }
  const env = gitEnv(operator, named, named.includes("core.excludesfile"));
  if (named.includes("core.worktree")) {
    const top = real(run(["--no-pager", "-C", root, "rev-parse", "--show-toplevel"], env).trim());
    const checkout = checkoutOf(real(root));
    // No path in the message: it reaches the client deliverable as a git refusal (398-S2-2).
    if (checkout === undefined || top !== real(checkout)) throw new Error("client-git: the checkout's core.worktree moves git's working tree outside the checkout; Harvey reads and writes no directory a client's configuration names");
  }
  return { argv: ["--no-pager", "-C", root, subcommand!, ...(read ?? write)!, ...rest], env };
}

interface ClientGitOptions {
  input?: string;
  maxBuffer?: number;
  timeout?: number;
  /** stderr is captured by default (it is on a thrown error's `stderr`); "ignore" drops it. */
  stderr?: "pipe" | "ignore";
}

/**
 * Run `git <args>` in the client checkout `repo` (or in a clone of it) and return its stdout. It throws as
 * `execFileSync` does (ENOENT when git is absent, a numeric `status` and the captured `stderr` on a non-zero exit), and
 * with a plain Error naming the reason when it refuses. `args` starts with the subcommand.
 */
export function runClientGit(repo: string, args: readonly string[], options: ClientGitOptions = {}): string {
  const { argv, env } = prepare(repo, args);
  return run(argv, env, options);
}

/**
 * runClientGit for a caller that must not block on the command itself. It rejects with an Error carrying `code` (the exit
 * status, or the signal's name), `stdout` and `stderr`, or with the spawn error (ENOENT when git is absent).
 */
export function runClientGitAsync(repo: string, args: readonly string[], options: Pick<ClientGitOptions, "input" | "maxBuffer" | "timeout"> = {}): Promise<string> {
  return new Promise((done, fail) => {
    const { argv, env } = prepare(repo, args);
    // spawn, not execFile, which always opens a stdin pipe: with no input the child gets none (the hosted run of !398
    // crashed ending the stdin of a git that had already exited). With input, a child that exits before reading all of
    // it makes the write fail (EPIPE); that must not end this process, and the child's exit status decides the result.
    const child = spawn(GIT, argv, {
      cwd: neutralCwd(),
      env,
      stdio: [options.input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
    });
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
    child.on("error", fail);
    child.on("close", (status, signal) => {
      const [stdout, stderr] = [Buffer.concat(out).toString("utf8"), Buffer.concat(err).toString("utf8")];
      if (status === 0 && !overflow) return done(stdout);
      const reason = overflow ? "output passed maxBuffer" : `exit ${status ?? signal}`;
      fail(Object.assign(new Error(`Command failed: git ${argv.join(" ")} (${reason})\n${stderr}`), { code: status ?? signal, stdout, stderr }));
    });
    if (options.input !== undefined) {
      child.stdin?.on("error", () => {});
      child.stdin?.end(options.input);
    }
  });
}

/**
 * Clone the client checkout `source` into `destination` (a directory Harvey owns, empty or absent), reading only its
 * objects and refs; afterwards `destination` is a repository the writing subcommands may run in. The local `file`
 * transport is the one protocol allowed. The clone is started outside the source, so the source's configuration is not
 * the command's, and a clone copies no configuration, hook or include from its source. `shared` borrows the source's
 * object store (objects/info/alternates) instead of copying it; `checkout: false` leaves the work tree empty.
 */
export function cloneClientRepository(source: string, destination: string, options: { shared?: boolean; checkout?: boolean } = {}): void {
  const operator = operatorGit();
  if (operator.refusal) throw new Error(operator.refusal);
  const env = gitEnv(operator, [], false);
  const index = Number(env.GIT_CONFIG_COUNT);
  env[`GIT_CONFIG_KEY_${index}`] = "protocol.file.allow";
  env[`GIT_CONFIG_VALUE_${index}`] = "always";
  env.GIT_CONFIG_COUNT = String(index + 1);
  const flags = [options.shared ? "--shared" : "--no-hardlinks", ...(options.checkout === false ? ["--no-checkout"] : [])];
  execFileSync(GIT, ["--no-pager", "clone", "--quiet", "--upload-pack", UPLOAD_PACK, ...flags, "--", resolve(source), resolve(destination)], { cwd: neutralCwd(), env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  OWN_CLONES.push(real(resolve(destination)));
}

/**
 * The fix tier's disposable checkout of `commit`: a clone of the client's repository that borrows its objects, with
 * `commit` checked out detached. Nothing is written into the client's own repository, so no hook, filter or
 * core.worktree of its configuration is in play; the caller removes `destination`.
 */
export async function checkoutClientCommit(source: string, destination: string, commit: string): Promise<void> {
  cloneClientRepository(source, destination, { shared: true, checkout: false });
  await runClientGitAsync(destination, ["checkout", "--quiet", "--detach", commit]);
}

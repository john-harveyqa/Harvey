// GitLab #2348: the one place Harvey starts git with a client's checkout as the repository. A checkout delivered with
// its `.git` directory carries a `.git/config` the client wrote, and git runs commands that file names: core.fsmonitor
// on `status`, `ls-files` and `diff-index`, a filter driver's clean, smudge or process command, a diff driver's textconv
// or external command, and the hooks in `.git/hooks` or core.hooksPath. MEASURED before this change (git 2.54.0) through
// the real hotspot-scan and static-detect: each ran a marker command planted that way, with the operator's environment.
//
// Every git child started here therefore:
//   - reads no system or global configuration (the operator's credential helpers, aliases, LFS filters and
//     safe.directory list stay out; only the safe.directory entries are carried over, as protected configuration);
//   - gets OVERRIDES that git ranks above any configuration file: no fsmonitor, no hooks, no pager, editor, askpass,
//     ssh command or alternate-refs command, no transport of any protocol and no lazy fetch, no signature program, no
//     submodule recursion, and an empty command for every filter, diff and merge driver the repository's own
//     configuration (with its includes) names, read first by `git config`, which runs none of them;
//   - runs only a reviewed subcommand, so no alias and no `git-<name>` from PATH can stand in for it, with the flags that
//     keep a diff from reaching an external diff or textconv and keep diff-index out of submodules;
//   - gets an environment built here (PATH without relative entries, TMPDIR, TZ, a fixed locale and the git settings
//     above), never the parent's, so no HARVEY_* or engagement variable and no GIT_DIR, GIT_EXEC_PATH or
//     GIT_CONFIG_PARAMETERS from the parent reaches it;
//   - starts in the filesystem root and is pointed at the repository with `-C`.
// src/client-git.test.ts proves each override with a marker command and fails on a git child started in first-party
// code anywhere but here, except where a reviewed row says the repository is Harvey's own or one Harvey created.
import { execFile, type ExecFileException, execFileSync } from "node:child_process";
import { delimiter, isAbsolute, parse, resolve } from "node:path";

const GIT = "git";

/** Settings git ranks above every configuration file (the environment pairs lose only to `git -c`, which only Harvey passes). */
const OVERRIDES: readonly (readonly [string, string])[] = [
  ["core.fsmonitor", "false"],
  // Not commands. A client-supplied index can carry an untracked cache that hides files from status; and a path is
  // printed as its own UTF-8 bytes, not quoted octal, whatever the operator's configuration said, so a line-based reader
  // (the reduced tier's churn log) matches a non-ASCII file name instead of dropping it.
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

/** The keys a client names its own commands under: each one the repository's configuration sets is emptied. */
const NAMED_COMMANDS = "^((filter|diff|merge)\\..+\\.(clean|smudge|process|required|command|textconv|driver)|protocol\\..+\\.allow)$";

/**
 * The subcommands Harvey runs in a client checkout, each with the flags inserted after its name. A diff that log could
 * print goes through no external diff or textconv; diff-index does not recurse into a submodule, whose own driver
 * names were not read (status and log are kept out of submodules by the overrides above).
 */
const SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = {
  "rev-parse": [],
  "ls-files": [],
  status: [],
  "diff-index": ["--ignore-submodules=all"],
  log: ["--no-ext-diff", "--no-textconv"],
  worktree: [],
  apply: [],
  checkout: [],
};

// Neither can make git run anything: GIT_CEILING_DIRECTORIES only stops repository discovery early, and git's own
// ownership test hook only makes it refuse a repository (src/scan/git-refusal-disclosure.test.ts drives the refusal
// disclosure through it).
const PASSED_VARIABLES = ["TMPDIR", "TZ", "GIT_CEILING_DIRECTORIES", "GIT_TEST_ASSUME_DIFFERENT_OWNER"] as const;
const neutralCwd = (): string => parse(process.execPath).root;

function absolutePathEntries(path: string | undefined): string {
  return (path ?? "").split(delimiter).filter((entry) => entry !== "" && isAbsolute(entry)).join(delimiter);
}

const SAFE_DIRECTORIES: { read?: readonly string[] } = {};
/**
 * The operator's own safe.directory entries (system and global configuration, read outside any repository), read once per
 * process. git honours the setting only from protected configuration, so a client's own entry is ignored; without this an
 * operator who trusted a checkout owned by another user would see git refuse it once the global configuration is no
 * longer read.
 */
function operatorSafeDirectories(): readonly string[] {
  if (SAFE_DIRECTORIES.read) return SAFE_DIRECTORIES.read;
  try {
    SAFE_DIRECTORIES.read = execFileSync(GIT, ["config", "--null", "--get-all", "safe.directory"], { cwd: neutralCwd(), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\0").filter(Boolean);
  } catch {
    SAFE_DIRECTORIES.read = [];
  }
  return SAFE_DIRECTORIES.read;
}

function gitEnv(named: readonly string[]): Record<string, string> {
  const env: Record<string, string> = {
    PATH: absolutePathEntries(process.env.PATH),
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
  const pairs: (readonly [string, string])[] = [
    ...OVERRIDES,
    ...operatorSafeDirectories().map((value) => ["safe.directory", value] as const),
    ...named.map((key) => [key, /\.required$/i.test(key) ? "false" : /^protocol\./i.test(key) ? "never" : ""] as const),
  ];
  pairs.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  env.GIT_CONFIG_COUNT = String(pairs.length);
  return env;
}

const NAMED_ARGS = (repo: string): string[] => ["-C", repo, "config", "--null", "--name-only", "--get-regexp", NAMED_COMMANDS];
const namedKeys = (stdout: string): string[] => [...new Set(stdout.split("\0").filter(Boolean))];
const noneNamed = (error: unknown): boolean => (error as { status?: number; code?: unknown }).status === 1 || (error as { code?: unknown }).code === 1;

function commandArgs(repo: string, args: readonly string[]): string[] {
  const [subcommand, ...rest] = args;
  const flags = subcommand === undefined ? undefined : SUBCOMMANDS[subcommand];
  if (flags === undefined) throw new Error(`client-git: \`${subcommand ?? "(none)"}\` is not a subcommand Harvey runs in a client checkout; add it to SUBCOMMANDS in src/client-git.ts with the flags that keep it from running client-named commands`);
  return ["--no-pager", "-C", repo, subcommand!, ...flags, ...rest];
}

interface ClientGitOptions {
  input?: string;
  maxBuffer?: number;
  timeout?: number;
  /** stderr is captured by default (it is on a thrown error's `stderr`); "ignore" drops it. */
  stderr?: "pipe" | "ignore";
}

/**
 * Run `git <args>` in the client checkout `repo` and return its stdout. It throws as `execFileSync` does (ENOENT when git
 * is absent, a numeric `status` and the captured `stderr` on a non-zero exit). `args` starts with the subcommand.
 */
export function runClientGit(repo: string, args: readonly string[], options: ClientGitOptions = {}): string {
  const root = resolve(repo);
  const run = (argv: string[], env: Record<string, string>, input?: string): string => execFileSync(GIT, argv, {
    cwd: neutralCwd(),
    env,
    encoding: "utf8",
    stdio: [input === undefined ? "ignore" : "pipe", "pipe", options.stderr ?? "pipe"],
    ...(input === undefined ? {} : { input }),
    ...(options.maxBuffer === undefined ? {} : { maxBuffer: options.maxBuffer }),
    ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
  }) ?? "";
  let named: string[] = [];
  try {
    named = namedKeys(run(NAMED_ARGS(root), gitEnv([])));
  } catch (error) {
    if (!noneNamed(error)) throw error;
  }
  return run(commandArgs(root, args), gitEnv(named), options.input);
}

/** runClientGit for a caller that must not block: rejects with the ExecFileException (`code` is the exit status, `stderr` is set). */
export function runClientGitAsync(repo: string, args: readonly string[], options: Pick<ClientGitOptions, "input" | "maxBuffer" | "timeout"> = {}): Promise<string> {
  const root = resolve(repo);
  const run = (argv: string[], env: Record<string, string>, input?: string): Promise<string> => new Promise((done, fail) => {
    const child = execFile(GIT, argv, {
      cwd: neutralCwd(),
      env,
      encoding: "utf8",
      ...(options.maxBuffer === undefined ? {} : { maxBuffer: options.maxBuffer }),
      ...(options.timeout === undefined ? {} : { timeout: options.timeout }),
    }, (error: ExecFileException | null, stdout: string, stderr: string) => {
      if (error) fail(Object.assign(error, { stdout, stderr }));
      else done(stdout);
    });
    child.stdin?.end(input ?? "");
  });
  return run(NAMED_ARGS(root), gitEnv([]))
    .then(namedKeys, (error: unknown) => {
      if (noneNamed(error)) return [];
      throw error;
    })
    .then((named) => run(commandArgs(root, args), gitEnv(named), options.input));
}

/**
 * Clone the client checkout `source` into `destination` (a directory Harvey owns), reading only its objects and refs.
 * The local `file` transport is the one protocol allowed. The clone is started outside the source, so the source's
 * configuration is not the command's, and the checkout it makes reads the clone's own fresh configuration.
 */
export function cloneClientRepository(source: string, destination: string): void {
  const env = gitEnv([]);
  const index = Number(env.GIT_CONFIG_COUNT);
  env[`GIT_CONFIG_KEY_${index}`] = "protocol.file.allow";
  env[`GIT_CONFIG_VALUE_${index}`] = "always";
  env.GIT_CONFIG_COUNT = String(index + 1);
  execFileSync(GIT, ["--no-pager", "clone", "--quiet", "--no-hardlinks", "--", resolve(source), resolve(destination)], { cwd: neutralCwd(), env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

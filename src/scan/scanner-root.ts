// GitLab #2422: a scanner that git-walks its root runs git in whatever repository that root sits in, and git runs the
// commands that repository's own .git/config names (core.fsmonitor on `ls-files`, the measured case). MEASURED before
// this change (semgrep 1.173.0, git 2.54.0) through the real fix-verify: Semgrep rooted at the client's checkout ran a
// planted core.fsmonitor 10 times, each run seeing the parent's HARVEY_* variables. src/client-git.ts isolates the git
// Harvey starts itself; this file covers the git a scanner starts.
//
// Three rules, held for Semgrep in src/scan/semgrep.ts's two exec helpers:
//   1. A path Semgrep is handed, resolved against the directory Semgrep starts in, may not sit inside a git repository
//      other than Harvey's own, found the way git finds one: a `.git` entry, or a directory that is itself shaped as a
//      git directory (HEAD, objects/ and refs/, a "bare" repository). Such a run is refused before it starts, and the
//      refusal is the run's failure (SEM-00, or the fix gate's unverifiable row). The main scan roots Semgrep at
//      resolveScanScope's copy, which drops `.git` entries; the fix gate at singleFileScanRoot's copy of the one file it
//      replays.
//   2. Every Semgrep child gets clientChildEnv's environment, never the parent's, so no HARVEY_* or engagement variable
//      reaches Semgrep or a git it starts. TruffleHog gets the same (src/scan/secrets.ts).
//   3. Every Semgrep child also gets, as command-line git configuration, safe.bareRepository=explicit and
//      src/client-git.ts's OVERRIDES. A copy keeps every tracked file, so a client that commits HEAD, objects/, refs/
//      and a `config` naming core.fsmonitor at its root makes the copy a bare-shaped repository (security review
//      403-S1-1: 33 runs through quick-scan on git 2.54.0); git then refuses to use a repository it was not pointed at,
//      and runs none of the commands the overrides name.
// src/scan/scanner-root.test.ts plants marker commands in a client checkout and fails when either rule is broken, and
// reviews every first-party spawn of a scanner binary.
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { clientChildEnv } from "../client-child-env.js";
import { OVERRIDES } from "../client-git.js";
import { isDirectorySafe, readBytesInside } from "../fs-walk.js";

/**
 * The directory git would discover a repository at from `path`, or undefined when there is none: at each level, a
 * `.git` entry (a directory, or a file naming one), then the level itself shaped as a git directory, which git accepts
 * as a bare repository unless safe.bareRepository forbids it.
 */
function checkoutOf(path: string): string | undefined {
  for (let dir = path; ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
    if (existsSync(join(dir, "HEAD")) && isDirectorySafe(join(dir, "objects")) && isDirectorySafe(join(dir, "refs"))) return dir;
    if (dirname(dir) === dir) return undefined;
  }
}

function real(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
}

const HARVEY_CHECKOUT: { read?: true; dir?: string } = {};
/** The checkout holding this file: Harvey's own repository, whose configuration is Harvey's. */
function harveyOwnCheckout(): string | undefined {
  if (!HARVEY_CHECKOUT.read) {
    const dir = checkoutOf(real(dirname(fileURLToPath(import.meta.url))));
    Object.assign(HARVEY_CHECKOUT, { read: true, ...(dir === undefined ? {} : { dir }) });
  }
  return HARVEY_CHECKOUT.dir;
}

/** Flags whose value is a pattern Semgrep matches, never a path it reads. */
const PATTERN_FLAGS = new Set(["--include", "--exclude", "--exclude-rule"]);

/**
 * Why a scanner that runs git must not be started with `argv` in `cwd` (the directory it starts in, this process's
 * when absent), or undefined when it may: an operand that names an existing path, read against `cwd` as the scanner
 * reads it, inside a git repository other than Harvey's own. The reason names no path, because it reaches the client
 * deliverable.
 */
export function scannerPathRefusal(argv: readonly string[], cwd?: string): string | undefined {
  const base = resolve(cwd ?? process.cwd());
  const operands = [...argv.filter((arg, index) => !PATTERN_FLAGS.has(argv[index - 1] ?? "")), ...(cwd === undefined ? [] : [cwd])];
  for (const arg of operands) {
    const operand = arg.startsWith("--") && arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : arg;
    if (operand === "" || operand.startsWith("-")) continue;
    const path = resolve(base, operand);
    if (!existsSync(path)) continue;
    const checkout = checkoutOf(real(path));
    if (checkout !== undefined && checkout !== harveyOwnCheckout()) {
      return "semgrep was not started: a path it would read is inside a git repository, where semgrep runs git, and git runs commands that repository's own configuration names (GitLab #2422); Harvey runs semgrep only on a copy that holds no .git";
    }
  }
  return undefined;
}

const PROXIES = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"] as const;

/** Command-line git configuration for every git a scanner starts (rule 3); it outranks every configuration file. */
const SCANNER_GIT_CONFIG: readonly (readonly [string, string])[] = [["safe.bareRepository", "explicit"], ...OVERRIDES];

/**
 * The whole environment of a scanner child: clientChildEnv's, so no HARVEY_* or engagement variable, and the git
 * configuration of rule 3. `network` adds the operator's proxy settings, for a scanner whose own requests verify what it
 * found (TruffleHog's --only-verified), so a candidate it reports is one a provider answered for, wherever the operator's
 * network sends those requests. `git: false` leaves the git configuration out, for a scanner whose own git must reach a
 * repository over a transport the overrides refuse (TruffleHog's file:// clone; its old-git exposure is GitLab #2421).
 */
export function scannerChildEnv(options: { network?: boolean; git?: false } = {}): Record<string, string> {
  const env = clientChildEnv(process.env, options.network ? Object.fromEntries(PROXIES.map((name) => [name, process.env[name]])) : {});
  if (options.git === false) return env;
  SCANNER_GIT_CONFIG.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  env.GIT_CONFIG_COUNT = String(SCANNER_GIT_CONFIG.length);
  return env;
}

/** Ignore files a scanner reads beside the file it scans: Semgrep honours .semgrepignore outside git, and `:include` can name a .gitignore. */
const IGNORE_FILES = [".semgrepignore", ".gitignore"] as const;

/**
 * A root Harvey owns that holds `absFile` at its path relative to `root`, with every ignore file on the way down to it,
 * and no .git: a rule's `paths:` filter and the ignore files see the same relative path as in `root`. The file is read
 * only if it is a regular file whose real path is inside `root`, and so is each ignore file; `failure` names a file relative
 * to `root`.
 */
export function singleFileScanRoot(absFile: string, root: string): { root: string; file: string; cleanup: () => void } | { failure: string } {
  const rel = relative(root, absFile);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return { failure: "the file is not under the target" };
  let bytes: Buffer;
  try {
    bytes = readBytesInside(root, absFile);
  } catch (error) {
    return { failure: `${rel} was not copied for the re-run: ${error instanceof Error ? error.message : String(error)}` };
  }
  const scratch = mkdtempSync(join(tmpdir(), "harvey-scanner-root-"));
  const cleanup = (): void => rmSync(scratch, { recursive: true, force: true });
  try {
    const parts = rel.split(sep);
    for (let depth = 0; depth < parts.length; depth += 1) {
      for (const name of IGNORE_FILES) {
        const from = join(root, ...parts.slice(0, depth), name);
        if (!existsSync(from)) continue;
        let text: Buffer;
        try {
          text = readBytesInside(root, from);
        } catch (error) {
          // Leaving it out would let the scanner read a file the original scan's ignore rules kept out.
          cleanup();
          return { failure: `${join(...parts.slice(0, depth), name)} was not copied for the re-run: ${error instanceof Error ? error.message : String(error)}` };
        }
        mkdirSync(join(scratch, ...parts.slice(0, depth)), { recursive: true });
        writeFileSync(join(scratch, ...parts.slice(0, depth), name), text);
      }
    }
    const file = join(scratch, rel);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, bytes);
    return { root: scratch, file, cleanup };
  } catch (error) {
    cleanup();
    throw error;
  }
}

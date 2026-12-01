// GitLab #2422: a scanner that git-walks its root runs git in whatever repository that root sits in, and git runs the
// commands that repository's own .git/config names (core.fsmonitor on `ls-files`, the measured case). MEASURED before
// this change (semgrep 1.173.0, git 2.54.0) through the real fix-verify: Semgrep rooted at the client's checkout ran a
// planted core.fsmonitor 10 times, each run seeing the parent's HARVEY_* variables. src/client-git.ts isolates the git
// Harvey starts itself; this file covers the git a scanner starts.
//
// Two rules, held for Semgrep in src/scan/semgrep.ts's two exec helpers:
//   1. A path Semgrep is handed may not sit inside a git checkout other than Harvey's own: such a run is refused before
//      it starts, and the refusal is the run's failure (SEM-00, or the fix gate's unverifiable row). The main scan
//      already roots Semgrep at resolveScanScope's copy, which holds no .git; the fix gate roots it at
//      singleFileScanRoot's copy of the one file it replays.
//   2. Every Semgrep child gets clientChildEnv's environment, never the parent's, so no HARVEY_* or engagement variable
//      reaches Semgrep or a git it starts. TruffleHog gets the same (src/scan/secrets.ts).
// src/scan/scanner-root.test.ts plants marker commands in a client checkout and fails when either rule is broken, and
// reviews every first-party spawn of a scanner binary.
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { clientChildEnv } from "../client-child-env.js";
import { readBytesInside } from "../fs-walk.js";

/** The directory holding the `.git` entry git would discover from `path`, or undefined when there is none. */
function checkoutOf(path: string): string | undefined {
  for (let dir = path; ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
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

/**
 * Why a scanner that runs git must not be started over `paths` (its argv and working directory), or undefined when it
 * may: an absolute path that exists inside a git checkout other than Harvey's own. The reason names no path, because it
 * reaches the client deliverable.
 */
export function scannerPathRefusal(paths: readonly (string | undefined)[]): string | undefined {
  for (const arg of paths) {
    if (arg === undefined) continue;
    const path = arg.startsWith("--") && arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : arg;
    if (!isAbsolute(path) || !existsSync(path)) continue;
    const checkout = checkoutOf(real(path));
    if (checkout !== undefined && checkout !== harveyOwnCheckout()) {
      return "semgrep was not started: a path it would read is inside a git checkout, where semgrep runs git, and git runs commands that checkout's own configuration names (GitLab #2422); Harvey runs semgrep only on a copy that holds no .git";
    }
  }
  return undefined;
}

const PROXIES = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"] as const;

/**
 * The whole environment of a scanner child: clientChildEnv's, so no HARVEY_* or engagement variable. `network` adds the
 * operator's proxy settings, for a scanner whose own requests verify what it found (TruffleHog's --only-verified), so a
 * candidate it reports is one a provider answered for, wherever the operator's network sends those requests.
 */
export function scannerChildEnv(options: { network?: boolean } = {}): Record<string, string> {
  return clientChildEnv(process.env, options.network ? Object.fromEntries(PROXIES.map((name) => [name, process.env[name]])) : {});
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

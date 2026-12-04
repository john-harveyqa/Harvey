// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): an install Harvey runs for the client's checkout
// (M8's Stryker install, the M2 stand-ups' npm install) runs, where this host has a sandbox, inside the client-code
// sandbox (src/client-sandbox.ts) with the registry network, and writes only into a throwaway copy of the checkout that
// Harvey made for that step: never the checkout's own node_modules, and never a store shared between runs (the package
// manager's cache is in the run's HOME, deleted with it). The steps after the install read the packages from that copy.
// Where the host has no sandbox, each caller installs as before, in the checkout, and says so. The corpus package
// manager installs into a clone Harvey made already; it is sandboxed at its own spawn (src/corpus-package-manager.ts).
//
// 438-R1-1: the copy is of the install's project root, not of the target folder alone: the nearest folder at or above the
// target that holds a lockfile or declares a workspace (where npm, pnpm and Yarn find the workspace root and its lock), so
// a workspace member installs against its root's lockfile and sibling packages as it did in the checkout. The install
// and the target's later steps run in the matching subfolder of the copy.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { clientChildEnv } from "./client-child-env.js";
import { type ClientSandbox, realOrSelf, sandboxedClientRun } from "./client-sandbox.js";
import { findOnPath, makeRunFolder } from "./mutation-sandbox.js";
import { heldCredentials, redactConfiguredSecrets, redactSecrets } from "./secret-redact.js";
import { copyFilteredSourceTree, SourceCopyError } from "./source-copy.js";
import { relativizeRunPaths } from "./terminal-text.js";

/**
 * Said beside every result a sandboxed install's failure produced, client-facing. The security review of !438 measured
 * what the registry network reaches: TCP port 443 on any host, this machine's and its local network's included, and every
 * name the system resolver answers, which includes services this machine's local network advertises (Bonjour).
 */
export const INSTALL_SANDBOX_NOTE = "The install ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout. On the network it could connect to port 443 on any host, on the internet, on the auditing machine itself and on its local network, and could look up any name through the system resolver, which also lists the services the local network advertises; nothing else. It read only the copy and named toolchain folders and wrote only the copy and a folder made for the run. It did not see the auditing machine's own npm configuration, so a private registry is reached only with a credential file the engagement supplies (HARVEY_CLIENT_INSTALL_NPMRC), which the install's own scripts can read; HARVEY_CLIENT_SANDBOX=unavailable runs the install with no sandbox, in the checkout itself.";

/** Harvey did not make the copy an install needs; the message, client-facing, names the cause. */
export class InstallCopyError extends Error {}

const NOT_COPIED = new Set(["node_modules", ".git"]);
const LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];

function declaresWorkspaces(dir: string): boolean {
  if (existsSync(join(dir, "pnpm-workspace.yaml"))) return true;
  try {
    return (JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { workspaces?: unknown }).workspaces !== undefined;
  } catch {
    return false;
  }
}

/**
 * The folder an install started in `dir` resolves its tree from: the nearest folder at or above `dir`, below the operator's
 * home folder, that holds a lockfile or declares workspaces; `dir` (its real path) when none does.
 */
function installRoot(dir: string): string {
  const start = realOrSelf(dir);
  const home = realOrSelf(homedir());
  for (let at = start; !(at === home || home.startsWith(`${at}${sep}`) || at === "/"); at = dirname(at)) {
    if (LOCKFILES.some((name) => existsSync(join(at, name))) || declaresWorkspaces(at)) return at;
  }
  return start;
}

/**
 * Copies the install root of `dir` (installRoot) into `destination`, an empty folder Harvey made: every file but
 * node_modules folders and .git, and inside `dir` only what `appInclude` keeps (given a path relative to `dir`). Returns
 * the root and the copy's folder for `dir`. Throws InstallCopyError naming the cause when the root holds a link that leads
 * out of it, a file Harvey may not read, or a lockfile the copy did not get (an install there would resolve an unlocked
 * tree).
 */
export function copyInstallRoot(dir: string, destination: string, appInclude: (relativePath: string) => boolean = () => true): { root: string; appDir: string } {
  const root = installRoot(dir);
  const app = relative(root, realOrSelf(dir)).split(sep).join("/");
  const unreadable: string[] = [];
  const include = (path: string): boolean => {
    if (NOT_COPIED.has(path.split("/").pop() ?? "")) return false;
    if (app === "") return appInclude(path);
    if (path === app || path.startsWith(`${app}/`)) return appInclude(path === app ? "" : path.slice(app.length + 1));
    return true;
  };
  try {
    copyFilteredSourceTree(root, destination, include, undefined, (path) => unreadable.push(path));
  } catch (error) {
    if (error instanceof SourceCopyError) throw new InstallCopyError(`the checkout's files could not be copied for the sandboxed install: ${error.message}`);
    const code = (error as NodeJS.ErrnoException).code;
    if (typeof code === "string") throw new InstallCopyError(`the checkout's files could not be copied for the sandboxed install (${code} on a file or folder Harvey may not read)`);
    throw error;
  }
  if (unreadable.length > 0) {
    throw new InstallCopyError(`the checkout holds ${unreadable.length} file(s) Harvey may not read (the first: ${unreadable[0]}), so the copy the sandboxed install needs is incomplete and the install was not run`);
  }
  const lost = LOCKFILES.filter((name) => existsSync(join(root, name)) && !existsSync(join(destination, name)));
  if (lost.length > 0) {
    throw new InstallCopyError(`the checkout's lockfile (${lost.join(", ")}) did not reach the copy the sandboxed install needs, so the install would have resolved an unlocked tree and was not run`);
  }
  return { root, appDir: app === "" ? destination : join(destination, ...app.split("/")) };
}

/**
 * A throwaway copy of the install root of `dir` (copyInstallRoot) in a folder Harvey records when it makes it
 * (makeRunFolder, the folder-identity check of GitLab #2448), so the install and the steps that need its packages run there
 * and the checkout is never written. On any failure the folder, which holds the client's files, is removed before the
 * error is thrown. GitLab #2450 (the stand-ups' build and start under the sandbox) runs in this copy.
 */
export function stageInstallCopy(dir: string, prefix: string): { copy: string; appDir: string } {
  const copy = makeRunFolder(join(tmpdir(), prefix));
  try {
    return { copy, ...copyInstallRoot(dir, copy) };
  } catch (error) {
    rmSync(copy, { recursive: true, force: true });
    throw error;
  }
}

/**
 * `bin args` run in `cwd` inside `copy`, a copy Harvey made for this step at its real path, under the client-code sandbox
 * with the registry network; the child may write the whole copy. A sandbox that did not start, a copy that is no longer
 * the folder Harvey made, and an engagement credential file that is refused throw ClientSandboxRefusal
 * (sandboxedClientRun); the caller records the step as not assessed with that reason. The install's output goes to the
 * operator's log with every held credential value hidden in it (the engagement's registry credential among them,
 * 438-S1-2), and its last lines come back for the reason with the pattern rules applied as well.
 */
export function installInRunCopy(sandbox: ClientSandbox, copy: string, cwd: string, bin: string, args: readonly string[], grants: Record<string, string> = {}): { ok: boolean; output: string } {
  // Under the sandbox a program that is not found is sandbox-exec's own failure, not ENOENT, so it is looked up first.
  const program = findOnPath(bin, process.env.PATH);
  if (program === undefined) return { ok: false, output: `${bin} was not found on PATH` };
  const launch = sandboxedClientRun(sandbox, { checkout: copy, checkoutIsRunCopy: true, network: "registry" }, program, args);
  let child: ReturnType<typeof spawnSync>;
  try {
    child = spawnSync(launch.file, launch.args, { cwd, env: clientChildEnv(process.env, { ...grants, ...launch.env }), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024 });
  } finally {
    launch.cleanup();
  }
  const held = heldCredentials();
  const echoed = redactConfiguredSecrets(`${String(child.stdout ?? "")}${String(child.stderr ?? "")}`, held);
  process.stderr.write(echoed);
  if (child.error) return { ok: false, output: `${bin} did not run to completion (${(child.error as NodeJS.ErrnoException).code ?? "error"})` };
  return { ok: child.status === 0, output: relativizeRunPaths(redactSecrets(echoed.trim().slice(-2_000), held).slice(-400)) };
}

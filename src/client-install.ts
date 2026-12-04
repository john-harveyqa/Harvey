// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): an install Harvey runs for the client's checkout
// (M8's Stryker install, the M2 stand-ups' npm install) runs, where this host has a sandbox, inside the client-code
// sandbox (src/client-sandbox.ts) with the registry network, and writes only into a throwaway copy of the checkout that
// Harvey made for that step: never the checkout's own node_modules, and never a store shared between runs (the package
// manager's cache is in the run's HOME, deleted with it). The steps after the install read the packages from that copy.
// Where the host has no sandbox, each caller installs as before, in the checkout, and says so. The corpus package
// manager installs into a clone Harvey made already; it is sandboxed at its own spawn (src/corpus-package-manager.ts).
//
// 438-R1-1, 438-R2-1: the copy is of the target's install root, never above its checkout: the workspace root that governs
// the target (its package.json `workspaces` or pnpm-workspace.yaml `packages` name the target's folder), when one lies
// within the checkout, so a workspace member installs against its root's lockfile and sibling packages; otherwise the
// target folder alone. The install and the target's later steps run in the matching subfolder of the copy.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { clientChildEnv } from "./client-child-env.js";
import { type ClientSandbox, realOrSelf, sandboxedClientRun } from "./client-sandbox.js";
import { findOnPath, makeRunFolder, runFolderIntact } from "./mutation-sandbox.js";
import { heldCredentials, redactConfiguredSecrets, redactSecrets } from "./secret-redact.js";
import { copyFilteredSourceTree, SourceCopyError } from "./source-copy.js";
import { relativizeRunPaths } from "./terminal-text.js";
import { parse as parseYaml } from "yaml";

/**
 * Said beside every result a sandboxed install's failure produced, client-facing. The security review of !438 measured
 * what the registry network reaches: TCP port 443 on any host, this machine's and its local network's included, and every
 * name the system resolver answers, which includes services this machine's local network advertises (Bonjour).
 */
export const INSTALL_SANDBOX_NOTE = "The install ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout's install root (the workspace root that governs the target, or the target folder alone), never of anything above the checkout. On the network it could connect to port 443 on any host, on the internet, on the auditing machine itself and on its local network, and could look up any name through the system resolver, which also lists the services the local network advertises; nothing else. It read only the copy and named toolchain folders and wrote only the copy and a folder made for the run. It did not see the auditing machine's own npm configuration, so a private registry is reached only with a credential file the engagement supplies (HARVEY_CLIENT_INSTALL_NPMRC), which the install's own scripts can read; HARVEY_CLIENT_SANDBOX=unavailable runs the install with no sandbox, in the checkout itself.";

/** Harvey did not make the copy an install needs; the message, client-facing, names the cause. */
export class InstallCopyError extends Error {}

const NOT_COPIED = new Set(["node_modules", ".git"]);
const LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];

/** The workspace patterns `dir` declares: its package.json `workspaces` (a list, or `{ packages }`) and pnpm-workspace.yaml `packages`. */
function workspacePatterns(dir: string): string[] {
  const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : []);
  const patterns: string[] = [];
  try {
    const workspaces = (JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { workspaces?: unknown }).workspaces;
    patterns.push(...strings(workspaces), ...strings((workspaces as { packages?: unknown } | undefined)?.packages));
  } catch {
    // No manifest, or not JSON: it declares nothing.
  }
  try {
    patterns.push(...strings((parseYaml(readFileSync(join(dir, "pnpm-workspace.yaml"), "utf8")) as { packages?: unknown } | null)?.packages));
  } catch {
    // No pnpm-workspace.yaml, or not YAML: it declares nothing.
  }
  return patterns;
}

/**
 * Whether `patterns` include the folder `path` (relative, `/`-separated): `*` one name, `**` any depth, `?` one character,
 * a leading `!` excluding. A pattern in any other shape (braces, character classes) matches nothing, so the target is
 * then copied alone.
 */
function workspaceIncludes(patterns: readonly string[], path: string): boolean {
  const matches = (pattern: string): boolean => {
    const clean = pattern.replace(/^\.\//, "").replace(/\/+$/, "");
    if (/[{}[\]]/.test(clean)) return false;
    const source = clean.split("/").map((part) => (part === "**" ? ".*" : part.replace(/[.+^$()|\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]"))).join("/");
    return new RegExp(`^${source.replace(/\/\.\*$/, "(/.*)?").replace(/^\.\*\//, "(.*/)?")}$`).test(path);
  };
  return patterns.some((pattern) => !pattern.startsWith("!") && matches(pattern)) && !patterns.some((pattern) => pattern.startsWith("!") && matches(pattern.slice(1)));
}

/**
 * The folder an install for `dir` copies (438-R2-1): never above `dir`'s checkout, the first folder at or above it that
 * holds `.git` (a folder or a worktree's file), nor above `auditTarget`, the folder the operator named, when that is at or
 * above `dir`; with neither, `dir` itself. Inside that bound, the nearest folder above `dir` whose workspace patterns
 * include `dir` governs it and is returned; when none does, `dir` (its real path) is, as main installed a target with no
 * workspace of its own.
 */
function installRoot(dir: string, auditTarget?: string): string {
  const start = realOrSelf(dir);
  const home = realOrSelf(homedir());
  const target = auditTarget === undefined ? undefined : realOrSelf(auditTarget);
  const operatorBound = target !== undefined && (target === start || start.startsWith(`${target}${sep}`)) ? target : undefined;
  let bound = start;
  for (let at = start; ; at = dirname(at)) {
    if (existsSync(join(at, ".git"))) {
      bound = at;
      break;
    }
    if (at === operatorBound || at === home || home.startsWith(`${at}${sep}`) || dirname(at) === at) {
      bound = operatorBound ?? start;
      break;
    }
  }
  for (let at = dirname(start); at.length >= bound.length && (at === bound || at.startsWith(`${bound}${sep}`)); at = dirname(at)) {
    if (workspaceIncludes(workspacePatterns(at), relative(at, start).split(sep).join("/"))) return at;
    if (at === bound) break;
  }
  return start;
}

/**
 * Copies the install root of `dir` (installRoot, bounded by `auditTarget`) into `destination`, an empty folder Harvey made: every file but
 * node_modules folders and .git, and inside `dir` only what `appInclude` keeps (given a path relative to `dir`). Returns
 * the root and the copy's folder for `dir`. Throws InstallCopyError naming the cause when the root holds a link that leads
 * out of it, a file Harvey may not read, or a lockfile the copy did not get (an install there would resolve an unlocked
 * tree).
 */
export function copyInstallRoot(dir: string, destination: string, appInclude: (relativePath: string) => boolean = () => true, auditTarget?: string): { root: string; appDir: string } {
  const root = installRoot(dir, auditTarget);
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
export function stageInstallCopy(dir: string, prefix: string, auditTarget?: string): { copy: string; appDir: string } {
  const copy = registerCopy(makeRunFolder(join(tmpdir(), prefix)));
  try {
    return { copy, ...copyInstallRoot(dir, copy, () => true, auditTarget) };
  } catch (error) {
    releaseCopy(copy);
    throw error;
  }
}

// 438-R2-2: a copy holds the client's files (its .env among them) and, after an install, its whole dependency tree. A
// process that ends on a signal runs neither `finally` blocks nor its `exit` listeners' callers' cleanup (stop()), so
// every copy is registered here when it is made and removed on `exit`, SIGINT, SIGTERM and SIGHUP. On a signal, once the
// copies are gone the signal is raised again, so the process ends as it would have; when another listener for that
// signal is installed, that listener owns how the process ends and the signal is not raised again. SIGKILL runs nothing.
// 431-S2-1 holds here too: a copy is removed only while the run folder Harvey recorded for it (the copy itself, or M8's
// work folder that holds its source copy) is still that folder, so nothing is deleted through a folder a child replaced.
const liveCopies = new Map<string, string>();
const COPY_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
let copyHandlers = false;
function removeLiveCopies(): void {
  for (const [path, guard] of liveCopies) if (runFolderIntact(guard)) rmSync(path, { recursive: true, force: true });
  liveCopies.clear();
}

/**
 * Registers `path`, a copy Harvey just made inside `guard` (a recorded run folder: the copy itself by default), for
 * removal when the process exits or is ended by a signal.
 */
export function registerCopy(path: string, guard: string = path): string {
  liveCopies.set(path, guard);
  if (!copyHandlers) {
    copyHandlers = true;
    process.once("exit", removeLiveCopies);
    for (const signal of COPY_SIGNALS) {
      process.once(signal, () => {
        removeLiveCopies();
        if (process.listenerCount(signal) === 0) process.kill(process.pid, signal);
      });
    }
  }
  return path;
}

/** Removes a registered copy now (a stand-up's stop(), a copy that failed) and forgets it. */
export function releaseCopy(path: string): void {
  if (runFolderIntact(liveCopies.get(path) ?? path)) rmSync(path, { recursive: true, force: true });
  liveCopies.delete(path);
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

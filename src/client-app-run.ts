// GitLab #2450 (from #2383 criterion 2; operator decision 2026-12-01: sandbox like knip): the steps that build and serve
// the client's app, the M2 stand-ups' build, app server and Prisma CLI and M7 Lighthouse's build and server, run, where
// this host has a sandbox, under the client-code sandbox (src/client-sandbox.ts), in a copy Harvey made for the run (the
// stand-ups' install copy from src/client-install.ts, Lighthouse's build copy from stageBuildCopy, the Prisma CLI's copy),
// which is the only checkout they may write. Their network is the app's own port and the ports of the disposable stack
// it talks to, and, for a build and the Prisma CLI, the registry network (LocalPorts). Where the host has no sandbox each
// step runs as before, in the folder it is given, with the bounded environment of src/client-child-env.ts only.
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { clientChildEnv } from "./client-child-env.js";
import { ownedPrefix, registerCopy, releaseCopy, sweepDeadOwnerCopies } from "./client-install.js";
import { type ClientSandbox, ClientSandboxRefusal, type LocalPorts, sandboxedClientRun } from "./client-sandbox.js";
import { findOnPath, makeRunFolder, mirrorEveryNodeModules, packagesOutsideAccess, suiteReadAccess } from "./mutation-sandbox.js";
import { copyFilteredSourceTree, SourceCopyError } from "./source-copy.js";

/**
 * Said beside every stand-up or Lighthouse result whose build or app server ran in the sandbox and failed, client-facing:
 * what the step could reach, so a failure the sandbox caused is not read as the app's own.
 */
export const APP_SANDBOX_NOTE = "The app's build and server ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout Harvey made for the run: they read only that copy, the checkout's installed packages and named toolchain folders, and wrote only the copy and a folder made for the run. The server could listen only on the app's own local port and connect only to that port and, in an M2 stand-up, to the ports of the disposable stack Harvey stood up for it (on this machine and, on the same ports, at its local-network address); the build could also connect to port 443 on any host and look up names through the system resolver, for the downloads a build makes (fonts, for example). A failure the sandbox caused is not told apart from one the app has on its own; HARVEY_CLIENT_SANDBOX=unavailable runs these steps with no sandbox, in the checkout itself.";

/** What a sandboxed app step may reach besides its copy: its network, and further folders it reads (Lighthouse's checkout). */
export interface AppStepAccess {
  /** The copy Harvey made for this run, at the real path recorded when it was made; the step's checkout. Unused with no sandbox. */
  copy: string | undefined;
  ports: LocalPorts;
  readTrees?: string[];
  treeBounds?: string[];
  /** Further folders Harvey made for this step at their real paths (the Prisma 7 config folder); see ClientRunRequest. */
  writeTrees?: string[];
}

/**
 * The ports of `urls` that name this machine (127.0.0.0/8, ::1, localhost), a scheme's default when none is written; a URL
 * naming another host, or not a URL, gives none. The stand-ups' stack ports, read from the URLs the app is handed.
 */
export function loopbackUrlPorts(urls: readonly string[]): number[] {
  const ports = new Set<number>();
  for (const url of urls) {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if (!/^(?:127(?:\.\d{1,3}){3}|localhost|\[::1\])$/i.test(parsed.hostname)) continue;
    const port = parsed.port !== "" ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : parsed.protocol === "http:" ? 80 : undefined;
    if (port !== undefined) ports.add(port);
  }
  return [...ports].sort((a, b) => a - b);
}

/**
 * The program to start (looked up on PATH under the sandbox, where one that is not found is sandbox-exec's own failure,
 * not ENOENT) and the sandbox request for `access`, or the reason the step is not started.
 */
function stepRequest(sandbox: ClientSandbox, access: AppStepAccess, bin: string, cwd: string): { program: string; request: Parameters<typeof sandboxedClientRun>[1] } | { refused: string } {
  const program = sandbox.kind === "none" ? bin : findOnPath(bin, process.env.PATH);
  if (program === undefined) return { refused: `${bin} was not found on PATH` };
  if (sandbox.kind !== "none" && access.copy === undefined) throw new Error("a sandboxed app step needs the copy Harvey made for the run");
  return {
    program,
    request: {
      checkout: access.copy ?? cwd,
      checkoutIsRunCopy: true,
      network: { localPorts: access.ports },
      ...(access.readTrees ? { readTrees: access.readTrees } : {}),
      ...(access.treeBounds ? { treeBounds: access.treeBounds } : {}),
      ...(access.writeTrees ? { writeTrees: access.writeTrees } : {}),
    },
  };
}

/**
 * `bin args` (a build, the Prisma CLI) run to completion in `cwd`, inside the copy under the sandbox where the host has one.
 * The child's environment is the operator's cut to the client allowlist plus `grants`. Its stdout on success, else its
 * stderr (or stdout); `notRun` when it never started (the program is missing, or the sandbox refused), its reason in `output`.
 */
export function runClientStep(sandbox: ClientSandbox, access: AppStepAccess, bin: string, args: readonly string[], cwd: string, grants: Record<string, string>): { ok: boolean; output: string; notRun?: true } {
  const step = stepRequest(sandbox, access, bin, cwd);
  if ("refused" in step) return { ok: false, output: step.refused, notRun: true };
  let launch: ReturnType<typeof sandboxedClientRun>;
  try {
    launch = sandboxedClientRun(sandbox, step.request, step.program, args);
  } catch (error) {
    if (error instanceof ClientSandboxRefusal) return { ok: false, output: error.message, notRun: true };
    throw error;
  }
  try {
    return { ok: true, output: execFileSync(launch.file, launch.args, { cwd, env: clientChildEnv(process.env, { ...grants, ...launch.env }), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024 }) };
  } catch (err) {
    const e = err as { stderr?: string; stdout?: string; message?: string };
    return { ok: false, output: (e.stderr || e.stdout || e.message || "").toString() };
  } finally {
    launch.cleanup();
  }
}

/**
 * `bin args` (the app server) started in `cwd`, inside the copy under the sandbox where the host has one, with the
 * environment runClientStep gives, its stdout and stderr piped to the caller and no stdin. Never the caller's own stdio:
 * MEASURED 2026-12-04 (macOS 27, Node v24.19.0), a sandboxed `next start` handed Lighthouse's terminal and log file as
 * its stdio aborted in Node's start-up (InitializeOncePerProcess) before printing anything, where the same build with
 * pipes ran. `cleanup` removes the run's folder; call it once the server has been stopped.
 */
export function startClientApp(sandbox: ClientSandbox, access: AppStepAccess, bin: string, args: readonly string[], cwd: string, grants: Record<string, string>, options: { detached: boolean }): { child: ChildProcess; cleanup: () => void } | { refused: string } {
  const step = stepRequest(sandbox, access, bin, cwd);
  if ("refused" in step) return step;
  let launch: ReturnType<typeof sandboxedClientRun>;
  try {
    launch = sandboxedClientRun(sandbox, step.request, step.program, args);
  } catch (error) {
    if (error instanceof ClientSandboxRefusal) return { refused: error.message };
    throw error;
  }
  try {
    const child = spawn(launch.file, launch.args, { cwd, env: clientChildEnv(process.env, { ...grants, ...launch.env }), stdio: ["ignore", "pipe", "pipe"], detached: options.detached });
    return { child, cleanup: launch.cleanup };
  } catch (error) {
    launch.cleanup();
    throw error;
  }
}

/** Harvey did not make the copy a sandboxed step needs; the message, client-facing, names the cause. */
export class BuildCopyError extends Error {}

// Build output is left out too: a build writes its own into the copy.
const NOT_COPIED = new Set(["node_modules", ".git", ".next"]);

/**
 * GitLab #2450: a copy of the target folder alone for a step that installs nothing: Lighthouse's build and server, and
 * the Prisma stand-up's Prisma CLI (which npx downloads when the target holds none, so it needs no workspace root or
 * lockfile). It holds the target's files (not node_modules, .git or .next) and a mirror of every node_modules folder
 * whose entries link to the target's installed packages (mirrorEveryNodeModules, as M8's copies do), so a package the
 * target installed is used as it was in place. The step reads those through `access` (the target and the node_modules
 * folders above it, suiteReadAccess) and writes only the copy. `step` names the step in a refusal ("build"). The copy
 * is recorded, named for this process (`prefix`), and registered for removal at exit; an earlier run's are swept.
 */
export function stageBuildCopy(target: string, prefix: string, step: string): { copy: string; access: { readTrees: string[]; treeBounds: string[] } } {
  sweepDeadOwnerCopies(tmpdir(), prefix, [""]);
  const real = realpathSync(target);
  const copy = registerCopy(makeRunFolder(join(tmpdir(), ownedPrefix(prefix))));
  try {
    const unreadable: string[] = [];
    try {
      copyFilteredSourceTree(real, copy, (path) => !NOT_COPIED.has(basename(path)), undefined, (path) => unreadable.push(path));
    } catch (error) {
      if (error instanceof SourceCopyError) throw new BuildCopyError(`the target's files could not be copied for the sandboxed ${step}: ${error.message}`);
      const code = (error as NodeJS.ErrnoException).code;
      if (typeof code === "string") throw new BuildCopyError(`the target's files could not be copied for the sandboxed ${step} (${code} on a file or folder Harvey may not read)`);
      throw error;
    }
    if (unreadable.length > 0) throw new BuildCopyError(`the target holds ${unreadable.length} file(s) Harvey may not read (the first: ${unreadable[0]}), so the copy the sandboxed ${step} needs is incomplete`);
    const access = suiteReadAccess([real]);
    const outside = packagesOutsideAccess(real, access);
    if (outside !== undefined) throw new BuildCopyError(outside.replace("so the client's tests were not run", `so the ${step} was not run`));
    mirrorEveryNodeModules(real, copy);
    return { copy, access };
  } catch (error) {
    releaseCopy(copy);
    throw error;
  }
}

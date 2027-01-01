// GitLab #2450 (from #2383 criterion 2; operator decision 2026-12-01: sandbox like knip): the steps that build and serve
// the client's app, the M2 stand-ups' build, app server and Prisma CLI and M7 Lighthouse's build and server, run, where
// this host has a sandbox, under the client-code sandbox (src/client-sandbox.ts), in a copy Harvey made for the run (the
// stand-ups' install copy from src/client-install.ts, Lighthouse's build copy from stageBuildCopy, the Prisma CLI's copy),
// which is the only checkout they may write. Their network is the app's own port and the ports of the disposable stack
// it talks to, and, for a build and the Prisma CLI, the registry network (LocalPorts). Where the host has no sandbox each
// step runs as before, in the folder it is given, with the bounded environment of src/client-child-env.ts only.
import { spawn, type ChildProcess } from "node:child_process";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import { closeSync, existsSync, openSync, rmSync } from "node:fs";
import { readEntriesLstatSafe, RefusedTargetFileError } from "./fs-walk.js";
import { clientChildEnv } from "./client-child-env.js";
import { copyBuildRoot, type InstallBound, InstallCopyError, type InstallCopyReach, isWorkspacePackage, ownedPrefix, registerCopy, releaseCopy, sweepDeadOwnerCopies } from "./client-install.js";
import { leftoverNote } from "./client-run-group.js";
import { ownedRunSync, runFailure, type SuiteRun } from "./client-run-sync.js";
import { type ClientSandbox, ClientSandboxRefusal, type LocalPorts, realOrSelf, realPathOf, sandboxedClientRun } from "./client-sandbox.js";
import { checkoutMarkerFiles, encodedNames, findOnPath, makeRunFolder, mirrorEveryNodeModules, packagesOutsideAccess, readChildFile, runFolderIntact, suiteReadAccess } from "./mutation-sandbox.js";
import { watchOwnedGroup } from "./owned-group-watch.js";
import { judgeServiceBinds, type ListenRead } from "./pentest/app-bind.js";
import type { PortHolder } from "./port-hold.js";
import { SourceCopyError } from "./source-copy.js";
import { relativizeRunPaths } from "./terminal-text.js";

/** What a step's copy let it read besides itself: packages installed into the copy, or the checkout's own (stageBuildCopy). */
type StepReads ="installed-in-copy" | "checkout-packages";

const READS: Record<StepReads, string> = {
  "installed-in-copy": "the packages installed into it",
  "checkout-packages": "the checkout's installed packages (its node_modules folders, those of the folders above it and the workspace packages they link to, and, of every folder from those node_modules folders up to the checkout's root and of the folders above it, only the package.json, .browserslistrc and browserslist files, never the rest of the checkout)",
};

function portList(ports: readonly number[]): string {
  const sorted = [...new Set(ports)].sort((a, b) => a - b);
  return sorted.length === 1 ? `port ${sorted[0]}` : `ports ${sorted.slice(0, -1).join(", ")} and ${sorted.at(-1)}`;
}

/**
 * 448-S1-3: the network a step was granted, in the client's words, built from the very LocalPorts handed to the sandbox
 * so the disclosure says no less than the profile opens.
 */
export function describeStepNetwork(ports: LocalPorts): string {
  const listen = ports.listen ?? [];
  const anyHost = ports.connectAnyHost ?? [];
  const parts = [
    ...(listen.length > 0 ? [`listen on local ${portList(listen)} and connect to ${listen.length === 1 ? "it" : "them"}`] : []),
    ...(ports.connect.length > 0 ? [`connect to local ${portList(ports.connect)} of the disposable stack Harvey stood up for the run`] : []),
    ...(anyHost.length > 0 ? [`connect to ${portList(anyHost)} on every host, on the internet, on the auditing machine and on its local network (the stand-up's database is published by a remote Docker daemon, and the macOS sandbox names a remote address only as any host)`] : []),
    ...(ports.registry === true ? ["connect to port 443 on any host and look up any name through the system resolver, which also lists the services the local network advertises (for the downloads a build or a CLI makes)"] : []),
  ];
  if (parts.length === 0) return "It had no network.";
  const lan = listen.length + ports.connect.length > 0 ? " A local port named here is also reachable at this machine's local-network address, at the same number." : "";
  return `On the network it could only ${parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join("; ")}; and ${parts.at(-1)}`}.${lan}`;
}

/**
 * Said beside every stand-up, Prisma CLI or Lighthouse result whose step ran in the sandbox and failed, client-facing:
 * what that step could reach (describeStepNetwork over its grant), so a failure the sandbox caused is not read as the
 * app's own.
 */
export function sandboxStepNote(step: string, reads: StepReads, ports: LocalPorts): string {
  return `${step} ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout Harvey made for the run: it read only that copy, ${READS[reads]} and named toolchain folders, and wrote only the copy and a folder made for the run. ${describeStepNetwork(ports)} Harvey ends what a build or command-line step leaves running in its process group when that step ends, and says here when it could not; a process that moved to a process group of its own is not found or ended, and keeps that access. A failure the sandbox caused is not told apart from one the app has on its own; HARVEY_CLIENT_SANDBOX=unavailable runs it with no sandbox, in the checkout itself.`;
}

/**
 * The first line of a step's output that reads as the sandbox refusing it (a denied file or network operation, or a
 * name the resolver it was not given could not look up), cut to 200 characters, so a failure's reason names the
 * specific cause and not only the general note. No machine-local path reaches the client: a path under `target` or a
 * temporary folder (the copy) is written `<target>` or `<tmp>/...` (relativizeRunPaths); 448-S2-2: one under the
 * operator's home folder is written from `~` (so the account name is not in it), and any other absolute path is written
 * `<path>`. The caller redacts it with the rest of the output.
 */
export function sandboxDenialLine(output: string, target?: string, home: string = homedir()): string | undefined {
  const line = output.split(/\r?\n/).find((candidate) => /\bEPERM\b|operation not permitted|\bENOTFOUND\b/i.test(candidate));
  if (line === undefined) return undefined;
  let text = relativizeRunPaths(line.trim(), target);
  const homes = [...new Set([home, realOrSelf(home), `/private${home}`])].sort((a, b) => b.length - a.length);
  for (const form of homes) text = text.replace(new RegExp(`${form.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=/|\\b|$)`, "g"), "~");
  return text.replace(/(^|[\s'"`(=,:;[{<])\/[^\s'"`),:;\]}>]*/g, "$1<path>").slice(0, 200);
}

/** What a sandboxed app step may reach besides its copy: its network, and further folders it reads (Lighthouse's checkout). */
interface AppStepAccess {
  /** The copy Harvey made for this run, at the real path recorded when it was made; the step's checkout. Unused with no sandbox. */
  copy: string | undefined;
  ports: LocalPorts;
  readTrees?: string[];
  treeBounds?: string[];
  /** Further folders Harvey made for this step at their real paths (the Prisma 7 config folder); see ClientRunRequest. */
  writeTrees?: string[];
  /** ClientRunRequest.withoutLocalState and withoutEnvFiles (GitLab #2497): folders read whose .git, state and .env stay closed. */
  withoutLocalState?: string[];
  withoutEnvFiles?: string[];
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
      ...(access.withoutLocalState ? { withoutLocalState: access.withoutLocalState } : {}),
      ...(access.withoutEnvFiles ? { withoutEnvFiles: access.withoutEnvFiles } : {}),
    },
  };
}

interface ClientStepResult { ok: boolean; output: string; notRun?: true; leftover?: string; unended?: "after-success" | "after-failure" }

/** Why nothing was run after `command`, a step that was not ok; `said` is its output as the caller quotes it. */
export function stepFailure(command: string, step: ClientStepResult, said: string): string {
  if (step.unended === "after-success") return `${command} itself worked, but Harvey could not end every process it left running, so nothing else was run after it`;
  return `${command} ${step.notRun ? "was not run" : "failed"}: ${said}`;
}

/**
 * `bin args` (a build, the Prisma CLI) run to completion in `cwd`, inside the copy under the sandbox where the host has one.
 * The child's environment is the operator's cut to the client allowlist plus `grants`. Its stdout on success, else its
 * stderr (or stdout); `notRun` when it never started (the program is missing, or the sandbox refused), its reason in `output`.
 *
 * GitLab #4049: no step here is meant to leave a process running (the app's server is startClientApp's), so what one leaves
 * in its process group is ended before this returns, and `leftover` says so, client-facing. When Harvey could not end all of
 * it the step is not ok, whatever its exit status: the app is served and probed where such a process still reads and writes.
 * `unended` then says whether the step itself had worked, so its caller does not report a build that worked as a failed one.
 */
export function runClientStep(sandbox: ClientSandbox, access: AppStepAccess, bin: string, args: readonly string[], cwd: string, grants: Record<string, string>): ClientStepResult {
  const step = stepRequest(sandbox, access, bin, cwd);
  if ("refused" in step) return { ok: false, output: step.refused, notRun: true };
  let launch: ReturnType<typeof sandboxedClientRun>;
  try {
    launch = sandboxedClientRun(sandbox, step.request, step.program, args);
  } catch (error) {
    if (error instanceof ClientSandboxRefusal) return { ok: false, output: error.message, notRun: true };
    throw error;
  }
  let run: SuiteRun;
  try {
    run = ownedRunSync(launch.file, launch.args, { cwd, env: clientChildEnv(process.env, { ...grants, ...launch.env }), suite: { streamBytes: 32 * 1024 * 1024 } });
  } catch (error) {
    // A malformed HARVEY_CLIENT_ENV_PASSTHROUGH throws here. It is the step's failure, so the caller redacts and records it.
    return { ok: false, output: (error as Error).message };
  } finally {
    launch.cleanup();
  }
  const leftover = leftoverNote(`the ${bin} step`, [run.end]);
  if (leftover !== undefined) console.error(`GitLab #4049: ${leftover}`);
  const failure = runFailure(run);
  const left: Pick<ClientStepResult, "leftover" | "unended"> = { ...(leftover === undefined ? {} : { leftover }), ...(run.end.state === "not-stopped" ? { unended: failure === undefined ? "after-success" : "after-failure" } : {}) };
  if (failure !== undefined) return { ok: false, output: run.stderr || run.stdout || `${bin} ${failure}`, ...left };
  if (run.end.state === "not-stopped") return { ok: false, output: `${bin} itself ended, but Harvey could not end every process it left running, so nothing else was run after it`, ...left };
  return { ok: true, output: run.stdout, ...left };
}

/**
 * `bin args` (the app server) started in `cwd`, inside the copy under the sandbox where the host has one, with the
 * environment runClientStep gives, its stdout and stderr piped to the caller (or, with `log: "file"`, written to a file
 * `readLog` reads) and no stdin. Never the caller's own stdio:
 * MEASURED 2026-12-04 (macOS 27, Node v24.19.0), a sandboxed `next start` handed Lighthouse's terminal and log file as
 * its stdio aborted in Node's start-up (InitializeOncePerProcess) before printing anything, where the same build with
 * pipes ran. `cleanup` removes the run's folder; call it once the server has been stopped. Until then a `detached`
 * server's process group is killed if this process ends first, however it ends (src/owned-group-watch.ts).
 */
export function startClientApp(sandbox: ClientSandbox, access: AppStepAccess, bin: string, args: readonly string[], cwd: string, grants: Record<string, string>, options: { detached: boolean; log?: "pipe" | "file" }): { child: ChildProcess; cleanup: () => void; readLog: () => string } | { refused: string } {
  const step = stepRequest(sandbox, access, bin, cwd);
  if ("refused" in step) return step;
  // 448-R2-2 (round 3): the stand-ups run synchronously, so a piped server's output reaches Harvey only when its event loop
  // turns, which it does not between the health check and the services' settling (MEASURED by the defect review of !448:
  // a piped stderr held 0 bytes after a 2 s synchronous wait, 63 bytes after one event-loop turn). With `log: "file"` the
  // server writes into a file in a folder Harvey made for it (a write tree of the sandbox), which readLog reads at any
  // time, as a file a child produced (readChildFile: no link followed, no FIFO opened, bounded).
  const logDir = options.log === "file" ? makeRunFolder(join(tmpdir(), "harvey-app-log-")) : undefined;
  const removeLog = (): void => {
    if (logDir !== undefined && runFolderIntact(logDir)) rmSync(logDir, { recursive: true, force: true });
  };
  const request = logDir === undefined ? step.request : { ...step.request, writeTrees: [...(step.request.writeTrees ?? []), logDir] };
  let launch: ReturnType<typeof sandboxedClientRun>;
  try {
    launch = sandboxedClientRun(sandbox, request, step.program, args);
  } catch (error) {
    removeLog();
    if (error instanceof ClientSandboxRefusal) return { refused: error.message };
    throw error;
  }
  const logPath = logDir === undefined ? undefined : join(logDir, "server.log");
  const logFd = logPath === undefined ? undefined : openSync(logPath, "a", 0o600);
  try {
    const child = spawn(launch.file, launch.args, { cwd, env: clientChildEnv(process.env, { ...grants, ...launch.env }), stdio: ["ignore", logFd ?? "pipe", logFd ?? "pipe"], detached: options.detached });
    const readLog = (): string => {
      if (logDir === undefined || logPath === undefined) return "";
      try {
        return readChildFile(logDir, logPath, SERVER_LOG_LIMIT);
      } catch (error) {
        return error instanceof RefusedTargetFileError && error.limit !== undefined ? `(the server's log passed ${error.limit} bytes and was not read)` : "";
      }
    };
    // GitLab #2968: a server that leads its own group is killed if this process ends before `cleanup` is called.
    const releaseWatch = options.detached ? watchOwnedGroup(child) : (): void => {};
    return { child, cleanup: () => { releaseWatch(); launch.cleanup(); removeLog(); }, readLog };
  } catch (error) {
    launch.cleanup();
    removeLog();
    throw error;
  } finally {
    if (logFd !== undefined) closeSync(logFd);
  }
}

// The most of a server's log Harvey reads back: its reasons quote at most a few hundred characters of it.
const SERVER_LOG_LIMIT = 1024 * 1024;

/** Harvey did not make the copy a sandboxed step needs; the message, client-facing, names the cause. */
export class BuildCopyError extends Error {}

const BUILD_OUTPUT = ".next";

/**
 * GitLab #2450: the copy a step that installs nothing runs in: Lighthouse's build and server, and the Prisma stand-up's
 * Prisma CLI. 448-R2-3: the folder copied is chosen by the build copy's own rule (copyBuildRoot in
 * src/client-install.ts: the workspace root that lists the target, else the nearest folder whose node_modules holds the
 * target's packages, never above what `bound` names), not the install's, since no lockfile governs a step that installs
 * nothing. The step runs in the target's folder inside it (`appDir`). The copy leaves out node_modules folders, .git and
 * the target's `.next`, and holds a mirror of every node_modules folder of the copied root whose entries link to the
 * packages the checkout installed (mirrorEveryNodeModules); 448-R2-1: each link is judged against the copied root, so a
 * member's link to a sibling workspace package leads to the sibling's copy, and nothing is mirrored into the client's
 * own folders.
 *
 * 448-S1-2: the step may read those node_modules folders and, above the root, the node_modules folders and package.json
 * and browserslist files suiteReadAccess names, and, GitLab #3000, those marker files in the folders that hold a mirrored
 * node_modules (a build resolving a package through a link stats them from the package's real path), and nothing else of the
 * checkout: not its root, so not its .git, its local files or anything the copy left out. `step` names the step in a refusal ("build"). The copy is recorded, named
 * for this process (`prefix`), and registered for removal at exit; an earlier run's are swept.
 */
export function stageBuildCopy(target: string, bound: InstallBound, prefix: string, step: string): { copy: string; appDir: string; reach: InstallCopyReach; access: { readTrees: string[]; treeBounds: string[]; withoutLocalState: string[]; withoutEnvFiles: string[] } } {
  sweepDeadOwnerCopies(tmpdir(), prefix, [""]);
  const copy = registerCopy(makeRunFolder(join(tmpdir(), ownedPrefix(prefix))));
  try {
    let staged: ReturnType<typeof copyBuildRoot>;
    try {
      staged = copyBuildRoot(target, copy, bound, step, (path) => path !== BUILD_OUTPUT && !path.startsWith(`${BUILD_OUTPUT}/`));
    } catch (error) {
      if (error instanceof InstallCopyError) throw new BuildCopyError(error.message);
      throw error;
    }
    const mirrored: string[] = [];
    const above = suiteReadAccess([staged.root]).readTrees.filter((tree) => tree !== staged.root);
    const outside = packagesOutsideAccess(staged.root, { readTrees: [join(staged.root, "node_modules"), ...above] });
    if (outside !== undefined) throw new BuildCopyError(outside.replace("so the client's tests were not run", `so the ${step} was not run`));
    // GitLab #3317: a link that opens but does not resolve is left out of the copy, so the step stops and names it. One to
    // workspace source the copy leaves out still leads to the original, as it did (workspacePackageTargets).
    const leftOut = mirrorEveryNodeModules(staged.root, copy, mirrored).filter((link) => realPathOf(join(staged.root, link)) === undefined);
    if (leftOut.length) throw new BuildCopyError(`the target's node_modules holds ${leftOut.length} link(s) whose real path the operating system does not resolve (${encodedNames(leftOut)}), which Harvey does not follow, so the ${step} was not run`);
    const packages = workspacePackageTargets(staged.root, mirrored);
    const trees = [...new Set([...mirrored, ...packages, ...above, ...checkoutMarkerFiles(staged.root, mirrored)])];
    // The original workspace package folders are read for their code only: their .git, package-manager state and .env
    // files stay closed (withoutLocalState and withoutEnvFiles, GitLab #2497); the copy holds the client's own.
    return { copy, appDir: staged.appDir, reach: staged.reach, access: { readTrees: trees, treeBounds: trees, withoutLocalState: packages, withoutEnvFiles: packages } };
  } catch (error) {
    releaseCopy(copy);
    if (error instanceof SourceCopyError) throw new BuildCopyError(`${error.message}, so the ${step} was not run`);
    throw error;
  }
}

/**
 * 448-R2-1: the workspace package folders of `root` that its installed links lead to, read as they are in place. A
 * package manager links a workspace package from places the copy's mirror does not re-point: pnpm's hoisting folder
 * (`node_modules/.pnpm/node_modules`), which the NODE_PATH of its .bin scripts names by absolute path. MEASURED
 * 2026-12-04 (pnpm 11.18.0): a member's own `prisma` CLI from a `workspace:*` package failed in the sandbox with
 * MODULE_NOT_FOUND for the original package's file, and ran once the package's folder was readable. These are folders of `root` outside every node_modules, the client's
 * source that the copy already holds; the root itself, so its .git and other files, stays closed.
 */
function workspacePackageTargets(root: string, mirrored: readonly string[]): string[] {
  const found = new Set<string>();
  const visit = (folder: string): void => {
    if (!existsSync(folder)) return;
    for (const entry of readEntriesLstatSafe(folder)) {
      if (entry.isDirectory && !entry.isSymbolicLink && entry.name.startsWith("@")) {
        visit(entry.path);
        continue;
      }
      if (!entry.isSymbolicLink) continue;
      const real = realOrSelf(entry.path);
      const rel = relative(root, real);
      // 448-S3-1: only a real workspace package of `root` (isWorkspacePackage), never a folder a planted link names, such as
      // `node_modules/x -> ../.git`, which would reopen the checkout's own git state to a networked step.
      if (rel !== "" && !rel.startsWith("..") && !isAbsolute(rel) && !rel.split(sep).includes("node_modules") && isWorkspacePackage(root, real)) found.add(real);
    }
  };
  for (const modules of mirrored) {
    visit(modules);
    visit(join(modules, ".pnpm", "node_modules"));
  }
  return [...found].sort();
}

const SERVICE_PORT_LOW = 47_000;
const SERVICE_PORT_SPAN = 2_000;

/**
 * 448-S1-1, 448-R1-1: the loopback services an app's own start script boots, named in its `.env.example` as
 * `*_SERVICE_URL` (localServiceUrlEnv in src/pentest/live-standup.ts). The port the client's files name is never opened:
 * a port the client chooses could be one of the operator's own services. Each service is given a local port Harvey picks
 * instead, from a window of SERVICE_PORT_SPAN ports above SERVICE_PORT_LOW starting at a place `seed` decides, that
 * `inUse` reads as free and that is not `reserved`; its URL is rewritten to that port (scheme, host and path kept), and
 * the app may listen on it (LocalPorts.listen). `moved` says, per service, which port its files named and which it got,
 * for the run's notes. Refused, naming the variable, when no free port is found.
 */
export function assignServicePorts(services: Readonly<Record<string, string>>, seed: string, inUse: (port: number) => boolean, reserved: readonly number[]): { env: Record<string, string>; ports: { key: string; port: number }[]; moved: string[] } | { refused: string } {
  let offset = 0;
  for (const char of seed) offset = (offset * 31 + char.charCodeAt(0)) % SERVICE_PORT_SPAN;
  const taken = new Set(reserved);
  const env: Record<string, string> = {};
  const ports: { key: string; port: number }[] = [];
  const moved: string[] = [];
  for (const key of Object.keys(services).sort()) {
    const value = services[key]!;
    const authority = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i.exec(value)?.[0];
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      continue;
    }
    if (authority === undefined) continue;
    let port: number | undefined;
    for (let tried = 0; tried < SERVICE_PORT_SPAN && port === undefined; tried++, offset = (offset + 1) % SERVICE_PORT_SPAN) {
      const candidate = SERVICE_PORT_LOW + offset;
      if (!taken.has(candidate) && !inUse(candidate)) port = candidate;
    }
    if (port === undefined) return { refused: `no free local port was found for the service the app names in ${key}, so the app was not started (GitLab #2450)` };
    taken.add(port);
    ports.push({ key, port });
    env[key] = `${url.protocol}//${url.hostname}:${port}${value.slice(authority.length)}`;
    moved.push(`${key}: the app's start script was given local port ${port} for this service, not the port its files name (${url.port || "the scheme's default"}), which the sandbox does not open (GitLab #2450)`);
  }
  return { env, ports, moved };
}

/**
 * GitLab #2450: after the app answered, each port Harvey gave one of its services (`services`, held by `holder` from the
 * pick until the server started). 448-S1-1: a listener on it outside the app's process group refuses the run
 * (judgeServiceBinds). 448-R3-1: a service the app has not bound yet is waited for, up to `waitMs` (SERVICE_BIND_WAIT_MS),
 * its port read again every SERVICE_BIND_POLL_MS, before Harvey holds the port; a service that binds a few seconds after
 * the app answers (one `concurrently` starts beside the front, or one the front starts once it listens) is then the app's,
 * not refused by Harvey's own listener. 448-R4-1: the log does not end the wait: an app's log may hold a denial that has
 * nothing to do with its services (a name lookup the sandboxed server was not given, `getaddrinfo ENOTFOUND <host>`).
 * 448-R2-2: a port still not bound when the wait ends, when the server's log (`readLog`) holds a refused listen or bind
 * (sandboxBindRefusal), fails the boot with that line and the variable named (`failed`); with no such line the service
 * is `unbound`, for the caller to leave out of the probes and name in its note.
 * 448-S2-1: every address of the port the app does not itself listen on is then held again by Harvey until the stand-up
 * stops, so nothing else can listen where the sandboxed app may connect; an address already taken (a listener lsof, run
 * as the operator, does not list) refuses the run.
 */
export function settleServicePorts(input: { services: readonly { key: string; port: number }[]; holder: PortHolder; read: (port: number) => ListenRead; appPgid: number | undefined; readLog: () => string; target: string; quote: (text: string) => string; waitMs?: number }): { refused: string } | { failed: string } | { unbound: { key: string; port: number }[] } {
  const own = (read: ListenRead): string[] => (read.ok ? read.listeners.filter((listener) => listener.owner === "app").map((listener) => listener.address) : []);
  let reads = input.services.map((service) => ({ ...service, read: input.read(service.port) }));
  const deadline = Date.now() + (input.waitMs ?? SERVICE_BIND_WAIT_MS);
  for (;;) {
    const judged = judgeServiceBinds(reads, input.appPgid);
    if (judged !== undefined) return { refused: judged };
    const waiting = reads.filter(({ read }) => own(read).length === 0);
    if (waiting.length === 0) break;
    if (Date.now() >= deadline) {
      const refused = sandboxBindRefusal(input.readLog(), input.target);
      if (refused !== undefined) {
        const { key, port } = waiting[0]!;
        return { failed: `the service the app names in ${key} did not listen on port ${port}, which Harvey gave it, and the sandbox refused an operation: ${input.quote(refused)}` };
      }
      break;
    }
    pause(Math.min(SERVICE_BIND_POLL_MS, Math.max(0, deadline - Date.now())));
    reads = reads.map((entry) => (own(entry.read).length === 0 ? { ...entry, read: input.read(entry.port) } : entry));
  }
  const unbound: { key: string; port: number }[] = [];
  for (const { key, port, read } of reads) {
    const addresses = own(read);
    if (addresses.length === 0) unbound.push({ key, port });
    const taken = input.holder.hold(port, addresses);
    if (taken !== undefined) return { refused: `REFUSED (GitLab #2450): something outside the app listens on ${taken.join(", ")} port ${port}, which Harvey gave the service the app names in ${key}, though Harvey's listener read did not show it` };
  }
  return { unbound };
}

// 448-R3-1: how long settleServicePorts waits for a service the app has not bound when the app answers, and how often it
// reads the port again. Ten seconds is a choice, not a measurement of any framework: long enough for an interpreter that
// imports a model library before it listens, and short against the stand-up's own health-check budget, which the wait
// adds to only when a service is late. A service later than this is named in the run's note, not probed.
const SERVICE_BIND_WAIT_MS = 10_000;
const SERVICE_BIND_POLL_MS = 250;
/** SERVICE_BIND_WAIT_MS in seconds, for the run's notes. */
export const SERVICE_BIND_WAIT_S = SERVICE_BIND_WAIT_MS / 1000;

/** The probes' environment entry naming the services that did not listen (parseServicesNotListening in src/cli/pentest.ts). */
export function servicesNotListeningEnv(services: readonly { key: string; port: number }[]): Record<string, string> {
  return services.length === 0 ? {} : { HARVEY_SERVICES_NOT_LISTENING: JSON.stringify(services.map(({ key, port }) => ({ key, port }))) };
}

/**
 * 448-R4-1: the first line of a server's log where a listen or bind was refused (EPERM, "operation not permitted"), as
 * sandboxDenialLine writes it: a line naming `listen` or `bind` with EPERM or "operation not permitted", as Node's
 * `listen EPERM: operation not permitted 127.0.0.1:3001`. Any other denial, and a name lookup that failed, is not one.
 * The refused port is the one the service chose, never the one Harvey gave it (that one the sandbox lets it listen on),
 * so the line is not matched to the service's port.
 */
function sandboxBindRefusal(output: string, target: string): string | undefined {
  const line = output.split(/\r?\n/).find((candidate) => /\b(?:listen|bind)\b/i.test(candidate) && /\bEPERM\b|operation not permitted/i.test(candidate));
  return line === undefined ? undefined : sandboxDenialLine(line, target);
}

// A synchronous wait: the stand-ups' runner seam is synchronous (see src/port-hold.ts).
function pause(ms: number): void {
  if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

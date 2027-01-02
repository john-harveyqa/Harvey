// GitLab #2383 (operator decision 2026-12-01: sandbox like knip): a child that runs the client's own code by design
// runs, where this host has a sandbox (macOS Seatbelt, `sandbox-exec`), under a deny-by-default profile built here:
//   - file reads limited to the checkout it is given, named toolchain folders (the running Node's install, the
//     package-manager cache corepack reads, Homebrew's program folders), named system folders and the run's own folder;
//   - file writes limited to a folder Harvey creates for that one run and deletes after it, and to a checkout only when
//     the caller says that checkout is a copy Harvey made for the run;
//   - no network. A caller may open one localhost port Harvey chose (M8's Stryker run, for the logging server Harvey
//     holds it to; GitLab #2448), or, only when the operator sets HARVEY_CLIENT_SANDBOX_LOOPBACK=1, the whole loopback
//     interface, and then the child reaches every service this machine already runs (see seatbeltProfile); an install
//     may be given the registry network, every host on port 443 and the system resolver (GitLab #2449); an app the
//     stand-ups or Lighthouse build and serve gets its own port and its stack's ports (GitLab #2450);
//   - no view of another process: its command line, its existence, or a signal to it.
// src/scan/knip-sandbox.ts builds knip's profile from the same rules (GitLab #2349). Where the host has no sandbox
// (Linux, GitLab #2368) the child runs as before, with the bounded environment of src/client-child-env.ts only, and the
// caller says so. On macOS a sandbox that does not start is a refusal, never a run without one (410-S1-3): only the
// operator's HARVEY_CLIENT_SANDBOX=unavailable runs the client's code unsandboxed there. What a profile does not stop is
// written beside seatbeltProfile.
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { removeWithin } from "./bounded-removal.js";
import { readEntriesLstatSafe } from "./fs-walk.js";
import { holdRegistryCredentialFile, INSTALL_CREDENTIAL_FILE, REGISTRY_CREDENTIAL_MIN_LENGTH, registryCredentialValues } from "./secret-redact.js";

const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
// A Node linked against a shared OpenSSL (Homebrew's) reads its configuration file at start, outside every folder the
// profile opens (MEASURED: "OpenSSL configuration error ... fopen(/opt/homebrew/etc/openssl@3/openssl.cnf)"). The child
// reads an empty configuration instead.
export const OPENSSL_CONF = "/dev/null";

/**
 * Whether this host can sandbox a client-code child, measured. `none`: the platform has no sandbox, or the operator
 * turned it off. `failed`: this is macOS and the sandbox did not start, so nothing is known about what a child could
 * reach; sandboxedClientRun refuses to start one (410-S1-3).
 */
export type ClientSandbox = { kind: "seatbelt"; nodeFiles: string[] } | { kind: "none"; reason: string } | { kind: "failed"; reason: string };

/** Harvey did not start a client-code child: the sandbox did not start, or a folder it was asked to open is not one it may. */
export class ClientSandboxRefusal extends Error {}

/**
 * Where the operating system says `path` leads, or undefined when it does not resolve. GitLab #3317, #3324: always
 * `realpathSync.native`. Node's own resolver collapses `..` as text before it follows the link in front of it, so for
 * `<link>/..` it names a folder the system never opens, and for a link pair such as `hop -> ../x/y`, `k -> hop/../k` it
 * arrives back at the same link and never returns. A containment check uses this and reads undefined as outside: a link
 * whose real path is longer than the system allows still opens and lists.
 */
export function realPathOf(path: string): string | undefined {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
}

/** realPathOf, or `path` itself when it does not resolve: for a path to read or to open, not for a containment check on a client's link. */
export function realOrSelf(path: string): string {
  return realPathOf(path) ?? path;
}

/**
 * GitLab #3317: whether `path` is written as its own place: absolute, normalized, there, and with no symbolic link at it
 * or on the way to it. Read from each folder's own entry, so a link a client's code left is neither followed nor resolved.
 */
export function linkFreePath(path: string): boolean {
  if (!isAbsolute(path) || resolve(path) !== path) return false;
  try {
    for (let at = path; dirname(at) !== at; at = dirname(at)) if (lstatSync(at).isSymbolicLink()) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * The files the Node binary at `execPath` loads at start: the binary and every image dyld maps outside the system
 * folders the profile already opens (a Homebrew Node loads libuv, OpenSSL, ICU and more from /opt/homebrew). Listed by
 * dyld itself (DYLD_PRINT_LIBRARIES), so the paths are the ones it opens, already resolved.
 */
function nodeImageFiles(execPath: string): string[] {
  const listing = spawnSync(execPath, ["-e", "0"], { env: { DYLD_PRINT_LIBRARIES: "1" }, encoding: "utf8", stdio: ["ignore", "ignore", "pipe"], timeout: 20_000 });
  const images = (listing.stderr ?? "").split("\n")
    .map((line) => /^dyld\[\d+\]: <[0-9A-Fa-f-]+> (\/.+)$/.exec(line)?.[1])
    .filter((path): path is string => path !== undefined && !path.startsWith("/usr/lib/") && !path.startsWith("/System/"));
  return [...new Set([realOrSelf(execPath), ...images])];
}

/**
 * Seatbelt is used only when the real Node starts under a profile holding nothing but the system folders and the files
 * that Node loads (373-R1-2: probing /usr/bin/true passed while a Homebrew Node aborted at dyld on every knip run).
 * `override` "unavailable" treats the host as having none; it can only take the sandbox away. A reason reaches the
 * client, so it names no path.
 */
export function detectClientSandbox(options: { platform?: NodeJS.Platform; override?: string; execPath?: string } = {}): ClientSandbox {
  const platform = options.platform ?? process.platform;
  const execPath = options.execPath ?? process.execPath;
  if (options.override === "unavailable") return { kind: "none", reason: "the operator turned the sandbox off for this run" };
  if (platform !== "darwin") return { kind: "none", reason: `this host (${platform}) has no sandbox Harvey can apply` };
  const nodeFiles = nodeImageFiles(execPath);
  const profile = seatbeltProfile({ readTrees: [], readFiles: nodeFiles, writeTrees: [], writeFiles: [] });
  const probe = spawnSync(SANDBOX_EXEC, ["-p", profile, execPath, "-e", "0"], { stdio: "ignore", env: { OPENSSL_CONF }, timeout: 20_000 });
  if (probe.error) return { kind: "failed", reason: `sandbox-exec did not start (${(probe.error as NodeJS.ErrnoException).code ?? "error"})` };
  if (probe.status !== 0) return { kind: "failed", reason: `the Node runtime did not start inside the sandbox (exit ${probe.status ?? probe.signal})` };
  return { kind: "seatbelt", nodeFiles };
}

/** A Seatbelt string literal. A profile has no spelling for a control character, so a path holding one is refused. */
function sbString(path: string): string {
  if ([...path].some((char) => char.charCodeAt(0) < 0x20 || char.charCodeAt(0) === 0x7f)) throw new Error("a path holds a control character, so no sandbox profile can name it");
  return `"${path.replaceAll("\\", "\\\\").replaceAll("\"", "\\\"")}"`;
}

/** `path` as a Seatbelt regular expression matching exactly its characters. */
function sbRegexLiteral(path: string): string {
  sbString(path);
  if (path.includes("\"")) throw new Error("a path holds a double quote, so no sandbox profile pattern can name it");
  return path.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
}

interface SeatbeltAccess {
  /** Folders whose whole contents may be read. */
  readTrees: string[];
  /** Single files that may be read. */
  readFiles: string[];
  /** Folders whose contents may be written. */
  writeTrees: string[];
  /** Single files that may be written. */
  writeFiles: string[];
  /**
   * Folders whose entries may be named, sized and followed as links without their contents being readable: a
   * node_modules folder whose packages are links to one another (pnpm), of which only some are in `readTrees`.
   */
  metadataTrees?: string[];
  /**
   * Links whose own entry may be named and followed, nothing else about them: the first link on the way to a folder on
   * the operator's PATH (toolchainPathLinks). What a link leads to is opened only by the lists above, because the profile
   * matches the real path of what is read.
   */
  links?: string[];
  /**
   * Checkouts whose machine-local state stays unread although the checkout is in `readTrees`: everything inside a
   * `.git` folder at any depth (410-S1-4: a vendored or nested clone has a config and logs too), its `info/exclude`
   * apart, which is the project's ignore list; and the state files a package manager writes directly into a
   * `node_modules` folder. A `.git` that is a file (a worktree's or submodule's one-line pointer, which knip reads
   * unguarded, 410-R1-1) and the names directly inside a `.git` folder stay readable. For a child whose output becomes
   * client-visible text (knip, GitLab #2412).
   */
  withoutLocalState?: string[];
  /**
   * Folders whose `.env` files (any file whose name starts `.env`, at any depth: `.env`, `.env.local`, `prisma/.env`)
   * stay unread although the folder is in `readTrees`: they hold the project's machine-local credentials, and a
   * child whose output becomes client-visible text must not carry them out (GitLab #2523, 450-S1-1).
   */
  withoutEnvFiles?: string[];
  /**
   * `loopback`: bind, accept and connect on the loopback interface. `{ loopbackPort }`: accept and connect on that one
   * localhost port only, no bind (the listening socket is Harvey's, inherited; GitLab #2448). `registry`: connect to any
   * host on TCP port 443 and ask the system resolver, no bind (GitLab #2449). `{ localPorts }`: the ports of LocalPorts
   * (GitLab #2450). Default: no network at all.
   */
  network?: ClientNetwork;
  /** GitLab #2454: a tag every deny rule's reports carry (`with message`), so src/sandbox-denials.ts reads this run's. */
  denialMessage?: string;
}

/**
 * GitLab #2450: an app the stand-ups and Lighthouse build and serve. `listen`: the localhost ports it may bind, accept
 * on and connect to (the app's own port, and the ports Harvey assigned to the services its start script boots).
 * `connect`: localhost ports it may connect to (the disposable stack's services, never a port the client's files name,
 * 448-S1-1). `connectAnyHost`: ports it may connect to on any host (a stand-up database a remote Docker daemon
 * publishes, whose address is another machine's, and Seatbelt names a remote address only as any host). `registry`:
 * also the registry network (a build's downloads, the Prisma CLI's).
 */
export interface LocalPorts {
  listen?: readonly number[];
  connect: readonly number[];
  connectAnyHost?: readonly number[];
  registry?: boolean;
}

export type ClientNetwork = "none" | "loopback" | "registry" | { loopbackPort: number } | { localPorts: LocalPorts };

// GitLab #2449 (operator ruling 2026-12-02): an install reaches its package registry. Seatbelt names a remote address
// only as `*` or `localhost`, never a host name, so "the registry" is every host on TCP port 443, plus name resolution
// through the system resolver's socket. MEASURED 2026-12-03 (macOS 27, npm 11.17.0, one registry package and a
// postinstall script): with both, `npm install` exited 0; without the socket it failed on `getaddrinfo ENOTFOUND
// registry.npmjs.org`; port 53 to any host was not needed, so it stays closed.
const REGISTRY_PORT = 443;
const RESOLVER_SOCKET = "/private/var/run/mDNSResponder";

// The operating system folders Node reads, by name (373-S1-1): not /usr/local, which holds an Intel Homebrew or the
// official installer's prefix with its npmrc, and not the whole of /dev, which holds the operator's terminals.
const SYSTEM_READ_TREES = ["/usr/lib", "/usr/share", "/usr/bin", "/bin", "/System", "/Library/Apple", "/private/etc", "/private/var/db/timezone", "/dev/fd"];
// /private/var/select/sh names the shell /bin/sh stands for (MEASURED: "Error opening /private/var/select/sh" on every sh).
const DEVICE_FILES = ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/private/var/select/sh"];
// Root links every program resolves on the way to the folders above.
const ROOT_LINKS = ["/etc", "/tmp", "/var"];
// Homebrew names a library by a chain of links (/opt/homebrew/opt/<formula> to its Cellar folder), which dyld walks
// before it opens the file (MEASURED: a Homebrew Node aborted with "Library not loaded ... (blocked by sandbox)" until
// the links could be read). Names, sizes and link targets of installed software only; contents stay with the read lists.
const LINKED_PROGRAM_TREES = ["/opt/homebrew", "/usr/local"];

function ancestors(path: string): string[] {
  const found: string[] = [];
  for (let dir = dirname(path); ; dir = dirname(dir)) {
    found.push(dir);
    if (dirname(dir) === dir) return found;
  }
}

/**
 * The rules of a `{ localPorts }` network (GitLab #2450). MEASURED 2026-12-04 (macOS 27, Node v24.19.0, a server in the
 * profile with these rules for one listen port and one connect port): it listened on the listen port at 127.0.0.1, at
 * ::1 and at 0.0.0.0 (Seatbelt's `localhost` matches a wide bind, which the stand-ups' bind read refuses), answered a
 * request from outside the sandbox, and connected to itself and to the connect port; a listen on another port and a
 * connect to another local port both failed with EPERM.
 */
function localPortRules(ports: LocalPorts, checkPort: (port: number) => number, registry: string): string[] {
  const listen = [...new Set(ports.listen ?? [])].flatMap((port) => [
    `(allow network-bind (local ip "localhost:${checkPort(port)}"))`,
    `(allow network-inbound (local ip "localhost:${port}"))`,
    `(allow network-outbound (remote ip "localhost:${port}"))`,
  ]);
  const connect = [...new Set(ports.connect)].map((port) => `(allow network-outbound (remote ip "localhost:${checkPort(port)}"))`);
  const anyHost = [...new Set(ports.connectAnyHost ?? [])].map((port) => `(allow network-outbound (remote tcp "*:${checkPort(port)}"))`);
  return [...listen, ...connect, ...anyHost, ...(ports.registry === true ? [registry] : [])];
}

/**
 * A deny-by-default Seatbelt profile: only the named reads and writes, no network unless `network` opens loopback, no
 * mach lookup, and no information about a process outside the sandbox.
 *
 * What `loopback` opens (410-S1-2, MEASURED 2026-12-01 by the security review of !410): Seatbelt names a network
 * address only as `*` or `localhost` ("host must be * or localhost in network address" for 127.0.0.1), and
 * `localhost` matched this machine's own LAN address and a bind on 0.0.0.0. So a child with loopback reaches every
 * service already listening on this machine: a local database with password-less login, another tool's local port, a DNS
 * forwarder on port 53 that resolves public names. It is the operator's choice per run (HARVEY_CLIENT_SANDBOX_LOOPBACK=1),
 * never a default. `{ loopbackPort }` opens one port instead (MEASURED 2026-12-03 on GitLab #2448: with
 * `(remote ip "localhost:<port>")` a connect to that port answered and one to another local port was refused; a port
 * range and port 0 are refused by sandbox-exec). Seatbelt's `localhost` still matches this machine's LAN address on that
 * port, so the child reaches whatever listens on that port there too: for M8's Stryker run, Harvey's own socket.
 *
 * What `registry` opens (GitLab #2449): a connection to any host on the internet, or on this machine or its network, on
 * TCP port 443, and every name the system resolver answers. So an install's lifecycle script can send what it can read
 * (the checkout, the toolchain) to any HTTPS server, or out through a looked-up name. The resolver also browses the local
 * network's advertised services (MEASURED 2026-12-03: `dns-sd -B _services._dns-sd._udp local.` listed 29 service types
 * with `registry`, and failed with "Service Not Running" with `none`). No bind, no inbound connection and no other port.
 * Each caller says so where the install's result is reported (src/client-install.ts INSTALL_SANDBOX_NOTE).
 *
 * What `{ localPorts }` opens (GitLab #2450): the named localhost ports, each matching this machine's LAN address on the
 * same port too, as `{ loopbackPort }` does; a `connectAnyHost` port on every host; and, with `registry`, what that opens.
 * src/client-app-run.ts APP_SANDBOX_NOTE says so where the stand-up's or Lighthouse's result is reported.
 *
 * Process isolation (GitLab #2383, carried from #2371). MEASURED 2026-12-01 on macOS 27 with a raw sysctl(2) call from
 * /usr/bin/perl inside the profile: with `(allow sysctl-read)` alone, kern.procargs2, kern.procargs, kern.proc.pid and
 * kern.proc.all of another process all answered; denying the kern.proc names alone stopped only kern.proc.all, and
 * denying process-info alone stopped none; with both rules every one of the four returned EPERM. /bin/ps (setuid) and
 * pgrep (a mach service) did not start under either profile. The child may still ask about itself and the processes
 * it started.
 *
 * File metadata follows the same lists as file contents, plus the folders on the way down to them, so a path outside
 * them answers EPERM to stat as well as to open.
 *
 * A write tree's own folder stays where it is (GitLab #2506). A `(subpath R)` grant covers R itself, so a child could
 * empty R, remove it and leave a link at its path, and the next run built on that path opened the link's target.
 * Removing, renaming or creating R is denied, and so is each folder between R and another write tree that holds it:
 * with R alone denied, renaming the folder above R inside that tree and linking a new one in its place still moved R
 * (MEASURED 2026-12-03 by the security review of !431, 431-S2-1). Writes inside R are unchanged; a child that removes
 * its own TMPDIR or HOME folder whole now gets EPERM for that folder.
 *
 * Not stopped: reading whatever the named folders hold (for a checkout, every file in it), CPU, memory and time.
 */
export function seatbeltProfile(access: SeatbeltAccess): string {
  const list = (kind: "subpath" | "literal", paths: string[]): string => [...new Set(paths)].map((path) => `(${kind} ${sbString(path)})`).join(" ");
  const reported = access.denialMessage === undefined ? "" : ` (with message ${sbString(access.denialMessage)})`;
  const trees = [...SYSTEM_READ_TREES, ...access.readTrees];
  const files = [...DEVICE_FILES, ...access.readFiles];
  const onTheWay = [...ROOT_LINKS, ...(access.links ?? []), ...[...trees, ...files, ...access.writeTrees, ...access.writeFiles, ...(access.metadataTrees ?? []), ...(access.links ?? [])].flatMap(ancestors)];
  const writeRoots = [...new Set(access.writeTrees)];
  const pinned = [...writeRoots, ...writeRoots.flatMap((root) => writeRoots
    .filter((outer) => outer !== root && contains(outer, root))
    .flatMap((outer) => ancestors(root).filter((dir) => dir !== outer && contains(outer, dir))))];
  const localState = (access.withoutLocalState ?? []).flatMap((root) => {
    const at = sbRegexLiteral(root);
    const modules = `^${at}/(.*/)?node_modules`;
    // Every dot entry of a node_modules folder is closed, then the two that hold packages and programs are opened:
    // `.bin`, and pnpm's `.pnpm` with its package folders (their names hold an `@`) and its own node_modules.
    return [
      `(deny file-read-data (regex #"^${at}/(.*/)?\\.git/.*$") (regex #"${modules}/\\.[^/]+(/.*)?$")${reported})`,
      `(allow file-read-data (regex #"^${at}/(.*/)?\\.git/info/exclude$") (regex #"${modules}/\\.bin(/.*)?$") (regex #"${modules}/\\.pnpm$") (regex #"${modules}/\\.pnpm/([^/]*@[^/]*|node_modules)(/.*)?$"))`,
    ];
  });
  const checkPort = (port: number): number => {
    if (!(Number.isInteger(port) && port >= 1 && port <= 65535)) throw new Error("a loopback port must be an integer from 1 to 65535");
    return port;
  };
  const registry = `(allow network-outbound (remote tcp "*:${REGISTRY_PORT}") (remote unix-socket (path-literal ${sbString(RESOLVER_SOCKET)})))`;
  const net = access.network;
  const network = net === "loopback"
    ? ["(allow network-bind (local ip \"localhost:*\"))", "(allow network-inbound (local ip \"localhost:*\"))", "(allow network-outbound (remote ip \"localhost:*\"))"]
    : net === "registry"
      ? [registry]
      : typeof net === "object" && "loopbackPort" in net
        ? [`(allow network-inbound (local ip "localhost:${checkPort(net.loopbackPort)}"))`, `(allow network-outbound (remote ip "localhost:${net.loopbackPort}"))`]
        : typeof net === "object"
          ? localPortRules(net.localPorts, checkPort, registry)
          : [];
  return [
    "(version 1)",
    `(deny default${reported})`,
    "(allow process-fork)",
    "(allow process-exec)",
    "(allow signal (target same-sandbox))",
    "(allow sysctl-read)",
    `(deny sysctl-read (sysctl-name-prefix "kern.proc")${reported})`,
    `(deny process-info*${reported})`,
    "(allow process-info* (target same-sandbox))",
    `(allow file-read-metadata (literal "/") ${list("subpath", [...trees, ...LINKED_PROGRAM_TREES, ...(access.metadataTrees ?? [])])} ${list("literal", [...files, ...onTheWay])})`,
    `(allow file-read* (literal "/") ${list("subpath", trees)} ${list("literal", files)})`,
    ...localState,
    ...(access.withoutEnvFiles ?? []).map((root) => `(deny file-read-data (regex #"^${sbRegexLiteral(root)}/(.*/)?\\.env[^/]*$")${reported})`),
    `(allow file-write* (literal "/dev/null") ${list("subpath", access.writeTrees)} ${list("literal", access.writeFiles)})`,
    ...(pinned.length > 0 ? [`(deny file-write-unlink file-write-create ${list("literal", pinned)}${reported})`] : []),
    "(allow file-ioctl (literal \"/dev/null\"))",
    ...network,
    "",
  ].join("\n");
}

/** The argv that runs `command` under the profile at `profilePath`. */
export function seatbeltCommand(profilePath: string, command: string, args: readonly string[]): { file: string; args: string[] } {
  return { file: SANDBOX_EXEC, args: ["-f", profilePath, command, ...args] };
}

const NODE_PREFIX_FOLDERS = ["bin", "lib", "include", "share"];
const HOMEBREW_PREFIXES = ["/opt/homebrew", "/usr/local"];
const HOMEBREW_FOLDERS = ["bin", "sbin", "opt", "Cellar", "lib", "libexec", "share", "include", "Frameworks"];
// /usr/bin/git, make and cc are stubs that start the tool in the developer folder this link names (MEASURED: with the
// link closed, `git --version` exits 1 on xcode-select's error about it).
const DEVELOPER_LINK = "/private/var/db/xcode_select_link";

/**
 * The named toolchain folders a client-code child may read: the running Node's install (its `bin`, `lib`, `include`
 * and `share`, where npm and corepack live; never its `etc`, which holds a global npmrc), the folder corepack keeps
 * downloaded package managers in, Homebrew's program folders (never its `etc` or `var`), and the developer tools
 * folder (git, make, the compilers). Only folders that exist.
 */
function toolchainReadTrees(parent: Readonly<Record<string, string | undefined>>, execPath: string = process.execPath, home: string = homedir()): string[] {
  const nodePrefix = dirname(dirname(realOrSelf(execPath)));
  const corepack = parent.COREPACK_HOME ?? join(parent.XDG_CACHE_HOME ?? join(home, ".cache"), "node", "corepack");
  return [
    ...NODE_PREFIX_FOLDERS.map((name) => join(nodePrefix, name)),
    corepack,
    ...HOMEBREW_PREFIXES.flatMap((prefix) => HOMEBREW_FOLDERS.map((name) => join(prefix, name))),
    DEVELOPER_LINK,
  ].filter((path) => existsSync(path)).map(realOrSelf);
}

/**
 * The first link outside the root folder on the way to `path`, as the system walks it (`..` taken from where a link
 * leads), after any link directly in the root folder (/var, /tmp), which is the system's. At most 32 root links.
 */
function firstLinksOnTheWay(path: string): string[] {
  const links: string[] = [];
  const pending = path.split("/").filter(Boolean);
  let at = "/";
  while (pending.length > 0) {
    const next = join(at, pending.shift()!);
    let target: string;
    try {
      if (!lstatSync(next).isSymbolicLink()) {
        at = next;
        continue;
      }
      target = readlinkSync(next);
    } catch {
      return links;
    }
    links.push(next);
    if (dirname(next) !== "/" || links.length === 32) return links;
    pending.unshift(...target.split("/").filter(Boolean));
  }
  return links;
}

/** The real folder `path` leads to, when `path` is absolute and that folder lies in a toolchain folder the child may read. */
function toolchainFolder(path: string, toolchain: readonly string[]): string | undefined {
  const real = isAbsolute(path) ? realPathOf(path) : undefined;
  return real !== undefined && toolchain.some((tree) => contains(tree, real)) ? real : undefined;
}

/**
 * The child's PATH: `pathVariable` with each folder that leads into the toolchain named by its real path (GitLab #4271), so
 * a lookup through it needs no link. Every other entry stays as written, and so does one whose real path holds a colon,
 * which PATH would read as two entries.
 */
function toolchainPath(pathVariable: string, toolchain: readonly string[]): string {
  return pathVariable.split(":").map((entry) => {
    const real = toolchainFolder(entry, toolchain);
    return real === undefined || real.includes(":") ? entry : real;
  }).join(":");
}

/**
 * The links opened for the folders on PATH: for each folder that leads into a toolchain folder the child may read, and for
 * each that does not exist, the first link on the way to it (firstLinksOnTheWay), opened as a link, never the folder
 * holding it. A PATH folder that leads anywhere else opens nothing.
 *
 * GitLab #2527: a version manager's `current` link, or a runner's `node` link to `node-v24.19.0`, put on PATH. The child
 * finds npm there through the real folder (toolchainPath); the link is for what names the folder as the operator's PATH
 * does, such as a login shell that builds PATH again from /etc/paths.d.
 *
 * GitLab #2570: for a folder that does not exist, a lookup through the link only confirms that. Node stops its PATH search
 * at the first name it may not look up, not only at the first it finds, so a closed link ahead of npm's folder ended
 * `npm --version` with EPERM. MEASURED 2026-12-05 (macOS 27): with the login shell's PATH of the host the macOS runner is
 * on (path_helper's order), whose /pkg/env/global/bin (from /etc/paths.d) is a link to a folder holding no `bin`, the
 * sandbox reported `deny file-read-metadata /pkg/env/global` and npm got EPERM; with that link opened as a link, npm was
 * found in a later PATH folder and nothing behind the link was read.
 *
 * GitLab #2576, #4271: only the first, because whoever owns that link chooses what comes after it. The first is named by
 * the operator's own PATH, so this holds wherever the client's tree is, which the caller does not say when it hands over a
 * run copy. The cost: a PATH folder that does not exist, reached through two links, ends a Node child's search with EPERM,
 * and so does a folder that leads into the toolchain over two links where the client's code builds PATH again itself.
 */
function toolchainPathLinks(pathVariable: string | undefined, toolchain: readonly string[]): string[] {
  const opened = (pathVariable ?? "").split(":").filter((entry) => isAbsolute(entry) && (!existsSync(entry) || toolchainFolder(entry, toolchain) !== undefined));
  return [...new Set(opened.flatMap(firstLinksOnTheWay))];
}

/**
 * The package folder Node would resolve `name` to from `from` (each ancestor's node_modules, skipping node_modules
 * itself): its real path, and the node_modules folder it was found in, which holds the link to it when it is one.
 */
function resolvePackageDir(from: string, name: string): { real: string; foundIn: string } | undefined {
  for (let dir = from; ; dir = dirname(dir)) {
    if (basename(dir) !== "node_modules") {
      const candidate = join(dir, "node_modules", name);
      if (existsSync(join(candidate, "package.json"))) {
        // GitLab #3317: a package with no resolved real path is reported as not found, so the caller opens nothing for it.
        const real = realPathOf(candidate);
        const foundIn = realPathOf(join(dir, "node_modules"));
        return real === undefined || foundIn === undefined ? undefined : { real, foundIn };
      }
    }
    if (dirname(dir) === dir) return undefined;
  }
}

/**
 * The real folders of `start` and every package it depends on, peer and optional ones included, recursively, and the
 * node_modules folders those were found in. A package whose real folder `allowed` refuses is neither listed nor
 * followed: the links are the client's to write, and one can lead anywhere (410-S1-1).
 */
export function packageClosure(start: string, allowed: (dir: string) => boolean = () => true): { dirs: string[]; foundIn: string[] } {
  const seen = new Set<string>();
  const foundIn = new Set<string>();
  const queue = [realOrSelf(start)];
  while (queue.length > 0) {
    const dir = queue.pop()!;
    if (seen.has(dir) || !allowed(dir)) continue;
    seen.add(dir);
    let manifest: Record<string, Record<string, string> | undefined>;
    try {
      manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as typeof manifest;
    } catch {
      continue;
    }
    for (const name of Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies, ...manifest.peerDependencies })) {
      const found = resolvePackageDir(dir, name);
      if (found && allowed(found.real)) {
        queue.push(found.real);
        foundIn.add(found.foundIn);
      }
    }
  }
  return { dirs: [...seen].sort(), foundIn: [...foundIn].sort() };
}

/**
 * What a child must read to load the package `name` as Node resolves it from `target`: the package and its
 * dependency closure, wherever a package manager put them (linked into a store, hoisted to a workspace root above the
 * target), and the node_modules folders Node follows links through. Bounded (410-S1-1): only folders inside the target
 * or inside a node_modules folder of the target or of a folder above it are opened, never where a link leads otherwise.
 */
export function packageReadAccess(target: string, name: string): { readTrees: string[]; metadataTrees: string[]; treeBounds: string[] } {
  const root = realOrSelf(target);
  const treeBounds = [root, ...ancestors(root).map((dir) => join(dir, "node_modules"))];
  const inside = (dir: string): boolean => treeBounds.some((bound) => contains(bound, dir));
  const found = resolvePackageDir(root, name);
  if (!found || !inside(found.real)) return { readTrees: [], metadataTrees: [], treeBounds };
  const closure = packageClosure(found.real, inside);
  return { readTrees: closure.dirs, metadataTrees: [found.foundIn, ...closure.foundIn, ...closure.dirs.map(modulesFolderOf)].filter(inside), treeBounds };
}

/**
 * The node_modules folder that holds the package at `dir` (two levels up for a scoped name). A package manager that
 * links packages to one another (pnpm) puts the links to a package's dependencies there, beside it.
 */
function modulesFolderOf(dir: string): string {
  const parent = dirname(dir);
  return basename(parent).startsWith("@") ? dirname(parent) : parent;
}

function contains(parent: string, child: string): boolean {
  return parent === child || child.startsWith(parent === "/" ? "/" : `${parent}/`);
}

interface ClientRunRequest {
  /**
   * The checkout the child runs in and may read. For a run copy, the real path Harvey recorded when it made the copy,
   * before any child ran there (recordedRunCopy).
   */
  checkout: string;
  /** True only when `checkout` is a copy Harvey made for this run: the child may then write into it. */
  checkoutIsRunCopy: boolean;
  network: ClientNetwork;
  /** Further folders the child may read: the client's installed packages a run copy links to. */
  readTrees?: string[];
  /**
   * GitLab #2449: further folders Harvey made for this one step, which the child may read and write (an install's
   * package store and the folder its manager trace is written to). Each must still be a folder at its own real path
   * (recordedRunCopy), and each is a write root the child may not remove or replace.
   */
  writeTrees?: string[];
  /** Folders whose entries may be named and followed as links, their contents unread (SeatbeltAccess.metadataTrees). */
  metadataTrees?: string[];
  /**
   * The folders every entry of `readTrees` and `metadataTrees` must lie inside (410-S1-1). Those entries are read from
   * the client's own files, so one outside these, and one that is the home folder or holds it, is refused. All three
   * lists hold real paths the caller resolved once, when it checked them.
   */
  treeBounds?: string[];
  /** The operator's environment, for the toolchain folders it names. */
  parent?: Readonly<Record<string, string | undefined>>;
  /** SeatbeltAccess.withoutLocalState: folders whose `.git` contents and package-manager state stay unread. */
  withoutLocalState?: string[];
  /** SeatbeltAccess.withoutEnvFiles: folders whose `.env` files stay unread. */
  withoutEnvFiles?: string[];
  /** SeatbeltAccess.denialMessage (GitLab #2454). */
  denialMessage?: string;
  /**
   * GitLab #2532: the folder of `checkout` that holds what the operator named, when the checkout is a copy of a folder above
   * it; a refusal names a file outside it only by `..` segments, or not at all. Defaults to `checkout`.
   */
  namedFolder?: string;
  /**
   * GitLab #2454 (424-S1-1): a file in `checkout` Harvey wrote, which npm and pnpm start the package script with
   * instead of /bin/sh (`script-shell`), so a control run swaps no file of the client's. Only under the sandbox. Granted
   * as npm_config_script_shell, pnpm_config_script_shell and pnpm_config_shell_emulator=false (424-R2-1).
   */
  scriptShell?: string;
}

interface ClientRun {
  /** The program and arguments to start: `file args` under the sandbox, or as given where the host has none. */
  file: string;
  args: string[];
  /**
   * Environment grants the child needs: HOME and TMPDIR inside the run's folder, the corepack folder it may read, and PATH
   * when a folder on it is named by its real path instead (toolchainPath). With the registry network, HOME holds the
   * engagement's credential file as its .npmrc when the operator names one.
   */
  env: Record<string, string>;
  sandboxed: boolean;
  /** Deletes the run's folder. Call it when the child has exited. */
  cleanup: () => void;
}

const RUN_COPY_MOVED = "the copy of the client's checkout Harvey made for this run is not the folder Harvey recorded when it made it (it is now a link or not a folder, or its path leads somewhere else): a command already run there may have replaced it, so the client's code was not run (GitLab #2506)";

/**
 * A run copy's path, taken as written (GitLab #2506): a real folder at exactly that real path, never resolved again
 * here. A child may write into a run copy and an earlier one could have replaced it with a link, so the path is refused
 * unless it is still the folder its maker recorded. The profile's deny on write roots stops that replacement; this is
 * the second check, for a profile that let one through.
 */
function recordedRunCopy(path: string, moved = RUN_COPY_MOVED): string {
  let entry: ReturnType<typeof lstatSync>;
  try {
    entry = lstatSync(path);
  } catch {
    throw new ClientSandboxRefusal(moved);
  }
  if (!entry.isDirectory() || !linkFreePath(path)) throw new ClientSandboxRefusal(moved);
  return path;
}

const WRITE_TREE_MOVED = "a folder Harvey made for this step of the client's code is not the folder Harvey made (it is gone, a link or not a folder, or its path leads somewhere else), so the client's code was not run (GitLab #2449)";

/**
 * GitLab #2449 (operator ruling 2026-12-02): an install never sees the operator's own ~/.npmrc (its HOME is the run's
 * folder). A private registry's credential comes only from a file the engagement supplies, named by the operator in this
 * variable, and only for a child that has the registry network.
 */
const INSTALL_NPMRC = INSTALL_CREDENTIAL_FILE;
const CREDENTIAL_FIELDS = new Set(["_authToken", "_auth", "username", "_password"]);

/**
 * The text of the engagement's credential file at `path`, written into the run's HOME as its .npmrc, once every line is
 * one of: a comment; `registry=` or `@scope:registry=` an https address on port 443 (the only port the registry network
 * opens); or a credential field (`_authToken`, `_auth`, `username`, `_password`) for an address one of those registry
 * lines names, or a folder above it on the same host, as npm looks credentials up. Anything else (a setting such as
 * `script-shell` or `node-options`, a proxy, a credential for another host, a `${...}` that reads an environment value)
 * refuses the run, and so does a credential value (or its decoded form) shorter than Harvey hides by value (438-S1-2). The
 * reason names the line, never its value. Returns the text and the host of every registry line, and holds the file's
 * credential values for redaction in this process (holdRegistryCredentialFile).
 */
function registryCredential(path: string): { text: string; hosts: Set<string> } {
  const refuse = (why: string): never => {
    throw new ClientSandboxRefusal(`the engagement's registry credential file (${INSTALL_NPMRC}) was not used, so the install was not run: ${why}`);
  };
  let text = "";
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    refuse(`it could not be read (${(error as NodeJS.ErrnoException).code ?? "error"})`);
  }
  const registries: string[] = [];
  const hosts = new Set<string>();
  const credentials: { line: number; scope: string }[] = [];
  const kept: string[] = [];
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (line === "" || line.startsWith(";") || line.startsWith("#")) return;
    const at = `line ${index + 1}`;
    const equals = line.indexOf("=");
    if (equals < 1) refuse(`${at} is not a setting`);
    const key = line.slice(0, equals).trim();
    const value = line.slice(equals + 1).trim();
    if (line.includes("${")) refuse(`${at} reads an environment value`);
    if (key === "registry" || /^@[a-z0-9][\w.-]*:registry$/i.test(key)) {
      let address: URL | undefined;
      try {
        address = new URL(value);
      } catch {
        refuse(`${at} names a registry that is not an address`);
      }
      if (address!.protocol !== "https:" || (address!.port !== "" && address!.port !== String(REGISTRY_PORT)) || address!.username !== "" || address!.password !== "") {
        refuse(`${at} names a registry other than an https address on port ${REGISTRY_PORT} with no credential in it`);
      }
      registries.push(`//${address!.hostname}${address!.pathname.endsWith("/") ? address!.pathname : `${address!.pathname}/`}`);
      hosts.add(address!.hostname);
    } else {
      const colon = key.lastIndexOf(":");
      if (!key.startsWith("//") || colon < 0 || !CREDENTIAL_FIELDS.has(key.slice(colon + 1))) refuse(`${at} is a setting other than a registry or a registry credential`);
      const scope = key.slice(0, colon);
      credentials.push({ line: index + 1, scope: scope.endsWith("/") ? scope : `${scope}/` });
      if (registryCredentialValues(`${key}=${value}`).some((secret) => secret.length < REGISTRY_CREDENTIAL_MIN_LENGTH)) {
        refuse(`${at} holds a credential (or a decoded part of one) shorter than ${REGISTRY_CREDENTIAL_MIN_LENGTH} characters, too short for Harvey to hide by value in what the install prints`);
      }
    }
    kept.push(`${key}=${value}`);
  });
  for (const credential of credentials) {
    if (!registries.some((registry) => registry.startsWith(credential.scope))) refuse(`line ${credential.line} is a credential for an address no registry line in the file names`);
  }
  holdRegistryCredentialFile(path);
  return { text: `${kept.join("\n")}\n`, hosts };
}

// 438-S1-1: the package manager reads the checkout's own configuration as project configuration, above the run HOME's
// .npmrc, so a hostile checkout could send the engagement's authenticated request through its own proxy or switch TLS
// checks off. With a credential in use, a run whose copy sets any of these is refused (keys compared lower-cased, with
// `-` and `_` removed: npm's `https-proxy`, pnpm's and Yarn Berry's `httpsProxy`, `enableStrictSsl`, `caFilePath` ...).
const TRANSPORT_KEYS = new Set(["proxy", "httpproxy", "httpsproxy", "noproxy", "strictssl", "enablestrictssl", "ca", "cafile", "cafilepath", "httpscafilepath", "cert", "key", "certfile", "keyfile", "httpscertfilepath", "httpskeyfilepath", "networksettings", "unsafehttpwhitelist", "replaceregistryhost", "registries", "npmregistries", "npmscopes"]);
// Keys naming a registry address: refused when the address's host is not one the engagement's file names.
const REGISTRY_KEYS = new Set(["registry", "npmregistryserver"]);
const CONFIG_FILES = new Set([".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml"]);
const SKIPPED_FOLDERS = new Set(["node_modules", ".git"]);

/** The host an address names, or undefined. */
function hostOf(value: string): string | undefined {
  try {
    return new URL(value.replace(/^["']|["']$/g, "")).hostname;
  } catch {
    return undefined;
  }
}

/**
 * Why the copy at `root` may not run with the engagement's credential, or undefined: its first package-manager configuration
 * file (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml`, outside node_modules and .git) that sets a transport
 * setting, or a registry on a host the engagement's file does not name. Read as text: each `key=value`, `key: value` or
 * `key value` line at any depth. A line in a shape this reading does not parse is skipped, not refused: the security
 * review of !438 (round 2) measured two that pass this scan: an .npmrc key written JSON-escaped and quoted
 * (`"https-proxy"=...`, which npm reads as https-proxy) and a flow-mapping pnpm-workspace.yaml (`{packages: ["."],
 * httpsProxy: ..., strictSsl: false}`). For those, the control is CREDENTIAL_TRANSPORT_ENV below, which overrides the
 * proxy and certificate settings above project configuration: with it npm and pnpm went straight to the registry, with
 * no connection to the proxy, while the same files without it let the proxy capture the token.
 */
function transportSettingRefusal(root: string, hosts: ReadonlySet<string>, named: string = root): string | undefined {
  // GitLab #2532: a file is named by its path inside `named`, the folder the operator named, or by `..` segments from it
  // when it sits in a folder above it; a file elsewhere in the copy (a sibling workspace) is not named (GitLab #2535).
  const place = (path: string): string => {
    const inside = relative(named, path);
    if (!inside.startsWith("..") && !isAbsolute(inside)) return `the copy's ${inside}`;
    const up = relative(named, dirname(path));
    return up.split("/").every((segment) => segment === "..") ? `the copy's ${join(up, basename(path))}` : "a configuration file in the copy outside the target's folder";
  };
  const pending = [root];
  while (pending.length > 0) {
    const dir = pending.pop()!;
    for (const entry of readEntriesLstatSafe(dir)) {
      if (entry.isDirectory && !entry.isSymbolicLink) {
        if (!SKIPPED_FOLDERS.has(entry.name)) pending.push(entry.path);
        continue;
      }
      if (!CONFIG_FILES.has(entry.name)) continue;
      let text = "";
      try {
        text = readFileSync(entry.path, "utf8");
      } catch (error) {
        return `${place(entry.path)} could not be read (${(error as NodeJS.ErrnoException).code ?? "error"}), so what it sets for the install's network is unknown`;
      }
      for (const raw of text.split(/\r?\n/)) {
        const match = /^\s*-?\s*["']?([@A-Za-z0-9_./:-]+?)["']?\s*(?:=|:\s|:$|\s)\s*(.*)$/.exec(raw);
        if (!match || /^\s*[#;]/.test(raw)) continue;
        const key = match[1]!;
        const setting = key.slice(key.lastIndexOf(":") + 1).toLowerCase().replace(/[-_]/g, "");
        const named = key.toLowerCase().replace(/[-_]/g, "");
        const value = match[2]!.trim();
        const where = `${place(entry.path)} sets ${key}`;
        if (TRANSPORT_KEYS.has(named) || TRANSPORT_KEYS.has(setting)) return `${where}, which decides where the install's requests go or whether their certificates are checked`;
        if (REGISTRY_KEYS.has(named) || (setting === "registry" && key.includes(":"))) {
          const host = hostOf(value);
          if (host === undefined || !hosts.has(host)) return `${where} to a registry the engagement's credential file does not name`;
        }
      }
    }
  }
  return undefined;
}

// 438-S1-1: environment values above project configuration in precedence. MEASURED 2026-12-03 (npm 11.17.0, pnpm 11.18.0,
// a project .npmrc setting proxy and https-proxy to a local listener): npm_config_proxy=null and npm_config_https_proxy=null
// sent npm straight to the registry (0 proxy connections), as did pnpm_config_proxy=null and pnpm_config_https_proxy=null
// for pnpm, while an empty value and npm_config_noproxy=* did not (2 connections). npm_config_strict_ssl=true overrode a
// project strict-ssl=false (measured by the security review of !438); pnpm_config_strict_ssl was not measured on its own.
// Yarn was not measured, so a credential run under Yarn is refused.
const CREDENTIAL_TRANSPORT_ENV: Record<string, string> = {
  npm_config_proxy: "null", npm_config_https_proxy: "null", npm_config_strict_ssl: "true",
  pnpm_config_proxy: "null", pnpm_config_https_proxy: "null", pnpm_config_strict_ssl: "true",
};

/**
 * `file args` as a sandboxed client-code child. The run gets one folder (profile, HOME, TMPDIR), the only place outside
 * a run copy it may write. A checkout that is the operator's home folder, holds it or is the filesystem root would open
 * everything under it, so it is refused, and so is a run copy that is no longer the folder recorded for it
 * (recordedRunCopy). With no sandbox on this host the command comes back unchanged.
 */
export function sandboxedClientRun(sandbox: ClientSandbox, request: ClientRunRequest, file: string, args: readonly string[]): ClientRun {
  if (sandbox.kind === "none") return { file, args: [...args], env: {}, sandboxed: false, cleanup: () => {} };
  if (sandbox.kind === "failed") {
    throw new ClientSandboxRefusal(`the sandbox for the client's code did not start on this Mac (${sandbox.reason}), so the client's code was not run; HARVEY_CLIENT_SANDBOX=unavailable runs it with no sandbox`);
  }
  const checkout = request.checkoutIsRunCopy ? recordedRunCopy(request.checkout) : realOrSelf(request.checkout);
  const home = realOrSelf(homedir());
  if (contains(checkout, home)) throw new ClientSandboxRefusal("the checkout is the home folder or holds it, so no sandbox profile can be built for it");
  // Taken as written, never resolved again here (410-S1-1 race): a caller hands over the real path it checked, and a
  // path that has since become a link opens nothing, because the profile matches the real path of what is read.
  const extraReads = request.readTrees ?? [];
  const extraMetadata = request.metadataTrees ?? [];
  const bounds = request.treeBounds ?? [];
  for (const tree of [...extraReads, ...extraMetadata]) {
    if (contains(tree, home) || !bounds.some((bound) => contains(bound, tree))) {
      throw new ClientSandboxRefusal("a folder the client's files lead to is outside the folders Harvey opens to the client's code, so the client's code was not run");
    }
  }
  const extraWrites = (request.writeTrees ?? []).map((tree) => recordedRunCopy(tree, WRITE_TREE_MOVED));
  if (extraWrites.some((tree) => contains(tree, home))) throw new ClientSandboxRefusal("a folder Harvey opens for writing is the home folder or holds it, so no sandbox profile can be built for it");
  const parent = request.parent ?? process.env;
  const runDir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-client-run-")));
  const runHome = join(runDir, "home");
  let holdsCredential = false;
  // 410-R1-5: a process the child left behind can still be writing here. The folder is the operator's temporary space
  // and holds nothing Harvey reads back, so a removal that keeps failing is logged, never thrown into the caller.
  // GitLab #4362: the removal gives up at a deadline, so the credential Harvey wrote goes first, by itself, and then the
  // home folder, where a package manager can have copied it.
  const removeRun = (): string | undefined => {
    const credential = join(runHome, ".npmrc");
    try {
      // Only through a home that is still the folder Harvey made, so another folder's .npmrc is never the one removed.
      if (linkFreePath(runHome) && lstatSync(runHome).isDirectory()) unlinkSync(credential);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "error";
      if (code !== "ENOENT") console.error(`⚠ the registry credential file of a client-code run was not removed (${code}): ${credential}`);
    }
    try {
      removeWithin(runHome);
    } catch {
      // The run folder's removal below tries it again and reports what is left.
    }
    try {
      removeWithin(runDir);
      return undefined;
    } catch (error) {
      return (error as NodeJS.ErrnoException).code ?? "error";
    }
  };
  const left = (): string => `${runDir}${holdsCredential ? "; it may still hold a copy of the registry credential" : ""}`;
  const cleanup = (): void => {
    const why = removeRun();
    if (why === undefined) return;
    console.error(`⚠ a client-code run's folder was not removed yet (${why}): a process it started is still writing there: ${left()}`);
    // One later try, which does not keep Harvey's process alive: such a writer usually ends with its suite.
    setTimeout(() => {
      const still = removeRun();
      if (still !== undefined) console.error(`⚠ a client-code run's folder was not removed (${still}); delete it once nothing is writing there: ${left()}`);
    }, 10_000).unref();
  };
  try {
    const tmp = join(runDir, "tmp");
    mkdirSync(runHome);
    mkdirSync(tmp);
    const toolchain = toolchainReadTrees(parent);
    const profilePath = join(runDir, "client.sb");
    writeFileSync(profilePath, seatbeltProfile({
      readTrees: [checkout, runDir, ...toolchain, ...extraReads, ...extraWrites],
      readFiles: [...sandbox.nodeFiles, DEVELOPER_LINK],
      writeTrees: [runHome, tmp, ...(request.checkoutIsRunCopy ? [checkout] : []), ...extraWrites],
      writeFiles: [],
      metadataTrees: extraMetadata,
      ...(request.withoutLocalState === undefined ? {} : { withoutLocalState: request.withoutLocalState }),
      ...(request.withoutEnvFiles === undefined ? {} : { withoutEnvFiles: request.withoutEnvFiles }),
      links: toolchainPathLinks(parent.PATH, toolchain),
      network: request.network,
      ...(request.denialMessage === undefined ? {} : { denialMessage: request.denialMessage }),
    }));
    const credentialPath = request.network === "registry" ? parent[INSTALL_NPMRC] : undefined;
    let transport: Record<string, string> = {};
    if (credentialPath !== undefined && credentialPath !== "") {
      const credential = registryCredential(credentialPath);
      const unsafe = /^yarn/.test(basename(file))
        ? "Yarn reads its proxy and certificate settings from the checkout, and Harvey has not measured that it can override them, so the credential is not handed to a Yarn install"
        : transportSettingRefusal(checkout, credential.hosts, request.namedFolder);
      if (unsafe !== undefined) {
        throw new ClientSandboxRefusal(`the engagement's registry credential file (${INSTALL_NPMRC}) was not used, so the install was not run: ${unsafe}`);
      }
      holdsCredential = true;
      writeFileSync(join(runHome, ".npmrc"), credential.text, { mode: 0o600 });
      transport = CREDENTIAL_TRANSPORT_ENV;
    }
    const corepack = toolchain.find((path) => path.endsWith(join("node", "corepack")));
    // A program the caller looked up on the operator's PATH is started from the folder the child's PATH names.
    const programFolder = isAbsolute(file) ? toolchainFolder(dirname(file), toolchain) : undefined;
    const command = seatbeltCommand(profilePath, programFolder === undefined ? file : join(programFolder, basename(file)), args);
    const path = toolchainPath(parent.PATH ?? "", toolchain);
    // 424-R2-1: pnpm's shell emulator ignores script-shell (a client's pnpm-workspace.yaml can turn it on), so it is off.
    const shell: Record<string, string> = request.scriptShell === undefined ? {} : { npm_config_script_shell: request.scriptShell, pnpm_config_script_shell: request.scriptShell, pnpm_config_shell_emulator: "false" };
    return { ...command, env: { HOME: runHome, TMPDIR: tmp, OPENSSL_CONF, ...(path === (parent.PATH ?? "") ? {} : { PATH: path }), ...(corepack ? { COREPACK_HOME: corepack } : {}), ...shell, ...transport }, sandboxed: true, cleanup };
  } catch (error) {
    cleanup();
    throw error;
  }
}

const detected = new Map<string, ClientSandbox>();

/**
 * This host's sandbox for client-code children, probed once per process. HARVEY_CLIENT_SANDBOX=unavailable is the
 * operator's lever to run them without it (a suite that needs a host or a folder the profile does not open); it can
 * only take the sandbox away, and every caller prints that the child ran without one.
 */
export function clientSandbox(): ClientSandbox {
  const override = process.env.HARVEY_CLIENT_SANDBOX ?? "";
  let sandbox = detected.get(override);
  if (!sandbox) {
    sandbox = detectClientSandbox({ override });
    detected.set(override, sandbox);
  }
  return sandbox;
}

const noticed = new Set<string>();

/** Says on the operator's log, once per process and reason, that `what` runs the client's code with no sandbox. */
export function noteUnsandboxed(sandbox: ClientSandbox, what: string): void {
  if (sandbox.kind !== "none" || noticed.has(`${what}\0${sandbox.reason}`)) return;
  noticed.add(`${what}\0${sandbox.reason}`);
  console.error(`⚠ ${what} runs the client's code without a sandbox (${sandbox.reason}): it can read and write the operator's files and use the network (GitLab #2383, #2368)`);
}

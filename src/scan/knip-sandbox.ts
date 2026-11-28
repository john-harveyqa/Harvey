// GitLab #2349 / #2352: knip evaluates client files as code. An executable knip configuration (`knip.ts`) is run on
// purpose, and knip's plugins import the client's other configuration files (`vitest.config.*`, `vite.config.*`,
// `next.config.*`, ...). MEASURED on main 094c95cd6: a planted `vitest.config.js` ran during quality-scan with the
// operator's whole environment (a fake engagement credential was visible to it), and a committed link from the target to
// a sibling folder made knip run the sibling's `vite.config.ts`, with no knip setting, through a package-manager
// workspace member, and through a wildcard setting.
//
// Operator decision on #2349 (2026-11-28): sandbox knip. So every knip child:
//   - gets an environment built here, never the parent's: no HARVEY_* or engagement variable reaches it;
//   - runs under a sandbox where this host has one (macOS Seatbelt, `sandbox-exec`): no network, no process may write
//     outside a folder Harvey creates and deletes for that one run, and reads are limited to the client's checkout, the
//     node modules above it, Harvey's own toolchain and the operating system;
//   - never starts while a link inside the folder it runs in leads outside the audit boundary (outwardKnipLinks).
// On a host with no sandbox the client's configuration is not run at all: quality-scan falls back to the reduced
// tier (plugins off, Harvey's own static configuration), unless the operator declared the checkout trusted.
import { spawnSync } from "node:child_process";
import { lstatSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { readEntriesLstatSafe } from "../fs-walk.js";

const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
const PASSED_VARIABLES = ["LANG", "LC_ALL", "LC_CTYPE"] as const;

/** Whether this host can sandbox the knip child, measured, and why not when it has no sandbox. */
type KnipSandbox = { kind: "seatbelt" } | { kind: "none"; reason: string };

/**
 * Seatbelt is applied when `sandbox-exec` is present and applies a profile here (it refuses inside another sandbox).
 * HARVEY_KNIP_SANDBOX=unavailable treats the host as having none; it can only take the sandbox away, which without
 * --trusted-checkout means the client's configuration is not run.
 */
export function detectKnipSandbox(platform: NodeJS.Platform = process.platform, override: string | undefined = process.env.HARVEY_KNIP_SANDBOX): KnipSandbox {
  if (override === "unavailable") return { kind: "none", reason: "the operator turned the sandbox off for this run" };
  if (platform !== "darwin") return { kind: "none", reason: `this host (${platform}) has no sandbox Harvey can apply` };
  const probe = spawnSync(SANDBOX_EXEC, ["-p", "(version 1)(allow default)", "/usr/bin/true"], { stdio: "ignore", env: {}, timeout: 10_000 });
  if (probe.error) return { kind: "none", reason: `sandbox-exec did not start (${(probe.error as NodeJS.ErrnoException).code ?? "error"})` };
  if (probe.status !== 0) return { kind: "none", reason: `sandbox-exec could not apply a profile (exit ${probe.status ?? probe.signal})` };
  return { kind: "seatbelt" };
}

/**
 * The whole environment a knip child gets: PATH (the running Node's folder first, so knip's shim starts the same Node,
 * then the system folders its shim needs), HOME and TMPDIR inside the run's own folder, and the locale.
 */
export function knipChildEnv(home: string, tmp: string, source: NodeJS.ProcessEnv = process.env, execPath: string = process.execPath): Record<string, string> {
  const env: Record<string, string> = { PATH: [dirname(execPath), "/usr/bin", "/bin"].join(":"), HOME: home, TMPDIR: tmp };
  for (const name of PASSED_VARIABLES) {
    const value = source[name];
    if (value) env[name] = value;
  }
  return env;
}

/** A Seatbelt string literal. A profile has no spelling for a control character, so a path holding one is refused. */
function sbString(path: string): string {
  if ([...path].some((char) => char.charCodeAt(0) < 0x20 || char.charCodeAt(0) === 0x7f)) throw new Error("a path holds a control character, so no sandbox profile can name it");
  return `"${path.replaceAll("\\", "\\\\").replaceAll("\"", "\\\"")}"`;
}

interface SeatbeltAccess {
  /** Folders whose whole contents may be read. */
  readTrees: string[];
  /** Single files (or folders, for their own listing) that may be read. */
  readFiles: string[];
  /** Folders whose contents may be written. */
  writeTrees: string[];
  /** Single files that may be written. */
  writeFiles: string[];
}

// The operating system folders a Node process and knip's `/bin/sh` shim read. Nothing under a user's home is here.
const SYSTEM_READ_TREES = ["/usr", "/bin", "/System", "/Library/Apple", "/private/etc", "/private/var/db/timezone", "/dev"];

/** A deny-by-default Seatbelt profile: no network, no inter-process lookup, and only the named reads and writes. */
export function seatbeltProfile(access: SeatbeltAccess): string {
  const list = (kind: "subpath" | "literal", paths: string[]): string => [...new Set(paths)].map((path) => `(${kind} ${sbString(path)})`).join(" ");
  return [
    "(version 1)",
    "(deny default)",
    "(allow process-fork)",
    "(allow process-exec)",
    "(allow signal (target same-sandbox))",
    "(allow sysctl-read)",
    "(allow file-read-metadata)",
    `(allow file-read* (literal "/") ${list("subpath", [...SYSTEM_READ_TREES, ...access.readTrees])} ${list("literal", access.readFiles)})`,
    `(allow file-write* (literal "/dev/null") ${list("subpath", access.writeTrees)} ${list("literal", access.writeFiles)})`,
    "(allow file-ioctl (literal \"/dev/null\"))",
    "",
  ].join("\n");
}

function realOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

const ANCESTOR_FILES = ["package.json", "tsconfig.json", "jsconfig.json", ".gitignore", ".git/info/exclude"];

/**
 * What the client side of a knip run may read: the repository holding `runDir` (the nearest folder above it with a
 * `.git`, never a user's home or the filesystem root, which would open everything under them), else `runDir` itself;
 * and above that, each ancestor's node_modules and the few files Node and knip read on the way up (package.json,
 * tsconfig.json, jsconfig.json, .gitignore). `home` is the operator's home folder.
 */
export function clientReadAccess(runDir: string, home: string): { readTrees: string[]; readFiles: string[] } {
  const real = realOrSelf(runDir);
  const realHome = realOrSelf(home);
  let root = real;
  for (let candidate = real; ; candidate = dirname(candidate)) {
    if (candidate === "/" || candidate === realHome || realHome.startsWith(`${candidate}/`)) break;
    if (hasGit(candidate)) {
      root = candidate;
      break;
    }
    if (dirname(candidate) === candidate) break;
  }
  const readTrees = [root];
  const readFiles: string[] = [];
  for (let ancestor = dirname(root); ; ancestor = dirname(ancestor)) {
    readTrees.push(join(ancestor, "node_modules"));
    readFiles.push(...ANCESTOR_FILES.map((name) => join(ancestor, name)));
    if (dirname(ancestor) === ancestor) break;
  }
  return { readTrees, readFiles };
}

/** A `.git` folder or worktree file; a folder the process may not search answers no. */
function hasGit(dir: string): boolean {
  try {
    return lstatSync(join(dir, ".git"), { throwIfNoEntry: false }) !== undefined;
  } catch {
    return false;
  }
}

function readEntriesLstatSafeOrEmpty(dir: string): ReturnType<typeof readEntriesLstatSafe> {
  try {
    return readEntriesLstatSafe(dir);
  } catch {
    return [];
  }
}

/**
 * What Harvey's side of a knip run may read: its installed node_modules (and their real location, which may be another
 * checkout's), its `src` (an executable client configuration is wrapped by Harvey's settings check), its package.json
 * and tsconfig.json, and the running Node's install. Not the rest of Harvey's folder: a client's code could read a file
 * there and print it into knip's error output, which reaches the report.
 */
export function harveyReadAccess(harveyRoot: string, execPath: string = process.execPath): { readTrees: string[]; readFiles: string[] } {
  const modules = join(harveyRoot, "node_modules");
  return {
    readTrees: [modules, realOrSelf(modules), realOrSelf(join(harveyRoot, "src")), dirname(dirname(realOrSelf(execPath)))],
    readFiles: [realOrSelf(join(harveyRoot, "package.json")), realOrSelf(join(harveyRoot, "tsconfig.json"))],
  };
}

/** The argv that runs `command` under the profile at `profilePath`. */
export function seatbeltCommand(profilePath: string, command: string, args: readonly string[]): { file: string; args: string[] } {
  return { file: SANDBOX_EXEC, args: ["-f", profilePath, command, ...args] };
}

function outside(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

/**
 * Every symbolic link under `root` whose real path leaves `boundary`, as paths relative to `root`, sorted. knip
 * follows such a link: a plugin's default configuration candidate, a package-manager workspace member or any glob
 * segment can pass through it and run a file outside the audit target (#2352). node_modules and .git are not walked:
 * knip's own globs ignore both, and node_modules holds the dependency installation, not committed content. A link
 * that resolves to nothing is not followed by anything and is not reported. When `root` itself resolves outside
 * `boundary` (a package-manager workspace member that is a link), the answer is [""]: the folder knip would run in.
 */
export function outwardKnipLinks(root: string, boundary: string): string[] {
  const realBoundary = realOrSelf(boundary);
  if (outside(realBoundary, realOrSelf(root))) return [""];
  const found: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafeOrEmpty(dir)) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      if (entry.isSymbolicLink) {
        let real: string;
        try {
          real = realpathSync(entry.path);
        } catch {
          continue;
        }
        if (outside(realBoundary, real)) found.push(relative(root, entry.path));
      } else if (entry.isDirectory) walk(entry.path);
    }
  };
  walk(root);
  return found.sort();
}

const QUOTED_PLACE_LIMIT = 120;

/**
 * The client-visible sentence refusing a knip run over `places`: the links outwardKnipLinks found, each as a path
 * relative to the audit target, or undefined for a link above the target, which is not the client's to read and is
 * never named. Where a link leads is never named either.
 */
export function outwardLinkRefusal(places: ReadonlyArray<string | undefined>): string {
  const first = places[0];
  const place = first !== undefined && first !== "" && first.length <= QUOTED_PLACE_LIMIT ? `a link at ${JSON.stringify(first)}` : "a link";
  const others = places.length > 1 ? ` (and ${places.length - 1} other link(s) like it)` : "";
  return `the project holds ${place}${others} that leads outside the project, which the dead-code engine would follow and could run a file through, so the dead-code pass was not run; remove the link, or audit the folder it leads to as its own target`;
}

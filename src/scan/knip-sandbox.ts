// GitLab #2349 / #2352: knip evaluates client files as code. An executable knip configuration (`knip.ts`) is run on
// purpose, and knip's plugins import the client's other configuration files (`vitest.config.*`, `vite.config.*`,
// `next.config.*`, ...). MEASURED on main 094c95cd6: a planted `vitest.config.js` ran during quality-scan with the
// operator's whole environment (a fake engagement credential was visible to it), and a committed link from the target to
// a sibling folder made knip run the sibling's `vite.config.ts`, with no knip setting, through a package-manager
// workspace member, and through a wildcard setting.
//
// Operator decision on #2349 (2026-11-28): sandbox knip. So every knip child:
//   - gets an environment built here, never the parent's: no HARVEY_* or engagement variable reaches it;
//   - runs under a sandbox where this host has one (macOS Seatbelt, `sandbox-exec`): no network, no write outside a
//     folder Harvey creates and deletes for that one run, and file reads limited to the client checkout the operator
//     gave (the audit target when none was given), the node_modules and a few manifest files above it, the Node binary
//     and the libraries it loads, knip's own package closure, the two Harvey source files an executable configuration's
//     wrapper imports, and named system folders;
//   - never starts while a link knip could follow leads outside that checkout (outwardKnipLinks).
// What the sandbox stops: network access, writes outside the per-run folder, and file reads outside the folders listed
// above; and the child gets no credentials. What it does NOT stop (MEASURED in !373's reviews; GitLab #2371): the
// client's configuration can list processes and read their command lines and any file's metadata, and it can write
// knip's report itself, so text it learned at run time can appear in the names of M5 findings. That residual is
// narrower than before this change, when the same configuration code ran with the operator's whole environment and
// filesystem. Separately, knip's stderr and failure text are not copied into M5-98 or M5-00 rows: Harvey picks one of its
// own sentences by the kind of failure (knipFailureKind) and keeps the raw text in the operator's log.
// Operator ruling 2026-11-29 on GitLab #2371 and #2351 (redact and disclose; process isolation stays on GitLab #2383):
// quality-scan redacts every credential it holds from knip's report and from the text it keeps in the operator's log,
// before any cut, and run-audit redacts the credentials it was given from the M5 rows; and M5-SCOPE-00 tells the client
// that knip ran the project's configuration code and followed its TypeScript configuration and imports outside the
// audited folder, naming each such setting or import found there (outwardKnipReferences).
// On a host with no sandbox the client's configuration is not run at all: quality-scan falls back to the reduced
// tier (plugins off, Harvey's own static configuration), unless the operator declared the checkout trusted.
import { spawnSync } from "node:child_process";
import { closeSync, constants, existsSync, fstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, normalize, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { isDirectorySafe, readEntriesLstatSafe, readFileInside } from "../fs-walk.js";

const SANDBOX_EXEC = "/usr/bin/sandbox-exec";
const PASSED_VARIABLES = ["LANG", "LC_ALL", "LC_CTYPE"] as const;
// A Node linked against a shared OpenSSL (Homebrew's) reads its configuration file at start, outside every folder the
// profile opens (MEASURED: "OpenSSL configuration error ... fopen(/opt/homebrew/etc/openssl@3/openssl.cnf)"). knip makes
// no TLS connection, so the child reads an empty configuration instead.
const OPENSSL_CONF = "/dev/null";

/** Whether this host can sandbox the knip child, measured, and why not when it has no sandbox. */
type KnipSandbox = { kind: "seatbelt"; nodeFiles: string[] } | { kind: "none"; reason: string };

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
 * HARVEY_KNIP_SANDBOX=unavailable treats the host as having none; it can only take the sandbox away, which without
 * --trusted-checkout means the client's configuration is not run. A reason reaches the client, so it names no path.
 */
export function detectKnipSandbox(options: { platform?: NodeJS.Platform; override?: string; execPath?: string } = {}): KnipSandbox {
  const platform = options.platform ?? process.platform;
  const override = "override" in options ? options.override : process.env.HARVEY_KNIP_SANDBOX;
  const execPath = options.execPath ?? process.execPath;
  if (override === "unavailable") return { kind: "none", reason: "the operator turned the sandbox off for this run" };
  if (platform !== "darwin") return { kind: "none", reason: `this host (${platform}) has no sandbox Harvey can apply` };
  const nodeFiles = nodeImageFiles(execPath);
  const profile = seatbeltProfile({ readTrees: [], readFiles: nodeFiles, writeTrees: [], writeFiles: [] });
  const probe = spawnSync(SANDBOX_EXEC, ["-p", profile, execPath, "-e", "0"], { stdio: "ignore", env: { OPENSSL_CONF }, timeout: 20_000 });
  if (probe.error) return { kind: "none", reason: `sandbox-exec did not start (${(probe.error as NodeJS.ErrnoException).code ?? "error"})` };
  if (probe.status !== 0) return { kind: "none", reason: `the Node runtime did not start inside the sandbox (exit ${probe.status ?? probe.signal})` };
  return { kind: "seatbelt", nodeFiles };
}

/**
 * The whole environment a knip child gets: PATH (the running Node's folder first, so knip's unsandboxed shim starts the
 * same Node, then the system folders), HOME and TMPDIR inside the run's own folder, and the locale.
 */
export function knipChildEnv(home: string, tmp: string, source: NodeJS.ProcessEnv = process.env, execPath: string = process.execPath): Record<string, string> {
  const env: Record<string, string> = { PATH: [dirname(execPath), "/usr/bin", "/bin"].join(":"), HOME: home, TMPDIR: tmp, OPENSSL_CONF };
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
  /** Single files that may be read. */
  readFiles: string[];
  /** Folders whose contents may be written. */
  writeTrees: string[];
  /** Single files that may be written. */
  writeFiles: string[];
}

// The operating system folders Node reads, by name (373-S1-1): not /usr/local, which holds an Intel Homebrew or the
// official installer's prefix with its npmrc, and not the whole of /dev, which holds the operator's terminals.
const SYSTEM_READ_TREES = ["/usr/lib", "/usr/share", "/usr/bin", "/bin", "/System", "/Library/Apple", "/private/etc", "/private/var/db/timezone", "/dev/fd"];
const DEVICE_FILES = ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"];

/**
 * A deny-by-default Seatbelt profile: no network, no mach lookup, and only the named reads and writes. It does not stop
 * reading another same-user process's command line or a file's metadata (GitLab #2371).
 */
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
    `(allow file-read* (literal "/") ${list("subpath", [...SYSTEM_READ_TREES, ...access.readTrees])} ${list("literal", [...DEVICE_FILES, ...access.readFiles])})`,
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

function contains(parent: string, child: string): boolean {
  return parent === child || child.startsWith(parent === "/" ? "/" : `${parent}/`);
}

/**
 * What the client side of a knip run may read: the audit boundary itself (the target, or the graph root knip runs from
 * when that root owns the target), never a repository found by searching for `.git` (373-S1-1, 373-R1-3); and above it,
 * each ancestor's node_modules and the few files Node and knip read on the way up. A boundary that is the filesystem
 * root, the operator's home folder or above it would open everything under it, so it is refused.
 */
export function clientReadAccess(boundary: string, home: string): { readTrees: string[]; readFiles: string[] } {
  const root = realOrSelf(boundary);
  if (contains(root, realOrSelf(home))) throw new Error("the audit target is the home folder or holds it, so no sandbox profile can be built for it");
  const readTrees = [root];
  const readFiles: string[] = [];
  for (let ancestor = dirname(root); ; ancestor = dirname(ancestor)) {
    readTrees.push(join(ancestor, "node_modules"));
    readFiles.push(...ANCESTOR_FILES.map((name) => join(ancestor, name)));
    if (dirname(ancestor) === ancestor) break;
  }
  return { readTrees, readFiles };
}

/** A package folder Node would resolve `name` to from `from`: each ancestor's node_modules, skipping node_modules itself. */
function resolvePackageDir(from: string, name: string): string | undefined {
  for (let dir = from; ; dir = dirname(dir)) {
    if (basename(dir) !== "node_modules") {
      const candidate = join(dir, "node_modules", name);
      if (existsSync(join(candidate, "package.json"))) return realOrSelf(candidate);
    }
    if (dirname(dir) === dir) return undefined;
  }
}

/** The real folders of `start` and every package it depends on, peer and optional ones included, recursively. */
function packageClosure(start: string): string[] {
  const seen = new Set<string>();
  const queue = [realOrSelf(start)];
  while (queue.length > 0) {
    const dir = queue.pop()!;
    if (seen.has(dir)) continue;
    seen.add(dir);
    let manifest: Record<string, Record<string, string> | undefined>;
    try {
      manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as typeof manifest;
    } catch {
      continue;
    }
    for (const name of Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies, ...manifest.peerDependencies })) {
      const found = resolvePackageDir(dir, name);
      if (found) queue.push(found);
    }
  }
  return [...seen].sort();
}

/** `file` and the Harvey source files it imports by a relative path, recursively. */
function relativeImportClosure(file: string): string[] {
  const seen = new Set<string>();
  const queue = [realOrSelf(file)];
  while (queue.length > 0) {
    const current = queue.pop()!;
    if (seen.has(current)) continue;
    seen.add(current);
    let source = "";
    try {
      source = readFileSync(current, "utf8");
    } catch {
      continue;
    }
    for (const match of source.matchAll(/\bfrom\s+"(\.{1,2}\/[^"]+)\.js"/g)) queue.push(realOrSelf(join(dirname(current), `${match[1]}.ts`)));
  }
  return [...seen].sort();
}

/**
 * What Harvey's side of a sandboxed knip run may read (373-S1-1): knip's own package and its dependency closure (never
 * Harvey's whole node_modules, whose .cache holds other projects' transpiled configurations), the settings module an
 * executable configuration's wrapper imports with its own relative imports, and Harvey's package.json and tsconfig.json.
 */
export function harveyReadAccess(harveyRoot: string, settingsModule: string): { readTrees: string[]; readFiles: string[] } {
  return {
    readTrees: packageClosure(join(harveyRoot, "node_modules", "knip")),
    readFiles: [...relativeImportClosure(settingsModule), realOrSelf(join(harveyRoot, "package.json")), realOrSelf(join(harveyRoot, "tsconfig.json"))],
  };
}

/** knip's entry script, started by Node directly inside the sandbox (its shell shim would need /bin/sh, sed and PATH). */
export function knipEntryScript(harveyRoot: string): string {
  return join(realOrSelf(join(harveyRoot, "node_modules", "knip")), "bin", "knip.js");
}

/** The argv that runs `command` under the profile at `profilePath`. */
export function seatbeltCommand(profilePath: string, command: string, args: readonly string[]): { file: string; args: string[] } {
  return { file: SANDBOX_EXEC, args: ["-f", profilePath, command, ...args] };
}

const VERDICT_LIMIT = 64 * 1024;

/**
 * The text of the verdict file the knip child wrote, or undefined (373-S1-3). The child may replace it, so it is opened
 * without following a link and without blocking, and read only when it is a regular file of at most 64 KiB.
 */
export function readChildFile(path: string): string | undefined {
  let descriptor: number;
  try {
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile() || stat.size > VERDICT_LIMIT) return undefined;
    return readFileSync(descriptor, "utf8");
  } finally {
    closeSync(descriptor);
  }
}

function outside(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

// A file knip, its plugins or jiti could load or parse: script and data extensions, and extensionless "rc" files such
// as .babelrc. A link to anything else (a virtualenv's bin/python) is never opened by knip (373-R1-1).
const LOADABLE_FILE = /(?:\.(?:[cm]?[jt]sx?|json5?|jsonc|ya?ml|toml|vue|svelte|astro|mdx)|^\.[^./]+rc)$/i;

function readEntriesLstatSafeOrEmpty(dir: string): ReturnType<typeof readEntriesLstatSafe> {
  try {
    return readEntriesLstatSafe(dir);
  } catch {
    return [];
  }
}

/**
 * Every symbolic link under `root` that knip could follow and whose real path leaves `boundary`, as paths relative to
 * `root`, sorted. A plugin's default configuration candidate, a package-manager workspace member or any glob segment can
 * pass through such a link and run a file outside the audit target (#2352). Not counted (373-R1-1): node_modules and
 * .git, which knip's globs ignore; a path `ignored` answers true for (knip's own .gitignore handling, when the
 * configuration leaves it on); a file link knip would never load; and a link that resolves to nothing. When `root`
 * itself resolves outside `boundary` (a package-manager workspace member that is a link), the answer is [""].
 */
export function outwardKnipLinks(root: string, boundary: string, ignored: (path: string) => boolean = () => false): string[] {
  const realBoundary = realOrSelf(boundary);
  if (outside(realBoundary, realOrSelf(root))) return [""];
  const found: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafeOrEmpty(dir)) {
      if (entry.name === "node_modules" || entry.name === ".git" || ignored(entry.path)) continue;
      if (entry.isSymbolicLink) {
        let real: string;
        try {
          real = realpathSync(entry.path);
        } catch {
          continue;
        }
        if (!isDirectorySafe(real) && !LOADABLE_FILE.test(entry.name)) continue;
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

/** A file inside the audit target whose TypeScript configuration or imports name a file outside it (GitLab #2351). */
interface OutwardKnipReference {
  /** The setting (`extends`, `compilerOptions.paths`, `references`, ...), `import`, or `absolute import`. */
  kind: string;
  /** The file holding it, relative to the target. Where it points is never kept. */
  place: string;
}

/** What outwardKnipReferences found, and how many files it meant to read and did not (!396 security review). */
interface OutwardKnipScan {
  references: OutwardKnipReference[];
  /** Source files larger than SOURCE_READ_LIMIT, and files that failed to read or (a tsconfig) to parse. */
  unread: number;
  /** Root-written imports (each file's distinct `/...` specifiers) not checked because the budget ran out (396-R4-1). */
  unchecked: number;
}

const TS_CONFIG_FILE = /^[jt]sconfig(?:\.[^/]*)?\.json$/;
const SOURCE_FILE = /\.[cm]?[jt]sx?$/;
const SOURCE_READ_LIMIT = 1024 * 1024;
const GLOB_START = /[*?[{]/;
const PATH_SPECIFIER = /^(?:\.{1,2}(?:\/|$)|\/)/;
const RELATIVE_SPECIFIER = /^\.{1,2}(?:\/|$)/;
// The served-import check's one budget, in (folder, specifier) pairs asked (396-R2-1); the number is argued in the
// commit that set it.
const ROOT_IMPORT_BUDGET = 200_000;

/**
 * GitLab #2351: like the TypeScript compiler, knip follows a project's tsconfig.json or jsconfig.json (`extends`,
 * `compilerOptions.baseUrl`, `paths`, `rootDirs`, `typeRoots`, `references`, `files`, `include`) and its relative or
 * absolute imports wherever they point, with no knip setting involved, so it can read files outside the audit target.
 * Every file under `target` that does so, read before knip starts, so nothing knip's child does changes the answer; sorted.
 * Not walked: node_modules, .git, links (a link out is refused on its own, outwardKnipLinks) and paths `excluded`
 * answers true for (the product inventory's exclusions). A package named by a bare specifier resolves into a
 * node_modules folder and is not counted: those are read above the target by design (clientReadAccess).
 * 396-R1-3: an import written from `/` is a bundler's web-root path as often as a disk path (create-vite's
 * `import viteLogo from '/vite.svg'` is the project's own public/vite.svg). It is left out when a `public/` folder or a
 * folder holding the importing file, inside the target, has it, and is otherwise an `absolute import`, which the
 * sentence says may lead outside: the operator's disk is not asked whether it does.
 */
export function outwardKnipReferences(
  target: string,
  excluded: (relPath: string) => boolean = () => false,
  pathExists: (path: string) => boolean = existsSync,
  budget: number = ROOT_IMPORT_BUDGET,
): OutwardKnipScan {
  const root = resolve(target);
  const leaves = (from: string, value: unknown): boolean => {
    if (typeof value !== "string" || value === "") return false;
    const at = value.search(GLOB_START);
    return outside(root, resolve(from, at < 0 ? value : value.slice(0, at)));
  };
  const found: OutwardKnipReference[] = [];
  let unread = 0;
  const configReferences = (file: string, place: string): void => {
    let parsed: { config?: unknown; error?: unknown };
    try {
      parsed = ts.parseConfigFileTextToJson(file, readFileInside(root, file));
    } catch {
      unread += 1;
      return;
    }
    const config = parsed.config;
    if (parsed.error !== undefined || !isRecord(config)) {
      unread += 1;
      return;
    }
    const dir = dirname(file);
    const options = isRecord(config.compilerOptions) ? config.compilerOptions : {};
    const base = typeof options.baseUrl === "string" ? resolve(dir, options.baseUrl) : dir;
    const listed = (value: unknown): unknown[] => Array.isArray(value) ? value : [value];
    const kinds: Array<[string, boolean]> = [
      ["extends", listed(config.extends).some((value) => typeof value === "string" && PATH_SPECIFIER.test(value) && leaves(dir, value))],
      ["compilerOptions.baseUrl", leaves(dir, options.baseUrl)],
      ["compilerOptions.paths", isRecord(options.paths) && Object.values(options.paths).some((targets) => listed(targets).some((value) => leaves(base, value)))],
      ["compilerOptions.rootDirs", listed(options.rootDirs).some((value) => leaves(dir, value))],
      ["compilerOptions.typeRoots", listed(options.typeRoots).some((value) => leaves(dir, value))],
      ["references", listed(config.references).some((reference) => isRecord(reference) && leaves(dir, reference.path))],
      ["files", listed(config.files).some((value) => leaves(dir, value))],
      ["include", listed(config.include).some((value) => leaves(dir, value))],
    ];
    for (const [kind, hit] of kinds) if (hit) found.push({ kind, place });
  };
  // A `/` import a bundler serves from inside the target: from a public/ folder, or from the folder itself, at or above
  // the importing file and inside the target. Only paths inside the target are asked about. Each (folder, specifier) is
  // asked once per scan (396-R2-1): a client's source can repeat one import in many files many folders deep. The
  // specifier is normalised as a relative path, which keeps a leading `..` and so gives the same candidates through
  // join, so `/x1/../a` and `/a` share an entry. Every (folder, specifier) asked costs one unit of `budget`, the
  // one limit on this check (at most two disk checks and one cache entry per unit), whatever the shape of the folders,
  // files and specifiers; past it an import is not checked (undefined) and is counted in `unchecked`, never reported as
  // checked (396-R4-1).
  const served = new Map<string, boolean>();
  let units = 0;
  const servedFrom = (dir: string, specifier: string): boolean | undefined => {
    if (outside(root, dir)) return false;
    const key = `${dir}\0${specifier}`;
    const known = served.get(key);
    if (known !== undefined) return known;
    if (units >= budget) return undefined;
    units += 1;
    const answer = [join(dir, "public", specifier), join(dir, specifier)].some((candidate) => !outside(root, candidate) && pathExists(candidate))
      || (dir === root ? false : servedFrom(dirname(dir), specifier));
    if (answer !== undefined) served.set(key, answer);
    return answer;
  };
  let unchecked = 0;
  const importReferences = (file: string, place: string): void => {
    let text: string;
    try {
      text = readFileInside(root, file);
    } catch {
      unread += 1;
      return;
    }
    const { importedFiles, referencedFiles } = ts.preProcessFile(text, true, true);
    const specifiers = [...new Set([...importedFiles, ...referencedFiles].map(({ fileName }) => fileName))];
    if (specifiers.some((name) => RELATIVE_SPECIFIER.test(name) && outside(root, resolve(dirname(file), name)))) {
      found.push({ kind: "import", place });
      return;
    }
    let notServed = false;
    for (const name of specifiers) {
      if (!name.startsWith("/")) continue;
      const answer = servedFrom(dirname(file), normalize(name.slice(1)));
      if (answer === undefined) unchecked += 1;
      else if (!answer) notServed = true;
    }
    if (notServed) found.push({ kind: "absolute import", place });
  };
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafeOrEmpty(dir)) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.isSymbolicLink) continue;
      const place = relative(root, entry.path);
      if (excluded(place)) continue;
      if (entry.isDirectory) walk(entry.path);
      else if (!entry.isFile) continue;
      else if (TS_CONFIG_FILE.test(entry.name)) configReferences(entry.path, place);
      else if (!SOURCE_FILE.test(entry.name)) continue;
      else if (entry.size <= SOURCE_READ_LIMIT) importReferences(entry.path, place);
      else unread += 1;
    }
  };
  walk(root);
  return { references: found.sort((left, right) => left.place.localeCompare(right.place) || left.kind.localeCompare(right.kind)), unread, unchecked };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const SHOWN_REFERENCES = 5;

/** `a b; c d (and N more like them)`, quoting each place no longer than QUOTED_PLACE_LIMIT. */
function referenceList(references: readonly OutwardKnipReference[]): string {
  const shown = references.slice(0, SHOWN_REFERENCES).map(({ kind, place }) => {
    const where = place.length <= QUOTED_PLACE_LIMIT ? ` in ${JSON.stringify(place)}` : "";
    return kind === "import" || kind === "absolute import" ? `an ${kind}${where}` : `\`${kind}\`${where}`;
  });
  const more = references.length > SHOWN_REFERENCES ? ` (and ${references.length - SHOWN_REFERENCES} more like them)` : "";
  return `${shown.join("; ")}${more}`;
}

/**
 * The client-visible sentences naming outwardKnipReferences' answer: each setting or import and the file inside the
 * target that holds it, never where it points. An absolute import is said to possibly lead outside, not asserted to,
 * and a look that left files unread, or root-written imports unchecked (396-R4-1), says so and never reads as "none"
 * (!396 security review). The "no file in the project's public folder" wording is only for imports that were checked.
 */
export function outwardReferenceSentence({ references, unread, unchecked }: OutwardKnipScan): string {
  const certain = references.filter(({ kind }) => kind !== "absolute import");
  const possible = references.filter(({ kind }) => kind === "absolute import");
  const sentences: string[] = [];
  if (certain.length > 0) sentences.push(`In this project, ${referenceList(certain)} ${certain.length === 1 ? "names" : "name"} a file outside the audited folder.`);
  if (possible.length > 0) {
    sentences.push(`In this project, ${referenceList(possible)} ${possible.length === 1 ? "imports" : "import"} a path written from the root (\`/...\`) that is no file in the project's public folder or beside the importing file, so it may lead outside the audited folder.`);
  }
  if (unread > 0) {
    sentences.push(`This look was partial: ${unread} file(s) were not read (source files larger than 1 MiB, or files that failed to read or parse), so other such settings or imports may exist.`);
  }
  if (unchecked > 0) {
    sentences.push(`This look was partial: ${unchecked} import(s) of a path written from the root (\`/...\`) were not checked, because Harvey's limit for this check was reached, so they may lead outside the audited folder.`);
  }
  if (unread === 0 && unchecked === 0 && references.length === 0) {
    sentences.push("No tsconfig.json, jsconfig.json or relative import in this project names a file outside the audited folder; packages it imports by name are read from node_modules folders, which can be in the folders above it.");
  }
  return sentences.join(" ");
}

/**
 * 396-R1-1: the pattern redactor's cost grows faster than linearly on long token-shaped runs (GitLab #2396; MEASURED
 * 2026-11-30: 84, 362 and 1570 ms over 8, 16 and 32 KiB of `eyJ`), and knip's output, which the client's configuration
 * can write, may be a whole MiB. So only a window of the text is redacted: the `keep` characters that are kept and a
 * margin past them, at least EXCERPT_MARGIN and longer than every held value. When the text runs on past the window,
 * what the window's end cut no rule could match: a held value's cut part, which earlier redactions can pull before
 * `keep` (396-S2-1) and a shorter held value inside it can lengthen (396-S3-1), and a pattern secret longer than the
 * margin. No held value the window's end cuts starts before the window's last `longest` raw characters, so the window
 * without them is redacted too, and only the common prefix of the two redactions can be kept: text the shorter
 * window's redaction prints anyway. The excerpt fails closed there: it is cut, with a note, at the end of that common
 * prefix or at the start of the run of non-space text that reaches the window's end, whichever comes first, when either
 * is before `keep`.
 */
export const EXCERPT_MARGIN = 4096;

export function redactedExcerpt(text: string, keep: number, redact: (window: string) => string, held: readonly string[] = []): string {
  const margin = Math.max(EXCERPT_MARGIN, ...held.map((value) => value.length + 1));
  const window = text.slice(0, keep + margin);
  const redacted = redact(window);
  if (window.length === text.length) return redacted.slice(0, keep);
  const longest = Math.max(0, ...held.map((value) => value.length));
  const head = redact(window.slice(0, window.length - longest));
  let same = 0;
  while (same < head.length && same < redacted.length && head[same] === redacted[same]) same += 1;
  const cut = Math.max(0, Math.min(keep, same, redacted.search(/\S*$/)));
  return cut < keep ? `${redacted.slice(0, cut)}[the rest withheld: it runs on past the part Harvey redacts]` : redacted.slice(0, keep);
}

/** A report name longer than this is withheld, neither redacted (396-R1-1) nor searched for in the cited file (396-R2-1). */
const KNIP_NAME_LIMIT = 512;

/**
 * 396-R1-2: the client's own names in knip's report are not redacted, and only names knip's child could have made up
 * are. A path is the client's own when it names a file in the project (`exists`); a name (an export, a type, a
 * dependency, an enum member and the rest) is when the file the issue cites holds it (`text`). Hiding held values in the
 * client's own names blanked ordinary words: with SUPABASE_DB_URL's local default password held, `postgres` became
 * `[REDACTED]` in "Unused dependency: postgres", and in a run from a workspace root above `apps/postgres-worker` every
 * path lost the prefix that places it in the target, so M5 reported no dead code. Names knip's child could have
 * written (the report is the child's output) and the project does not hold go through `redact`; a name longer than
 * KNIP_NAME_LIMIT is withheld unsearched, since a search costs the file's length times the name's. A file or issue
 * whose path names no file in the project is dropped and counted, so the caller discloses it instead of reporting a
 * smaller result as complete.
 * 396-R2-1: the report and the cited file are both the client's to size, so the search is bounded. A name the redactor
 * leaves as it is needs no search, and the cited files' characters searched per report stop at KNIP_SEARCH_LIMIT: an
 * issue that would search past it is dropped and counted with the rest.
 */
export const KNIP_SEARCH_LIMIT = 64 * 1024 * 1024;

export function verifiedKnipReport<R extends { files: string[]; issues: Array<{ file: string }> }>(
  report: R,
  exists: (relPath: string) => boolean,
  text: (relPath: string) => string | undefined,
  redact: (name: string) => string,
): { report: R; dropped: number } {
  const files = report.files.filter((path) => exists(path));
  const issues = report.issues.filter((issue) => exists(issue.file));
  let searched = 0;
  class SearchLimit extends Error {}
  const name = (value: string, held: string | undefined): string => {
    if (value.length > KNIP_NAME_LIMIT) return `[a name of ${value.length} characters, withheld]`;
    const redacted = redact(value);
    if (redacted === value || held === undefined) return redacted;
    searched += held.length;
    if (searched > KNIP_SEARCH_LIMIT) throw new SearchLimit();
    return held.includes(value) ? value : redacted;
  };
  const walk = (value: unknown, held: string | undefined): unknown => {
    if (typeof value === "string") return name(value, held);
    if (Array.isArray(value)) return value.map((entry) => walk(entry, held));
    if (typeof value !== "object" || value === null) return value;
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [name(key, held), walk(entry, held)]));
  };
  const checked = issues.flatMap((issue) => {
    const held = text(issue.file);
    try {
      return [Object.fromEntries(Object.entries(issue).map(([key, value]) => [key, key === "file" ? value : walk(value, held)]))];
    } catch (err) {
      if (err instanceof SearchLimit) return [];
      throw err;
    }
  }) as R["issues"];
  return { report: { ...report, files, issues: checked }, dropped: report.files.length - files.length + report.issues.length - checked.length };
}

/** Harvey's own calibration target, which Harvey vouches for on every host (373-R1-4). Compared by real path. */
export function isHarveyCalibrationTarget(target: string, harveyRoot: string): boolean {
  return contains(realOrSelf(join(harveyRoot, "targets", "calibration")), realOrSelf(target));
}

/** The kind of a failed knip child, read from its stderr, whose text is not copied into the M5-98 or M5-00 row (373-R2-2). */
type KnipFailureKind = "not-installed" | "sandbox-denied" | "config-load" | "other";

const FAILURE_SIGNS: ReadonlyArray<[KnipFailureKind, RegExp]> = [
  ["not-installed", /Cannot find (?:module|package)|ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND/],
  ["sandbox-denied", /\bEPERM\b|Operation not permitted/],
  ["config-load", /Error loading |Configuration file load error/],
];

/**
 * The cause whose sign occurs first in `output`: a missing package or a sandbox denial (which counts only when the child
 * ran in the sandbox). knip wraps both in "Error loading <file>", so a load failure is the answer only when neither
 * cause is named.
 */
export function knipFailureKind(output: string, sandboxed: boolean): KnipFailureKind {
  let best: { kind: KnipFailureKind; at: number } | undefined;
  for (const [kind, sign] of FAILURE_SIGNS) {
    if (kind === "config-load" || (kind === "sandbox-denied" && !sandboxed)) continue;
    const at = output.search(sign);
    if (at >= 0 && (!best || at < best.at)) best = { kind, at };
  }
  if (best) return best.kind;
  return FAILURE_SIGNS.find(([kind]) => kind === "config-load")![1].test(output) ? "config-load" : "other";
}

/**
 * Harvey's own sentence for a failed knip child, by kind, with the action that answers it. Nothing of the child's output
 * is quoted: the client's configuration code can write anything there (373-S1-2, GitLab #2371).
 */
export function knipFailureSentence(kind: KnipFailureKind, exit: string): string {
  const why = {
    "not-installed": "a configuration file imports a package that is not installed, so the dead-code engine could not load it; install the project's dependencies (npm, pnpm or yarn install) and re-run for plugin-resolved findings",
    "sandbox-denied": "inside the sandbox a configuration file tried to read outside the audited checkout, write a file or reach the network, which the sandbox does not allow; when it imports a shared package from elsewhere in the repository, audit from the repository root, which run-audit passes for each app it audits",
    "config-load": "a configuration file failed to load (it threw an error while the dead-code engine read it); check that the project's configuration files load once its dependencies are installed",
    other: `the dead-code engine stopped with an error${exit} while loading or analysing the project`,
  }[kind];
  return `${why}; the engine's own output is kept in the operator's log, not quoted here`;
}

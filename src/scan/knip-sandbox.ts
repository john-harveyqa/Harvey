// GitLab #2349 / #2352: knip evaluates client files as code. An executable knip configuration (`knip.ts`) is run on
// purpose, and knip's plugins import the client's other configuration files (`vitest.config.*`, `vite.config.*`,
// `next.config.*`, ...). MEASURED on main 094c95cd6: a planted `vitest.config.js` ran during quality-scan with the
// operator's whole environment (a fake engagement credential was visible to it), and a committed link from the target to
// a sibling folder made knip run the sibling's `vite.config.ts`, with no knip setting, through a package-manager
// workspace member, and through a wildcard setting.
//
// Operator decision on #2349 (2026-11-28): sandbox knip. So every knip child:
//   - gets an environment built here, never the parent's: no HARVEY_* or engagement variable reaches it;
//   - runs under a sandbox where this host has one (macOS Seatbelt, `sandbox-exec`; the profile rules are in
//     src/client-sandbox.ts): no network, no write outside a folder Harvey creates and deletes for that one run, no view
//     of another process, and file reads limited to the client checkout the operator gave (the audit target when none
//     was given), the Node binary and the libraries it loads, knip's own package closure, the two Harvey source files
//     an executable configuration's wrapper imports, and named system folders;
//   - never starts while a link knip could follow leads outside that checkout (outwardKnipLinks).
// GitLab #2383 (operator decision 2026-12-01) closed what !373's reviews measured as left open (GitLab #2371, #2351,
// #2412): the child reads no other process's command line, nothing in the folders above the checkout (their
// node_modules and manifest files were open until then), and neither the checkout's `.git` contents nor the state files
// a package manager writes into node_modules, which hold the audit machine's paths and clone address, not the
// project's text. The configuration can still write knip's report itself, so M5 names can carry a choice among what the
// checkout's other files hold; knip's stderr and failure text are not copied into M5-98 or M5-00 rows: Harvey picks
// one of its own sentences by the kind of failure (knipFailureKind) and keeps the raw text in the operator's log.
// Operator ruling 2026-11-29 on GitLab #2371 and #2351 (redact and disclose): quality-scan redacts every credential it
// holds from knip's report and from the text it keeps in the operator's log, before any cut, and run-audit redacts the
// credentials it was given from the M5 rows; and M5-SCOPE-00 tells the client that knip ran the project's configuration
// code and which of its TypeScript settings and imports name a file outside the audited folder (outwardKnipReferences).
// On a host with no sandbox the client's configuration is not run at all: quality-scan falls back to the reduced
// tier (plugins off, Harvey's own static configuration), unless the operator declared the checkout trusted.
import { closeSync, constants, existsSync, fstatSync, openSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, normalize, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { type ClientSandbox, OPENSSL_CONF, detectClientSandbox, packageClosure, realOrSelf, realPathOf } from "../client-sandbox.js";
import { COSTLY_LINK_REASON, isCostlyLink, isDirectorySafe, readEntriesLstatSafe, readFileInside } from "../fs-walk.js";
import { redactedPath } from "./evidence-label.js";

const PASSED_VARIABLES = ["LANG", "LC_ALL", "LC_CTYPE"] as const;

/**
 * This host's sandbox for the knip child (detectClientSandbox). HARVEY_KNIP_SANDBOX=unavailable treats the host as
 * having none; it can only take the sandbox away, which without --trusted-checkout means the client's configuration is
 * not run.
 */
export function detectKnipSandbox(options: { platform?: NodeJS.Platform; override?: string; execPath?: string } = {}): Exclude<ClientSandbox, { kind: "failed" }> {
  const sandbox = detectClientSandbox({ ...options, override: "override" in options ? options.override : process.env.HARVEY_KNIP_SANDBOX });
  // For knip a sandbox that did not start is a host without one: quality-scan then runs no client configuration.
  return sandbox.kind === "failed" ? { kind: "none", reason: sandbox.reason } : sandbox;
}
/**
 * The whole environment a knip child gets: PATH (the running Node's folder first, so knip's unsandboxed shim starts the
 * same Node, then the system folders), HOME and TMPDIR inside the run's own folder, the locale, and the setting that keeps
 * knip's configuration loader (jiti) from writing its cache into the checkout's node_modules.
 */
export function knipChildEnv(home: string, tmp: string, source: NodeJS.ProcessEnv = process.env, execPath: string = process.execPath): Record<string, string> {
  const env: Record<string, string> = { PATH: [dirname(execPath), "/usr/bin", "/bin"].join(":"), HOME: home, TMPDIR: tmp, OPENSSL_CONF, JITI_FS_CACHE: "false" };
  for (const name of PASSED_VARIABLES) {
    const value = source[name];
    if (value) env[name] = value;
  }
  return env;
}

function contains(parent: string, child: string): boolean {
  return parent === child || child.startsWith(parent === "/" ? "/" : `${parent}/`);
}

/**
 * The one folder the client side of a knip run may read: the audit boundary itself (the target, or the graph root knip
 * runs from when that root owns the target), never a repository found by searching for `.git` (373-S1-1, 373-R1-3), and
 * nothing above it (GitLab #2383; until then each ancestor's node_modules, package.json, tsconfig.json, jsconfig.json
 * and .gitignore were open). A boundary that is the filesystem root, the operator's home folder or above it would open
 * everything under it, so it is refused.
 */
export function clientReadRoot(boundary: string, home: string): string {
  const root = realOrSelf(boundary);
  if (contains(root, realOrSelf(home))) throw new Error("the audit target is the home folder or holds it, so no sandbox profile can be built for it");
  return root;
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
export function harveyReadAccess(harveyRoot: string, settingsModule: string): { readTrees: string[]; readFiles: string[]; metadataTrees: string[] } {
  return {
    // pnpm links each package of the closure to the next through Harvey's node_modules; the links are followed, and
    // only the closure's own folders are read.
    metadataTrees: [realOrSelf(join(harveyRoot, "node_modules"))],
    readTrees: packageClosure(join(harveyRoot, "node_modules", "knip")).dirs,
    readFiles: [...relativeImportClosure(settingsModule), realOrSelf(join(harveyRoot, "package.json")), realOrSelf(join(harveyRoot, "tsconfig.json"))],
  };
}

/** knip's entry script, started by Node directly inside the sandbox (its shell shim would need /bin/sh, sed and PATH). */
export function knipEntryScript(harveyRoot: string): string {
  return join(realOrSelf(join(harveyRoot, "node_modules", "knip")), "bin", "knip.js");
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

function readEntriesLstatSafeOrEmpty(dir: string, onUnread?: () => void): ReturnType<typeof readEntriesLstatSafe> {
  try {
    return readEntriesLstatSafe(dir);
  } catch {
    onUnread?.();
    return [];
  }
}

/**
 * Every symbolic link under `root` that knip could follow and whose real path leaves `boundary`, as paths relative to
 * `root`, sorted. A plugin's default configuration candidate, a package-manager workspace member or any glob segment can
 * pass through such a link and run a file outside the audit target (#2352). Not counted (373-R1-1): node_modules and
 * .git, which knip's globs ignore; a path `ignored` answers true for (knip's own .gitignore handling, when the
 * configuration leaves it on); a file link knip would never load; and a link that resolves to nothing. When `root`
 * itself resolves outside `boundary` (a package-manager workspace member that is a link), the answer is [""]. `skipped`
 * names the folders not walked, and `onUnread` is told of a folder whose entries were not read, which adds nothing.
 */
export function outwardKnipLinks(root: string, boundary: string, ignored: (path: string) => boolean = () => false, skipped: readonly string[] = ["node_modules", ".git"], onUnread?: () => void): string[] {
  const realBoundary = realOrSelf(boundary);
  const realRoot = realPathOf(root);
  // GitLab #3317: a member or a link that opens but whose real path does not resolve is one knip could follow anywhere.
  if (realRoot === undefined ? existsSync(root) : outside(realBoundary, realRoot)) return [""];
  const found: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafeOrEmpty(dir, onUnread)) {
      if (skipped.includes(entry.name) || ignored(entry.path)) continue;
      if (entry.isSymbolicLink) {
        // GitLab#4079: knip would follow it, and where it leads is not known.
        if (isCostlyLink(entry.path)) { found.push(relative(root, entry.path)); continue; }
        const real = realPathOf(entry.path);
        if (real === undefined && !existsSync(entry.path)) continue;
        if (!isDirectorySafe(real ?? entry.path) && !LOADABLE_FILE.test(entry.name)) continue;
        if (real === undefined || outside(realBoundary, real)) found.push(relative(root, entry.path));
      } else if (entry.isDirectory) walk(entry.path);
    }
  };
  walk(root);
  return found.sort();
}

const QUOTED_PLACE_LIMIT = 120;

const quotedPlaces = (places: ReadonlyArray<string | undefined>): string => {
  const first = places[0];
  const place = first !== undefined && first !== "" && first.length <= QUOTED_PLACE_LIMIT ? `a link at ${JSON.stringify(redactedPath(first))}` : "a link";
  return `${place}${places.length > 1 ? ` (and ${places.length - 1} other link(s) like it)` : ""}`;
};

/** The sentence refusing a knip run over links whose chain is over LINK_STEP_LIMIT (GitLab#4079), `places` as below. */
export function costlyLinkRefusal(places: ReadonlyArray<string | undefined>): string {
  return `the project holds ${quotedPlaces(places)} that was not followed: ${COSTLY_LINK_REASON}. The dead-code engine would follow it, so the dead-code pass was not run; remove the link and rerun`;
}

/**
 * The client-visible sentence refusing a knip run over `places`: the links outwardKnipLinks found, each as a path
 * relative to the audit target, or undefined for a link above the target, which is not the client's to read and is
 * never named. Where a link leads is never named either.
 */
export function outwardLinkRefusal(places: ReadonlyArray<string | undefined>): string {
  return `the project holds ${quotedPlaces(places)} that leads outside the project, which the dead-code engine would follow and could run a file through, so the dead-code pass was not run; remove the link, or audit the folder it leads to as its own target`;
}

/**
 * GitLab #3535: the M5-98 reason of a run that loaded none of the project's configuration files because not every one was
 * confirmed to lie inside the project. It names no cause beyond that, and no client folder.
 */
export const UNCONFIRMED_CONFIGURATION_REASON = "not every file the dead-code engine could load or run as configuration was confirmed to lie inside the project, so this result comes from a run that loaded none of the project's configuration files, with the engine's plugins off; keep each file and package the configuration loads inside the audited folder, readable and not behind a link that leads out of it, or audit the folder that holds them all as the target, then re-run on a host with a sandbox (macOS) for plugin-resolved findings [MEASURED; falsifier: pnpm quality-scan . --out m5.json && ! grep -q M5-98 m5.json]";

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
    const where = place.length <= QUOTED_PLACE_LIMIT ? ` in ${JSON.stringify(redactedPath(place))}` : "";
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
    sentences.push("No tsconfig.json, jsconfig.json or relative import in this project names a file outside the audited folder; packages it imports by name are read from node_modules folders: where the audit machine has a sandbox for the dead-code engine (macOS) only those inside the client checkout, otherwise also those in the folders above it.");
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

/** Which machine value a report name spells: a folder or file path of the audit machine, or its host name. */
type MachineValue = "path" | "host";

const MACHINE_WITHHELD = "[a value of the audit machine, withheld]";
// A value at least this long is distinctive enough to be matched wherever it starts in a name; a shorter one (`/tmp`,
// `/root`, `/app`, a host called `mbp`) only where it stands apart, so `src/root/x`, `@/app/page` and Next.js's
// `(marketing)/app/page` are not withheld (423 round 1, (b)). A path ends at a folder boundary either way, so a home
// folder `/Users/dev` does not withhold `/api/users/developer` (423 round 1, (a)).
const MACHINE_VALUE_ANYWHERE = 8;
const BEFORE_SHORT_VALUE = "[\\p{L}\\p{M}\\p{N}_.~@)\\]}#+$%!&*-]";
const AFTER_VALUE = "[\\p{L}\\p{M}\\p{N}_]";

/**
 * A spelling-insensitive form: compatibility forms (a fullwidth `／`) folded, invisible characters (a zero-width space
 * between two letters) dropped, and case folded, since macOS paths and host names ignore case.
 */
function foldSpelling(text: string): string {
  return text.normalize("NFKC").replace(/\p{Default_Ignorable_Code_Point}/gu, "").toLowerCase().normalize("NFKC");
}

/**
 * 423-S1-2: the same folder written another way the system reads alike: `\` as `/`, doubled `/`, `.` parts, and a
 * `name/..` pair, resolved in one pass over the parts (a stack, so a forged name of nested pairs costs its length once).
 * A `..` at the start of a relative path is kept, so the client's `../x` keeps its shape. Names are matched in this form
 * and as folded, so resolving a pair never hides a value the name spells as written.
 */
function pathSpelling(text: string): string {
  const parts: string[] = [];
  let rooted = false;
  text.replaceAll("\\", "/").split("/").forEach((part, index) => {
    if (index === 0 && part === "") rooted = true;
    else if (part === "" || part === ".") return;
    else if (part !== "..") parts.push(part);
    else if (parts.length > 0 && parts.at(-1) !== "..") parts.pop();
    else if (!rooted) parts.push(part);
  });
  return `${rooted ? "/" : ""}${parts.join("/")}`;
}

function escapedPattern(text: string): string {
  return text.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");
}

/**
 * GitLab #2452 (operator ruling 2026-12-02: redact the machine values). The knip child, sandboxed or not, knows without
 * reading a file the folder it runs in, the Node binary's path, its HOME and TMPDIR and the host name, and the Node path
 * or the folder can spell the operator's home folder and account name; it can write any of them into knip's report.
 * The answer is which of `paths` (each as given and as its real path) and `hosts` (each and its first label) a report
 * name spells, judged on the whole name. The filesystem root and empty values are skipped.
 */
export function machineValueMatcher(paths: readonly string[], hosts: readonly string[]): (name: string) => MachineValue | undefined {
  const values: Array<{ kind: MachineValue; folded: string }> = [];
  const add = (kind: MachineValue, value: string): void => {
    const folded = kind === "path" ? pathSpelling(foldSpelling(value)) : foldSpelling(value);
    if (folded !== "" && folded !== "/" && !values.some((known) => known.kind === kind && known.folded === folded)) values.push({ kind, folded });
  };
  for (const path of paths) for (const value of [path, realOrSelf(path)]) add("path", value);
  for (const host of hosts) for (const value of [host, host.split(".")[0] ?? ""]) add("host", value);
  const tests = values.map(({ kind, folded }) => {
    if (kind === "host" && folded.length >= MACHINE_VALUE_ANYWHERE) return { kind, spelt: (name: string) => name.includes(folded) };
    const before = folded.length >= MACHINE_VALUE_ANYWHERE ? "" : `(?<!${BEFORE_SHORT_VALUE})`;
    const pattern = new RegExp(`${before}${escapedPattern(folded)}(?!${AFTER_VALUE})`, "u");
    return { kind, spelt: (name: string) => pattern.test(name) };
  });
  return (name) => {
    const folded = foldSpelling(name);
    const forms = [folded, pathSpelling(folded)];
    const found = tests.filter(({ spelt }) => forms.some(spelt));
    if (found.length === 0) return undefined;
    return found.some(({ kind }) => kind === "path") ? "path" : "host";
  };
}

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
 * GitLab #2452: a name spelling a path of the audit machine (`machine`, machineValueMatcher) is withheld whatever the
 * cited file holds, since a project file holding one was written on the audit machine (build output), not by the client.
 * A name spelling the host name is treated as a held credential is: kept only when the cited file holds it, so a host
 * called `localhost` or `server` does not blank the client's own names.
 * 423-S1-1, 423-R1-1: a file entry or issue whose path is absolute or spells a machine path is dropped and counted with
 * the rest: such a path would be the M5 row's title and location.
 */
export const KNIP_SEARCH_LIMIT = 64 * 1024 * 1024;

export function verifiedKnipReport<R extends { files: string[]; issues: Array<{ file: string }> }>(
  report: R,
  exists: (relPath: string) => boolean,
  text: (relPath: string) => string | undefined,
  redact: (name: string) => string,
  machine: (name: string) => MachineValue | undefined = () => undefined,
): { report: R; dropped: number; droppedBy: DroppedKnipResults } {
  // GitLab #2490: why a result was dropped is told apart, because the client's next step differs. A path that is absolute
  // or spells the audit machine is outside the project; any other path that is no file there names no file in it.
  const droppedBy: DroppedKnipResults = { outsideProject: 0, namingNoFile: 0, overSearchLimit: 0 };
  const placed = (path: string): boolean => {
    if (isAbsolute(path) || machine(path) === "path") droppedBy.outsideProject += 1;
    else if (!exists(path)) droppedBy.namingNoFile += 1;
    else return true;
    return false;
  };
  const files = report.files.filter(placed);
  const issues = report.issues.filter((issue) => placed(issue.file));
  let searched = 0;
  class SearchLimit extends Error {}
  const name = (value: string, held: string | undefined): string => {
    if (value.length > KNIP_NAME_LIMIT) return `[a name of ${value.length} characters, withheld]`;
    const spelt = machine(value);
    if (spelt === "path") return MACHINE_WITHHELD;
    const redacted = spelt === "host" ? MACHINE_WITHHELD : redact(value);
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
      if (err instanceof SearchLimit) {
        droppedBy.overSearchLimit += 1;
        return [];
      }
      throw err;
    }
  }) as R["issues"];
  return { report: { ...report, files, issues: checked }, dropped: report.files.length - files.length + report.issues.length - checked.length, droppedBy };
}

const namedEntries = (value: unknown): boolean => Array.isArray(value) && value.every((entry) => isRecord(entry) && typeof entry.name === "string");

/**
 * GitLab #2473: which part of a knip report is not in the shape knipToFindings reads, in Harvey's own words, or undefined
 * when every part it reads is. The configuration can write the report (GitLab #2371), so a part that is missing or of
 * another kind is refused here, once, as a failed report; it used to reach `issue.exports.length` and end the process with
 * a stack trace that names Harvey's install folder. Only a field's name is returned, never a value the report holds.
 * Every list is optional, as the reader treats them: knip's json reporter writes `exports` and `types` only when the client
 * has not turned that type off (rules, include or exclude), so an honest report can lack them. A list is refused only when
 * present and not a list of the kind it is.
 */
export function knipReportShapeProblem(report: unknown): string | undefined {
  if (!isRecord(report)) return "the report is not an object";
  if (!Array.isArray(report.files) || !report.files.every((file) => typeof file === "string")) return "`files` is missing or not a list of file names";
  if (!Array.isArray(report.issues) || !report.issues.every(isRecord)) return "`issues` is missing or not a list of objects";
  for (const issue of report.issues as Array<Record<string, unknown>>) {
    if (typeof issue.file !== "string") return "an issue's `file` is missing or not a file name";
    for (const field of ["exports", "types", "owners", "dependencies", "devDependencies", "optionalPeerDependencies", "unlisted", "unresolved", "binaries", "catalog"] as const) {
      if (issue[field] !== undefined && !namedEntries(issue[field])) return `an issue's \`${field}\` is not a list of named entries`;
    }
    if (issue.catalog !== undefined && !(issue.catalog as Array<Record<string, unknown>>).every((entry) => entry.line === undefined || typeof entry.line === "number")) return "an issue's `catalog` has a line that is not a number";
    if (issue.duplicates !== undefined && !(Array.isArray(issue.duplicates) && issue.duplicates.every(namedEntries))) return "an issue's `duplicates` is not a list of lists of named entries";
    if (issue.enumMembers !== undefined && !(isRecord(issue.enumMembers) && Object.values(issue.enumMembers).every(namedEntries))) return "an issue's `enumMembers` is not a map of lists of named entries";
  }
  return undefined;
}

/** How many results of a knip report verifiedKnipReport dropped, by why (GitLab #2490). */
export interface DroppedKnipResults {
  /** A path that is absolute or spells a place on the audit machine: outside the project. */
  outsideProject: number;
  /** A path inside the project's tree that is no file in it. */
  namingNoFile: number;
  /** An issue whose names needed more checking against the project's files than one report is given. */
  overSearchLimit: number;
}

/**
 * The M5-00 reason for the results of a report that were dropped (GitLab #2490). One clause for each kind that occurred,
 * none quoting a path or a name: the client's next step differs (the project's configuration wrote an entry for a file
 * that is not there, or for a place outside the project, or the report is larger than Harvey checks).
 */
export function droppedKnipResultsReason(dropped: DroppedKnipResults): string {
  const clauses = [
    dropped.namingNoFile > 0 ? `${dropped.namingNoFile} result(s) in the dead-code engine's report named no file in the project` : undefined,
    dropped.outsideProject > 0 ? `${dropped.outsideProject} result(s) named a path outside the project or a place on the machine that ran the audit (the path is not quoted)` : undefined,
    dropped.overSearchLimit > 0 ? `${dropped.overSearchLimit} result(s) needed more checking against the project's files than Harvey does for one report` : undefined,
  ].filter((clause): clause is string => clause !== undefined);
  return `${clauses.join("; ")}, so they were not used; the project's configuration code runs inside the engine and can write that report`;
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
 * is quoted: the client's configuration code can write anything there (373-S1-2, GitLab #2371). `sandboxed`: the run
 * read nothing above the checkout (GitLab #2383), and Node reports a package it may not look at as one it did not find.
 */
export function knipFailureSentence(kind: KnipFailureKind, exit: string, sandboxed = false): string {
  const why = {
    "not-installed": `a configuration file imports a package that is not installed, so the dead-code engine could not load it; install the project's dependencies (npm, pnpm or yarn install) and re-run for plugin-resolved findings${sandboxed ? "; inside the sandbox a package installed or linked in a folder above the audited checkout is not found either, so when the project's packages live at the repository root, audit from that root, which run-audit passes for each app it audits" : ""}`,
    "sandbox-denied": "inside the sandbox a configuration file tried to read outside the audited checkout, write a file or reach the network, which the sandbox does not allow; when it imports a shared package from elsewhere in the repository, audit from the repository root, which run-audit passes for each app it audits",
    "config-load": "a configuration file failed to load (it threw an error while the dead-code engine read it); check that the project's configuration files load once its dependencies are installed",
    other: `the dead-code engine stopped with an error${exit} while loading or analysing the project`,
  }[kind];
  return `${why}; the engine's own output is kept in the operator's log, not quoted here`;
}

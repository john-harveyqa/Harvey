// The jscpd (M4 duplication) process invocation, extracted from src/cli/quality-scan.ts (#1305) so
// the free tier can grade duplication too. src/quality-scan.ts is declared pure-transforms-only, and
// process invocation belongs in src/scan/**, so it lives here — one invocation, two callers.
//
// The body below is the CLI's runJscpd verbatim; its comments are the root-cause record for #948 and
// #931 and are load-bearing, so they travel with the code rather than being summarised.

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { runClientGit } from "../client-git.js";
import { errorCause, foreignText, renderClientText, reportFrame } from "../client-path-text.js";
import { CLONE_FILE_LIMIT, type CloneComparison, type CloneSource, type ComparedToken } from "../clone-evidence.js";
import { credentialFileName, dotenvFileName } from "../credential-name.js";
import { boundedGlobFileSystem, isCostlyLink, readFileInside, readRegularFileText, RefusedTargetFileError, statSafe } from "../fs-walk.js";
import { type IgnoredCredentialFiles, JSCPD_IGNORE_GLOBS, jscpdAnalysedNothingReason, type JscpdReport } from "../quality-scan.js";
import { literalGlob } from "../source-inventory.js";
import { braceSpellingBound, MAX_PATTERN_SPELLINGS } from "./glob-spelling-bound.js";

// node_modules/.bin shim (not require.resolve — jscpd's package.json "exports" map doesn't expose
// its bin script as an importable subpath).
const JSCPD_BIN = join(resolve(dirname(fileURLToPath(import.meta.url)), "..", ".."), "node_modules", ".bin", "jscpd");
// GitLab #2474: what runJscpd starts. jscpd's own command line, with a client ignorePattern in every grammar before the
// first file is read (src/scan/jscpd-primed.mjs). 437-R1-1: started as a script of this process's own Node, so the
// test-dependency tracer reads it as a Node child and records no untraced reader for it.
const JSCPD_PRIMED = join(dirname(fileURLToPath(import.meta.url)), "jscpd-primed.mjs");

interface JscpdRunOptions {
  timeoutMs: number;
  // Comparable source files under this scope, counted by the CALLER's own walk. Used only to tell a
  // legitimately-empty scan ("fewer than 2 files to compare") from jscpd analysing nothing — the two
  // are indistinguishable from jscpd's output alone (#931).
  sourceFileCount: () => number;
  jscpdBin?: string;
  /** Context-derived output/store paths in addition to the stable file-level exclusions. */
  ignoreGlobs?: readonly string[];
  /** The limits of the walk of the target's gitignored files (GitLab #2455); IGNORED_LISTING_LIMITS when absent. */
  ignoredListingLimits?: { entries: number; milliseconds: number };
  /** The clock of that walk's safety time limit; a test injects one to show the status does not move with it (GitLab #3194). */
  ignoredListingClock?: () => number;
}

/** Target-relative literal paths (a directory with a trailing `/`) as ignore entries that match only themselves. */
export function literalIgnoreGlobs(paths: readonly string[]): string[] {
  return paths.map((path) => path.endsWith("/") ? `${literalGlob(path.slice(0, -1))}/**` : literalGlob(path));
}

// A target-relative entry is anchored at the scan directory, itself escaped, so jscpd's resolution relative to its
// config file leaves it where it is and fast-glob receives an anchored path. The earlier `../` rebasing turned every
// backslash into `/`, so an escaped literal path matched nothing (GitLab !348 348-R2-1).
function anchoredIgnore(targetDir: string, pattern: string): string {
  if (isAbsolute(pattern) || pattern.startsWith("**/")) return pattern;
  return `${literalGlob(targetDir)}/${pattern}`;
}

// GitLab #2470: fast-glob prunes a directory it has not entered only for an ignore entry written relative to its cwd; an
// absolute entry (the anchored form above) filters the files it lists afterwards and still walks the directory. For a
// link that forms a cycle that is the difference between one pass and a walk through every nested copy of the tree (two
// links to the tree's root took jscpd past its 120 s limit, MEASURED 2026-12-06). So each context entry also goes in
// config-relative form, which jscpd resolves back to a path relative to the scan directory. The escaped literal is kept
// as it is, backslashes and all: ignoreRelativeToTemporaryConfig turns every backslash into a slash, which is why this
// does not use it, and a link named `up!` or `a\b` is pruned like any other (the names are the client's, so no
// character of one may decide whether the entry is written).
function pruningIgnore(configDir: string, targetDir: string, glob: string): string | undefined {
  if (isAbsolute(glob) || glob.startsWith("**/") || glob.startsWith("!")) return undefined;
  return posix.join(relative(configDir, targetDir).split(sep).join("/"), glob);
}

// A client's own .jscpd.json entry is a path as the client wrote it, not one of Harvey's escaped literals, so it keeps
// main's rebasing verbatim: jscpd resolves the config-relative result back to a path relative to the scan directory,
// and every spelling (`./`, `..`, a backslash, a trailing `/`, a bare directory such as `dist`) behaves as on main
// (GitLab !348 348-R3-1, 348-R4-1). Every backslash becomes `/`, as on main.
function ignoreRelativeToTemporaryConfig(configDir: string, targetDir: string, pattern: string): string {
  if (isAbsolute(pattern) || pattern.startsWith("**/")) return pattern;
  return join(relative(configDir, targetDir), pattern).split("\\").join("/");
}

// ASSUMED: no real ignore entry is longer than a path can be (PATH_MAX is 4096 on Linux and macOS). Rebasing an entry
// through path.join costs time that grows with the square of its length when it is a chain of `../` (MEASURED
// 2026-11-27: 100,000 characters 242 ms, 200,000 556 ms, 400,000 2,272 ms), and it runs before jscpd's timeout starts.
const MAX_IGNORE_ENTRY_LENGTH = 4096;

// A client entry is refused, not rewritten, when Harvey would not apply it as written: the caller's catch turns the throw
// into a not-assessed M4 row that quotes this sentence (GitLab #2265).
/** Harvey's own sentence about a client's own configuration or jscpd's result, so it reaches the client as written (GitLab #2265, 361-R1-3, #2316). */
class JscpdConfigRefusal extends Error {}

// Bounded after escaping, so control characters (six characters each once escaped) would push the advice past the 300
// characters the reports keep.
function quotedHead(value: unknown): string {
  const quoted = JSON.stringify(value) ?? String(value);
  return quoted.length <= 60 ? quoted : `${quoted.slice(0, 56)}..."`;
}

const WHERE_CONFIGURED = ".jscpd.json (or the jscpd key of package.json)";

function refuseUnusableClientIgnore(entry: string): void {
  const head = quotedHead(entry);
  if (entry.length > MAX_IGNORE_ENTRY_LENGTH) {
    throw new JscpdConfigRefusal(`the jscpd ignore entry ${head} is ${entry.length} characters long, over the ${MAX_IGNORE_ENTRY_LENGTH}-character limit this scan applies, so the duplication pass was not run; shorten or remove the entry in ${WHERE_CONFIGURED}`);
  }
  // MEASURED 2026-11-27 through runJscpd (this rebasing and jscpd 4.3.0 together) on four files under src/: "!src/a.ts"
  // left src/a.ts out and "!src/**" left every file out (no report), where .gitignore would re-include them. Dropping the
  // entry would grade files the client may have meant to leave out, and passing it on would grade a set they did not write.
  if (entry.startsWith("!")) {
    throw new JscpdConfigRefusal(`the jscpd ignore entry ${head} starts with "!", a negation this scan does not apply as .gitignore does, so the duplication pass was not run; remove the entry in ${WHERE_CONFIGURED} and list the paths to exclude instead`);
  }
}

// GitLab #2316: what a client's jscpd configuration may change. Read from jscpd 4.3.0 itself, not from its documentation:
// prepareOptions (jscpd dist chunk, src/options.ts) merges getDefaultOptions(), then the `jscpd` key of the package.json in
// the child's cwd (the target), then the --config file Harvey writes, then the command line; @jscpd/core's IOptions,
// @jscpd/finder (getFilesToDetect, the reporters, the hooks) and @jscpd/tokenizer read the result. A setting Harvey leaves
// out of its own file would still reach jscpd from package.json, so every setting jscpd reads is either honoured after a
// check (JSCPD_HONOURED), fixed on Harvey's command line (path, output, reporters, threshold, silent, noTips; and config,
// which jscpd sets to the --config path), or written here with Harvey's own value (JSCPD_HARVEY_VALUES). A key jscpd does
// not read changes nothing and is not written. Every client key outside JSCPD_HONOURED and `ignore` is named as not
// applied. src/scan/duplication.test.ts holds these to jscpd's own option set, so a jscpd upgrade that reads a new
// setting fails there first.

const isCount = (value: unknown): boolean => typeof value === "number" && Number.isInteger(value) && value >= 0;
const isStringList = (value: unknown): boolean => Array.isArray(value) && value.every((item) => typeof item === "string");
const isFormatMap = (value: unknown): boolean =>
  typeof value === "object" && value !== null && !Array.isArray(value) && Object.values(value).every(isStringList);
const compiles = (pattern: string): boolean => {
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
};

// jscpd's README documents `format` as a comma-separated string ("php,javascript,markup,css"). From a configuration file
// jscpd 4.3.0 keeps the string and tests it with String.includes, so "javascript,typescript" also admits any format whose
// name is a substring of it ("c"); the list it means is written instead. `formatsExts` and `formatsNames` are documented
// as strings too, but jscpd parses that form only on its command line. From a configuration, @jscpd/tokenizer
// getFormatByFile reads a string formatsExts's character positions as format names and returns that search's miss for
// every file, so nothing is compared: refused. A string formatsNames misses the same way but falls through to the
// extension map, so jscpd measures as if it were absent (MEASURED by !363's round-2 review: 48.33% on main, the same
// as without it): it is named as not applied and jscpd's own default is written, so the package.json copy is not read.
const formatNames = (value: unknown): string[] | undefined =>
  isStringList(value) ? value as string[]
    : typeof value === "string" ? value.split(",").map((name) => name.trim()).filter((name) => name.length > 0) : undefined;

/** Settings that choose which files and clones are compared, applied when the check passes and refused otherwise. */
const JSCPD_HONOURED: Readonly<Record<string, {
  expects: string;
  accepts: (value: unknown) => boolean;
  normalize?: (value: unknown) => unknown;
  /** A value jscpd itself ignores: named as not applied, and `inPlace` (jscpd's default) written instead. */
  ignoredByJscpd?: { when: (value: unknown) => boolean; inPlace: unknown };
}>> = {
  pattern: { expects: "a glob", accepts: (value) => typeof value === "string" },
  minLines: { expects: "a whole number", accepts: isCount },
  maxLines: { expects: "a whole number", accepts: isCount },
  minTokens: { expects: "a whole number", accepts: isCount },
  // @jscpd/finder hands it to the bytes package: a number of bytes, or a size such as "100kb".
  maxSize: { expects: 'a size such as "100kb"', accepts: (value) => isCount(value) || (typeof value === "string" && /^\d+(?:\.\d+)?\s*(?:b|kb|mb|gb|tb|pb)?$/i.test(value)) },
  // @jscpd/core getModeByName tests `name in MODES`, which an inherited name such as "constructor" also passes.
  mode: { expects: '"strict", "mild" or "weak"', accepts: (value) => value === "strict" || value === "mild" || value === "weak" },
  format: { expects: "a list of format names or a comma-separated string of them", accepts: (value) => isStringList(value) || (formatNames(value)?.length ?? 0) > 0, normalize: formatNames },
  formatsExts: { expects: "a map of format names to extension lists", accepts: isFormatMap },
  formatsNames: { expects: "a map of format names to file-name lists", accepts: isFormatMap, ignoredByJscpd: { when: (value) => typeof value === "string", inPlace: {} } },
  ignorePattern: { expects: "a list of regular expressions", accepts: (value) => isStringList(value) && (value as string[]).every(compiles) },
  ignoreCase: { expects: "true or false", accepts: (value) => typeof value === "boolean" },
  gitignore: { expects: "true or false", accepts: (value) => typeof value === "boolean" },
  noSymlinks: { expects: "true or false", accepts: (value) => typeof value === "boolean" },
};

/**
 * Settings Harvey writes itself, so neither file can supply them. MEASURED 2026-11-27 against jscpd 4.3.0 on main through
 * runJscpd: `store` names a module jscpd loads with require("@jscpd/" + store + "-store"), and a client value climbing out
 * of node_modules loaded and ran a file from the target that wrote outside it; `skipLocal` with the path pinned to "."
 * dropped a clone between src/ and lib/ and reported 0%. `blame` runs git over every clone's files, `debug` and `list`
 * stop before a report, `exitCode` fails the run when clones are found, and `hashFunction` must be a function. The rest
 * have no reader in 4.3.0 and are written so that a later version reading them takes Harvey's value, not the client's.
 */
const JSCPD_HARVEY_VALUES: Readonly<Record<string, unknown>> = {
  store: null,
  storePath: null,
  skipLocal: false,
  blame: false,
  debug: false,
  list: false,
  verbose: false,
  absolute: false,
  exitCode: 0,
  colors: false,
  hashFunction: null,
  listeners: null,
  reportersOptions: {},
  tokensToSkip: null,
  cache: true,
  executionId: null,
};

// GitLab !363 363-R1-1/363-S1-1: the pattern is checked as jscpd's own fast-glob reads it, not by a model of it. jscpd globs
// `./<pattern>`, and fast-glob 3.3.3 runs every pattern holding a brace pair through micromatch.braces, which also strips
// ', " and ` (so "'.'./x/*.{ts,js}" becomes "./../x/*.ts"). generateTasks is the step fast-glob's sync() runs before it
// reads, so its spellings are the ones jscpd walks; any `..` step in one is refused. A dynamic segment is matched against
// directory listings, which never hold "..", so a refusal here is at worst cautious (`./a/../x` stays inside).
//
// 363-S1-2: the check runs in Harvey's own process before jscpd's timeout starts, so its work is bounded before fast-glob
// sees the pattern: 512 characters and at most 256 spellings. MEASURED 2026-11-27 with fast-glob 3.3.3's generateTasks at
// load 5: the worst 512-character shapes with 256 spellings took 0.5 to 48 ms; 4,096 spellings of about 1,000 characters
// took 4.4 s.
// The spelling bound is shared with the knip check (src/scan/glob-spelling-bound.ts, GitLab #2324).
const MAX_PATTERN_LENGTH = 512;

type GenerateTasks = (patterns: string[], options: { cwd: string; dot: boolean }) => Array<{ patterns: string[] }>;

/** The fast-glob copy jscpd's own @jscpd/finder loads, or undefined when resolving it fails. */
function jscpdFastGlob(): { generateTasks?: unknown; sync?: unknown; escapePath?: unknown } | undefined {
  try {
    const jscpdPackage = realpathSync.native(join(dirname(JSCPD_BIN), "..", "jscpd", "package.json"));
    const finder = createRequire(jscpdPackage).resolve("@jscpd/finder");
    return createRequire(finder)("fast-glob") as { generateTasks?: unknown; sync?: unknown; escapePath?: unknown };
  } catch {
    return undefined;
  }
}

/** fast-glob's generateTasks from the copy jscpd's own @jscpd/finder loads, or undefined when resolving it fails. */
function jscpdGenerateTasks(): GenerateTasks | undefined {
  const fastGlob = jscpdFastGlob();
  return typeof fastGlob?.generateTasks === "function" ? fastGlob.generateTasks as GenerateTasks : undefined;
}

/**
 * @jscpd/tokenizer (its format lookup, format list and tokenizer) and @jscpd/core (its mode functions), from the copies
 * jscpd's own @jscpd/finder loads, each undefined when resolving it fails. Resolved once: comparedTokens asks for both
 * for every file a clone names.
 */
function jscpdOwn(): { tokenizer?: Record<string, unknown>; core?: Record<string, unknown> } {
  if (jscpdOwnModules === undefined) {
    jscpdOwnModules = {};
    try {
      const jscpdPackage = realpathSync.native(join(dirname(JSCPD_BIN), "..", "jscpd", "package.json"));
      const finder = createRequire(jscpdPackage).resolve("@jscpd/finder");
      jscpdOwnModules.tokenizer = createRequire(finder)("@jscpd/tokenizer") as Record<string, unknown>;
      jscpdOwnModules.core = createRequire(finder)("@jscpd/core") as Record<string, unknown>;
    } catch {
      // What did not load stays undefined, and each caller answers for that.
    }
  }
  return jscpdOwnModules;
}
let jscpdOwnModules: { tokenizer?: Record<string, unknown>; core?: Record<string, unknown> } | undefined;

function jscpdTokenizer(): { getFormatByFile?: unknown; getSupportedFormats?: unknown; tokenize?: unknown } | undefined {
  return jscpdOwn().tokenizer;
}

// Formats @jscpd/tokenizer 4.2.6 reads with a tokenizer of its own before it reaches `tokenize` (createTokenMapBasedOnCode,
// dist/index.js:11920-11932): their tokens are not the ones `tokenize` gives.
const JSCPD_OWN_TOKENIZER: ReadonlySet<string> = new Set(["vue", "astro", "svelte", "markdown"]);

/**
 * GitLab #2457, #2464: the tokens jscpd compared in one file, for the clone quote's walk of two copies (CloneSource.compared).
 * They are jscpd's own: @jscpd/tokenizer's `tokenize` over the text under the format its getFormatByFile gives the name with
 * the client's tables, less the tokens @jscpd/core's own mode function leaves out, as createTokenMapBasedOnCode does
 * (dist/index.js:11934). Undefined, so that the quote hides what it has no partner for, when:
 *   - the client set an `ignorePattern`. Since GitLab #2474 jscpd's run reads every file with the patterns
 *     (src/scan/jscpd-primed.mjs), but they stay in the grammars of the module that read them, so reading them here would
 *     change the grammar for every later scan in this process; and quoting on such a reading is GitLab #2517, where three
 *     attempts on !437 each printed a value main hid.
 *   - the format has a tokenizer of its own, the modules did not load, tokenizing throws, or a token does not lie where it
 *     says (each token's text is checked against the file at its range).
 * The cost is what jscpd already spent: the same tokenizer over the same text, inside the run this process waited for.
 */
function comparedTokens(name: string, text: string, how: CloneComparison): readonly ComparedToken[] | undefined {
  if (how.ignorePattern.length > 0) return undefined;
  const { tokenizer, core } = jscpdOwn();
  if (typeof tokenizer?.getFormatByFile !== "function" || typeof tokenizer.tokenize !== "function" || typeof core?.getModeHandler !== "function") return undefined;
  try {
    const format = (tokenizer.getFormatByFile as (name: string, exts: unknown, names: unknown) => string | undefined)(name, how.formatsExts, how.formatsNames);
    if (format === undefined || JSCPD_OWN_TOKENIZER.has(format)) return undefined;
    const keeps = (core.getModeHandler as (mode: string) => (token: ComparedToken) => boolean)(how.mode);
    const tokens = (tokenizer.tokenize as (code: string, format: string) => ComparedToken[])(text, format);
    if (!tokens.every((token) => typeof token.value === "string" && text.startsWith(token.value, token.range[0]) && token.range[1] === token.range[0] + token.value.length)) return undefined;
    return tokens.filter((token) => keeps(token));
  } catch {
    return undefined;
  }
}

/**
 * Whether a listed name, links followed, is a file whose real path is inside the scan directory (GitLab #2446: a link out
 * of the target is not read). True when realpath throws for it (GitLab #2469): the file stays listed, its read fails,
 * and every clone is hidden, where dropping it would leave its values unchecked.
 */
function insideTarget(scanDir: string, name: string): boolean {
  // GitLab#4079: not resolved, and listed like a name realpath throws for, since its read is refused too.
  if (isCostlyLink(join(scanDir, name))) return true;
  let real: string;
  try {
    real = realpathSync.native(join(scanDir, name));
  } catch {
    return true;
  }
  const inside = relative(scanDir, real);
  return inside !== ".." && !inside.startsWith(`..${sep}`) && !isAbsolute(inside);
}

/**
 * GitLab #2446: the credential-named files jscpd was asked to consider, before it drops one for its size or line limit:
 * the same file list its finder builds (getFilesToDetect in @jscpd/finder 4.3.0, read for this), from the same ignore
 * entries as they reach it (resolveIgnorePattern in jscpd's options, then the finder's own spellings), the same pattern
 * and link rule, through the same fast-glob, and its format step (skipNotSupportedFormats: @jscpd/tokenizer's
 * getFormatByFile with the client's formatsExts and formatsNames, kept when the format is in the client's `format`, every
 * supported format when it sets none). A file the target's rules, the client's ignore, pattern or format setting, or
 * Harvey's globs left out is not in it (credentialFilesIgnoredByTarget lists the target's rules' share), so "considered
 * and not compared" means over the limits (or under the minimum), and the listing walks only what jscpd walked; a name whose real path (a link followed) is outside
 * the target is dropped, since the read refuses it and that must not hide every clone; a name realpath throws for is kept,
 * so its failed read hides every clone. Undefined when that fast-glob or the tokenizer fails to load or
 * the listing throws (a folder made unreadable after jscpd's run, a throw in the name rule): runJscpd then records the
 * listing as failed, and every literal of every clone quoted from its files is hidden (GitLab #2469: no list here turned
 * that hiding off for the whole target, with nothing in the report).
 */
function credentialFilesInTarget(scanDir: string, configDir: string, honoured: Record<string, unknown>, ignore: readonly string[]): string[] | undefined {
  try {
    return credentialFileListing(scanDir, configDir, honoured, ignore, { followSymbolicLinks: honoured.noSymlinks !== true })?.filter((name) => insideTarget(scanDir, name));
  } catch {
    return undefined;
  }
}

/**
 * The credential-named files of jscpd's own walk over `ignore` (see credentialFilesInTarget): its fast-glob, pattern and
 * format step, with `glob` added to the fast-glob options. GitLab #2498: plain dotenv files and credential-named JSONC files
 * too, which have no jscpd format but are read for their values (453-R5-2); runJscpd keeps them out of the list of files
 * jscpd was asked to consider. Undefined when that fast-glob or the tokenizer fails to load; a throw from the walk reaches
 * the caller.
 */
function credentialFileListing(scanDir: string, configDir: string, honoured: Record<string, unknown>, ignore: readonly string[], glob: object): string[] | undefined {
  const fastGlob = jscpdFastGlob(), tokenizer = jscpdTokenizer();
  if (typeof fastGlob?.sync !== "function" || typeof tokenizer?.getFormatByFile !== "function" || typeof tokenizer.getSupportedFormats !== "function") return undefined;
  const formats = Array.isArray(honoured.format) ? honoured.format as string[] : (tokenizer.getSupportedFormats as () => string[])();
  const formatOf = tokenizer.getFormatByFile as (name: string, exts: unknown, names: unknown) => string | undefined;
  const pattern = typeof honoured.pattern === "string" && honoured.pattern !== "" ? honoured.pattern : "**/*";
  const found = (fastGlob.sync as (patterns: string[], options: object) => string[])(
    [`./${pattern}`],
    { ignore: ignoreSpellings(scanDir, configDir, ignore), onlyFiles: true, dot: true, absolute: false, cwd: scanDir, ...glob },
  );
  return found.map((name) => name.replace(/^\.\//, "")).filter((name) => {
    const format = formatOf(name, honoured.formatsExts, honoured.formatsNames);
    // 453-S1-1: a dotenv-shaped name jscpd reads as source (`secrets/.env.ts`) is a credential-named file like any other.
    return format === undefined ? dotenvFileName(name) || (credentialFileName(name) && /\.jsonc$/i.test(name)) : credentialFileName(name) && formats.includes(format);
  }).sort();
}

/**
 * 453-R2-1, 453-R3-1, 453-S3-2: the gitignored listing walks without the target's rules and drops what jscpd was asked to
 * consider, and jscpd's ignore entries have no negation, so a dotenv file git keeps (`.env*` then `!.env.example`, a
 * nested .gitignore's `!.env`, a tracked file) was listed as gitignored and read as a secret file. A listed name with no
 * jscpd format (a plain dotenv file, and 453-R6-1 a JSONC file: jscpd never compares either, so the listing only decides
 * template or secret) is dropped only when git itself, asked in the target's
 * checkout, does not list it among the untracked files its ignore rules leave out: git applies its own precedence (nested
 * .gitignore files, .git/info/exclude, an excluded parent folder, anchored and folder-only patterns). When the target is
 * no git checkout, or git is missing or refuses, every name is kept and read, as one git did not confirm (`unconfirmed`):
 * reading a file git keeps only hides more, and M4-CRED-00 does not say the .gitignore leaves it out (453-R4-1). So is
 * every name when the scanned folder is not the top of the checkout git finds (453-R5-1): from a parent checkout, git
 * applies rules that are not the project's, and one that ignores the folder holding the target ignores every file in it.
 */
function withoutFilesGitKeeps(ignored: IgnoredCredentialFiles, scanDir: string, honoured: Record<string, unknown>): IgnoredCredentialFiles {
  const plain = (ignored.files ?? []).filter((name) => jscpdFormatOf(name, honoured) === undefined);
  if (plain.length === 0) return ignored;
  let leftOut: Set<string>;
  try {
    const top = runClientGit(scanDir, ["rev-parse", "--show-toplevel"], { timeout: 10_000, stderr: "ignore" }).trim();
    if (realpathSync.native(top).normalize("NFC") !== realpathSync.native(scanDir).normalize("NFC")) return { ...ignored, unconfirmed: plain };
    const args = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", ...plain.map((name) => `:(literal)${name}`)];
    // 453-S4-2: git may spell a name in another Unicode form than the folder listing (core.precomposeunicode on macOS
    // prints NFC for a name stored in NFD), so both sides are compared in NFC.
    leftOut = new Set(runClientGit(scanDir, args, { timeout: 10_000, stderr: "ignore" }).split("\0").filter(Boolean).map((name) => name.normalize("NFC")));
  } catch {
    // 453-R4-1: read all the same, and named as not confirmed by git, never as files the .gitignore leaves out.
    return { ...ignored, unconfirmed: plain };
  }
  return { ...ignored, files: ignored.files!.filter((name) => !plain.includes(name) || leftOut.has(name.normalize("NFC"))) };
}

/** jscpd's format of `name` under the client's tables; undefined when it has none (or the tokenizer fails to load). */
function jscpdFormatOf(name: string, honoured: Record<string, unknown>): string | undefined {
  const formatOf = jscpdTokenizer()?.getFormatByFile as ((name: string, exts: unknown, names: unknown) => string | undefined) | undefined;
  return typeof formatOf === "function" ? formatOf(name, honoured.formatsExts, honoured.formatsNames) : undefined;
}

/** The ignore entries of jscpd's configuration file as its finder hands them to fast-glob (resolveIgnorePattern, then the finder's spellings). */
function ignoreSpellings(scanDir: string, configDir: string, ignore: readonly string[]): string[] {
  const resolved = ignore.map((entry) => {
    if (isAbsolute(entry) || entry.startsWith("**/")) return entry;
    const absolute = resolve(configDir, entry);
    const inside = relative(scanDir, absolute);
    return inside.startsWith("..") ? absolute : inside;
  });
  return resolved.flatMap((entry) => isAbsolute(entry) || entry.startsWith("**/") ? [entry] : [...new Set([entry, join(".", entry), resolve(scanDir, ".", entry)])]);
}

/**
 * GitLab #2455: folders that hold a tool's copy of the project, its build output or its dependencies. A credential-named
 * file that the target's .gitignore keeps from jscpd is not read in them, because the copies there repeat the project's
 * own strings: a gitignored `.stryker-tmp` sandbox blanked every preview of the ATC working tree, and the operator's
 * middle ground on !409 round 3 already left out dist, build, .next, .venv, node_modules and .git (MEASURED by !409's
 * round-3 reviews, 409-R3-1). A folder holding its own `.git` entry (a nested checkout, an agent worktree) is left out by
 * boundedGlobFileSystem, and the inventory's output, temp and dependency folders by the run's own ignore entries.
 */
const TOOL_COPY_GLOBS: readonly string[] = [
  ".stryker-tmp", "coverage", ".nyc_output", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", ".turbo", ".vercel",
  ".venv", "venv", ".tox", "__pycache__", "vendor", "target", "bin", "obj", ".pnpm-store", ".cache",
].map((name) => `**/${name}/**`);

// GitLab #2455, #3194 (operator ruling 2026-12-20): the walk of the target's gitignored files ends on a count of entries, so the
// same project always gives the same M4 status. The time limit is only a safety net for a walk that hangs (a stalled
// network folder); a walk it stops is a failed step and its row says so. MEASURED 2026-12-20 (load average under 5): the walk
// read 385 entries of targets/sample-app, 1,633 of targets/calibration, 3,832 of an ATC working tree and 22,118 of an AoP
// working tree, at about 110 entries a millisecond, so the entry limit is about 4.5 times the largest of them and the time
// limit about 60 times the time the entry limit takes.
const IGNORED_LISTING_LIMITS = { entries: 100_000, milliseconds: 60_000 };

/**
 * GitLab #2455: the credential-named files that the target's .gitignore or .git/info/exclude kept from jscpd, and nothing
 * else did: the files of jscpd's own walk (credentialFileListing) over the run's ignore entries without the target's
 * rules, plus TOOL_COPY_GLOBS, less the files jscpd was asked to consider (`considered`). So the client's jscpd ignore,
 * pattern and format settings, Harvey's own globs and the inventory's exclusions still leave a file out (operator ruling
 * 2026-12-02: files the client's jscpd configuration leaves out are not read).
 *
 * Two passes. The walk prunes by `walkIgnore` (the client's entries and Harvey's own globs) and TOOL_COPY_GLOBS; the few
 * credential-named files it leaves are then held, as fast-glob static patterns, to `contextIgnore` as well (the
 * inventory's entries). fast-glob tests every entry it walks against every ignore pattern, and the inventory can name
 * thousands of files: on the carbon pin, 4,174 inventory entries took the walk of 6,928 entries from 510 ms to 19 s
 * (MEASURED 2026-12-02, load average 6-7). The walk follows no link, skips a folder it may not read (named in
 * `unreadable`), reads a folder holding its own `.git` as empty, and stops at `limits`; a stopped walk, or one whose
 * modules did not load or that threw, lists no file at all.
 */
function credentialFilesIgnoredByTarget(
  scanDir: string, configDir: string, honoured: Record<string, unknown>, walkIgnore: readonly string[], contextIgnore: readonly string[],
  considered: readonly string[], limits: { entries: number; milliseconds: number }, now?: () => number,
): IgnoredCredentialFiles {
  const bounded = boundedGlobFileSystem(scanDir, limits, now);
  const known = new Set(considered);
  let listed: string[] | undefined;
  try {
    const walked = credentialFileListing(scanDir, configDir, honoured, [...walkIgnore, ...TOOL_COPY_GLOBS], { followSymbolicLinks: false, suppressErrors: true, fs: bounded.fs })?.filter((name) => !known.has(name));
    listed = walked === undefined || walked.length === 0 || contextIgnore.length === 0 ? walked : heldToIgnore(scanDir, configDir, walked, [...walkIgnore, ...contextIgnore, ...TOOL_COPY_GLOBS]);
  } catch {
    listed = undefined;
  }
  const unreadable = [...bounded.listing.unreadable].sort();
  if (bounded.listing.stopped !== undefined) return { unlisted: bounded.listing.stopped, limits, unreadable };
  if (listed === undefined) return { unlisted: "unavailable", unreadable };
  return { files: listed, unreadable };
}

/** The `names` that jscpd's fast-glob, given each as a static pattern, keeps under `ignore`; undefined when it fails to load. */
function heldToIgnore(scanDir: string, configDir: string, names: readonly string[], ignore: readonly string[]): string[] | undefined {
  const fastGlob = jscpdFastGlob();
  if (typeof fastGlob?.sync !== "function" || typeof fastGlob.escapePath !== "function") return undefined;
  const escape = fastGlob.escapePath as (path: string) => string;
  const kept = new Set((fastGlob.sync as (patterns: string[], options: object) => string[])(
    names.map((name) => `./${escape(name)}`),
    { ignore: ignoreSpellings(scanDir, configDir, ignore), onlyFiles: true, dot: true, absolute: false, cwd: scanDir, followSymbolicLinks: false, suppressErrors: true },
  ).map((name) => name.replace(/^\.\//, "")));
  return names.filter((name) => kept.has(name));
}

function refuseUnusableClientPattern(pattern: string): void {
  const refuse = (why: string): never => {
    throw new JscpdConfigRefusal(`the jscpd pattern ${quotedHead(pattern)} ${why}, so the duplication pass was not run; write it relative to the project root, or remove it, in ${WHERE_CONFIGURED}`);
  };
  if (pattern.length > MAX_PATTERN_LENGTH) refuse(`is ${pattern.length} characters long, over the ${MAX_PATTERN_LENGTH}-character limit this scan applies`);
  if (pattern.includes("\\")) refuse("holds a backslash, which this scan does not apply");
  // jscpd would read "./" + "/x" as "./x", inside the target: not what the client wrote, so not applied.
  if (pattern.startsWith("/") || /^[A-Za-z]:/.test(pattern)) refuse("is an absolute path, which this scan does not apply");
  // braces skips U+00A0 and U+FEFF while parsing, so "1.<U+00A0>.9" inside a brace is a range to it.
  if (pattern.replace(/[\u00a0\ufeff]/g, "").includes("..")) refuse('holds "..", which this scan does not apply');
  if (braceSpellingBound(pattern) > MAX_PATTERN_SPELLINGS) {
    throw new JscpdConfigRefusal(`the jscpd pattern ${quotedHead(pattern)} can expand to more than ${MAX_PATTERN_SPELLINGS} spellings, the most this scan checks, so the duplication pass was not run; use fewer or shorter brace lists in ${WHERE_CONFIGURED}`);
  }
  const generateTasks = jscpdGenerateTasks();
  let spellings: string[] | undefined;
  try {
    spellings = generateTasks?.([`./${pattern}`], { cwd: ".", dot: true }).flatMap((task) => task.patterns);
  } catch {
    spellings = undefined;
  }
  if (!spellings) refuse("could not be checked against the duplication engine's own pattern handling");
  if (spellings!.some((spelling) => spelling.split("/").includes(".."))) refuse("reaches outside the scanned folder once the duplication engine expands it");
}

/** What runJscpd hands jscpd from the client's configuration, and the client's settings it did not apply (GitLab #2316). */
function jscpdClientSettings(targetConfig: Record<string, unknown>): { honoured: Record<string, unknown>; notApplied: string[] } {
  const honoured: Record<string, unknown> = {};
  const notApplied: string[] = [];
  for (const [key, value] of Object.entries(targetConfig)) {
    if (key === "ignore") continue;
    const rule = Object.hasOwn(JSCPD_HONOURED, key) ? JSCPD_HONOURED[key] : undefined;
    if (!rule) {
      notApplied.push(key);
      continue;
    }
    if (rule.ignoredByJscpd?.when(value)) {
      notApplied.push(key);
      honoured[key] = rule.ignoredByJscpd.inPlace;
      continue;
    }
    if (!rule.accepts(value)) {
      throw new JscpdConfigRefusal(`the jscpd setting ${quotedHead(key)} is ${quotedHead(value)}, not ${rule.expects}, so the duplication pass was not run; correct or remove it in ${WHERE_CONFIGURED}`);
    }
    if (key === "pattern") refuseUnusableClientPattern(value as string);
    honoured[key] = rule.normalize ? rule.normalize(value) : value;
  }
  return { honoured, notApplied: notApplied.sort() };
}

/** Every file name jscpd's report carries: the clones' files and the per-file statistics it read. */
function reportedFiles(report: JscpdReport): string[] {
  const formats = (report.statistics as { formats?: Record<string, { sources?: Record<string, unknown> }> }).formats ?? {};
  return [
    ...report.duplicates.flatMap((dup) => [dup.firstFile.name, dup.secondFile.name]),
    ...Object.values(formats).flatMap((format) => Object.keys(format.sources ?? {})),
  ];
}

// A SyntaxError's message quotes the client's file (GitLab#3712).
function configFailure(err: unknown): string {
  if (err instanceof SyntaxError) return "not valid JSON";
  return err instanceof Error ? err.message : String(err);
}

function readJscpdConfig(dir: string): Record<string, unknown> {
  let packageConfig: Record<string, unknown> = {};
  let fileConfig: Record<string, unknown> = {};
  const packagePath = join(dir, "package.json");
  try {
    const pkg = JSON.parse(readRegularFileText(packagePath)) as { jscpd?: unknown };
    if (pkg.jscpd !== undefined) {
      if (typeof pkg.jscpd !== "object" || pkg.jscpd === null || Array.isArray(pkg.jscpd)) throw new Error("package.json#jscpd is not an object");
      packageConfig = pkg.jscpd as Record<string, unknown>;
    }
  } catch (err) {
    if (existsSync(packagePath)) throw new Error(`Invalid package.json while reading jscpd configuration: ${configFailure(err)}`);
  }
  const filePath = join(dir, ".jscpd.json");
  if (existsSync(filePath)) {
    try {
      const parsed: unknown = JSON.parse(readRegularFileText(filePath));
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("configuration root is not an object");
      fileConfig = parsed as Record<string, unknown>;
    } catch (err) {
      throw new Error(`Invalid .jscpd.json: ${configFailure(err)}`);
    }
  }
  return { ...packageConfig, ...fileConfig };
}

// GitLab #2315: jscpd 4.3.0's own .gitignore handling reads more than the target. @jscpd/finder (collectGitignorePatterns)
// walks from the scan root up to the first folder holding `.git` and applies every `.gitignore` on the way, then applies
// the file `git config --global core.excludesFile` names for the operator. MEASURED on main 933480f09 through runJscpd:
// two identical files measured 50%; with a global excludes file naming one of them, or a `.gitignore` naming one in the
// target's parent folder, 0% over one file. So jscpd's own handling is turned off (`gitignore: false`), and the target's
// own rules are handed to it as ignore entries: its `.gitignore`, converted as jscpd's src/init/ignore.ts converts the
// one in its cwd, and its `.git/info/exclude`, converted as @jscpd/finder converts a repository's. Those are the two
// sets jscpd applied for a target at a repository root, so such a target measures as it did before.

// jscpd 4.3.0's convertGitignorePatternToGlob, for a trimmed line that is not a comment.
function gitignoreGlobs(line: string): string[] {
  if (line.startsWith("!")) return gitignoreGlobs(line.slice(1)).map((glob) => `!${glob}`);
  const rooted = line.startsWith("/");
  let pattern = rooted ? line.slice(1) : line;
  if (pattern.endsWith("/")) pattern = pattern.slice(0, -1);
  if (rooted || pattern.startsWith("**/")) return [pattern, `${pattern}/**`];
  if (pattern.includes("/")) return [pattern, `${pattern}/**`, `**/${pattern}`, `**/${pattern}/**`];
  return [`**/${pattern}`, `**/${pattern}/**`];
}

// @jscpd/finder 4.3.0's gitignoreLineToGlobs, for a line of the repository root `base`'s .git/info/exclude.
function excludeGlobs(line: string, base: string): string[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return [];
  if (trimmed.startsWith("!")) return excludeGlobs(trimmed.slice(1), base).map((glob) => `!${glob}`);
  const rooted = trimmed.startsWith("/");
  let pattern = rooted ? trimmed.slice(1) : trimmed;
  if (pattern.endsWith("/")) pattern = pattern.slice(0, -1);
  if (!rooted && !pattern.includes("/")) return [`**/${pattern}`, `**/${pattern}/**`];
  const glob = `${base.replace(/\\/g, "/")}/${pattern}`;
  return [glob, `${glob}/**`];
}

/** The target's own ignore rules as jscpd would have applied them, read only from inside the target. */
function targetIgnoreRules(scanDir: string): string[] {
  const read = (file: string): string => {
    const path = join(scanDir, file);
    if (!existsSync(path)) return "";
    try {
      return readFileInside(scanDir, path);
    } catch (err) {
      if (err instanceof RefusedTargetFileError) throw new JscpdConfigRefusal(`the project's ${file} is not a regular file inside the scanned folder, so the duplication pass was not run; replace it with a regular file or remove it`);
      throw err;
    }
  };
  const gitignoreLines = read(".gitignore").split("\n").map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
  return [
    ...gitignoreLines.flatMap(gitignoreGlobs),
    ...read(".git/info/exclude").split("\n").flatMap((line) => excludeGlobs(line, scanDir)),
  ];
}

// jscpd resolves a relative ignore entry of its configuration file against the file's folder and writes the result back
// relative to its cwd (the target). A rule written from the configuration's folder to the target therefore reaches
// fast-glob as the conversion wrote it. Joined as text, not with path.join: a backslash in a .gitignore line escapes a
// glob character and stays one.
function ruleThroughConfig(configDir: string, targetDir: string, glob: string): string {
  if (isAbsolute(glob) || glob.startsWith("**/")) return glob;
  return `${relative(configDir, targetDir)}/${glob}`;
}

/** jscpd's report, and the client's jscpd settings this run did not apply, for the deliverable to name (GitLab #2316). */
export type JscpdRun = JscpdReport & { settingsNotApplied: readonly string[] };

export function runJscpd(dir: string, opts: JscpdRunOptions): JscpdRun {
  // A caller's own program (tests pass a script) is started as it is.
  const [bin, lead]: [string, string[]] = opts.jscpdBin !== undefined ? [opts.jscpdBin, []] : [process.execPath, [JSCPD_PRIMED]];
  // Keep the config coordinate and child cwd in the same canonical namespace. macOS exposes
  // tmpdir as /var/... while a child reports /private/var/...; mixing those aliases makes jscpd's
  // config-relative resolver treat a target-contained ignore as external and absolutize it.
  const scanDir = realpathSync.native(dir);
  const outDir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-jscpd-")));
  try {
    const targetConfig = readJscpdConfig(dir);
    const configuredIgnore = targetConfig.ignore;
    if (configuredIgnore !== undefined && (!Array.isArray(configuredIgnore) || configuredIgnore.some((value) => typeof value !== "string"))) {
      throw new Error("Invalid jscpd ignore configuration: expected an array of strings");
    }
    const targetIgnore = configuredIgnore as string[] | undefined ?? [];
    targetIgnore.forEach(refuseUnusableClientIgnore);
    const { honoured, notApplied } = jscpdClientSettings(targetConfig);
    // The client's own `gitignore: false` still turns the target's rules off, as it did in jscpd.
    const targetRules = honoured.gitignore === false ? [] : targetIgnoreRules(scanDir);
    const configPath = join(outDir, "jscpd.harvey.json");
    // jscpd first resolves non-** ignore entries relative to the CONFIG FILE, which lives in our
    // temporary report directory, so a target-relative entry is anchored at the scan directory
    // (anchoredIgnore); a client entry is rebased into the config's coordinate as on main
    // (ignoreRelativeToTemporaryConfig). Absolute and leading-** patterns already carry their own
    // coordinate/any-depth semantics.
    const clientAndHarveyIgnore = [
      ...targetIgnore.map((glob) => ignoreRelativeToTemporaryConfig(outDir, scanDir, glob)),
      ...JSCPD_IGNORE_GLOBS.map((glob) => anchoredIgnore(scanDir, glob)),
    ];
    const contextIgnore = (opts.ignoreGlobs ?? []).map((glob) => anchoredIgnore(scanDir, glob));
    const contextPruning = (opts.ignoreGlobs ?? []).flatMap((glob) => pruningIgnore(outDir, scanDir, glob) ?? []);
    const ignoreEntries = [...new Set([
      ...clientAndHarveyIgnore,
      ...contextIgnore,
      ...contextPruning,
      ...targetRules.map((glob) => ruleThroughConfig(outDir, scanDir, glob)),
    ])];
    writeFileSync(configPath, JSON.stringify({
      ...honoured,
      ...JSCPD_HARVEY_VALUES,
      gitignore: false,
      ignore: ignoreEntries,
    }));
    // --threshold 100 overrides any client .jscpd.json so the scan never exits
    // non-zero on us — we want the raw report, not jscpd's own pass/fail gate.
    // JSCPD_IGNORE_GLOBS excludes generated/vendored/demo paths (M4-N-GENERATED, issue #72;
    // extended per #232) that aren't hand-maintained duplication.
    //
    // #948 (root-caused by instrumenting jscpd 4.2.5 + @jscpd/finder/fast-glob directly against a
    // real clone of documenso, the #931 repro): TWO cwd/path-relativity bugs compounded into the
    // "empty file list at some absolute paths" symptom.
    //  1. jscpd resolves its `.jscpd.json` auto-discovery AND (separately, via its own
    //     src/init/ignore.ts — a second, less-anchored .gitignore reader than the one
    //     @jscpd/finder uses for the scanned dir itself) a `.gitignore` at `process.cwd()` of the
    //     CHILD PROCESS — not the `dir` argument. Without an explicit `cwd`, the child inherits
    //     whatever cwd the calling Node process has (typically Harvey's own repo root), so it can
    //     pick up the WRONG repo's config/gitignore entirely. Fixed by `cwd: dir` below.
    //  2. Independent of (1): when the scanned PATH ITSELF is an absolute string, fast-glob (inside
    //     @jscpd/finder's getFilesToDetect) matches every gitignore-derived ignore glob against the
    //     FULL ABSOLUTE PATH, not path-relative-to-the-scan-root. A gitignore entry with no slash
    //     (e.g. documenso's own "tmp") is — CORRECTLY, per git's own semantics for a bare name —
    //     converted to an ANY-DEPTH "**/tmp/**" glob. Once matched against the full absolute path,
    //     that glob also matches any ANCESTOR directory literally named "tmp" — which is exactly
    //     what a scratch clone under `/tmp` (Linux's `os.tmpdir()`; macOS's is `/var/folders/.../T`,
    //     which is why this reproduced on ubuntu-latest but not on the one measured macOS run under
    //     a shallow scratch path, #931) sits inside — silently excluding the ENTIRE scanned tree.
    //     MEASURED: `getFilesToDetect({ path: [absoluteDir], gitignore: true, absolute: true })`
    //     against a real documenso clone under a `tmp`-prefixed scratch path returns 0 files;
    //     the identical call with `path: ["."]` (cwd already pinned to the scan root) returns 2334.
    //     Fixed by scanning "." instead of the absolute `dir` (cwd: dir anchors it) — fast-glob then
    //     matches everything relative-to-scan-root, so an ignore glob can only match WITHIN the
    //     scanned tree, never an ancestor directory of wherever that tree happens to be checked out.
    execFileSync(
      bin,
      [...lead, ".", "--config", configPath, "--reporters", "json", "--output", outDir, "--threshold", "100", "--silent", "--noTips"],
      { cwd: scanDir, stdio: ["ignore", "ignore", "pipe"], timeout: opts.timeoutMs, killSignal: "SIGKILL" },
    );
    const reportPath = join(outDir, "jscpd-report.json");
    // #505: per-workspace scopes surface a case a whole-repo run rarely hit — a workspace with
    // fewer than 2 comparable source files. jscpd exits 0 but writes NO report file at all (there
    // was nothing to compare), which is a clean zero-duplicates scan, not a coverage gap.
    // #931: that same missing-report shape is indistinguishable from "jscpd analysed nothing" —
    // the caller's source-file count walks the same skip rules JSCPD_IGNORE_GLOBS encode, so it's a
    // reasonable proxy for whether this scope actually had anything to compare, independent of
    // jscpd's own file discovery. jscpdAnalysedNothingReason throws that distinction; a thrown
    // reason here is caught by the caller's try/catch and folded into its gap disclosure — partial
    // with a reason, never a silent clean 0%.
    if (!existsSync(reportPath)) {
      const reason = jscpdAnalysedNothingReason(opts.sourceFileCount());
      if (!reason) return { statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 0 } }, duplicates: [], settingsNotApplied: notApplied };
      throw new Error(reason);
    }
    const report = JSON.parse(readFileSync(reportPath, "utf8")) as JscpdReport;
    // GitLab #2316: the settings above keep jscpd inside the target; this keeps anything it read from outside, by a route
    // they did not foresee, out of the deliverable. The file is not named: its path is the operator's, not the client's.
    if (reportedFiles(report).some((name) => {
      const inside = relative(scanDir, resolve(scanDir, name));
      return inside === ".." || inside.startsWith(`..${sep}`) || isAbsolute(inside);
    })) {
      throw new JscpdConfigRefusal("the jscpd duplication engine reported a file outside the scanned folder, so its result was not used and the duplication pass is not assessed");
    }
    // jscpd (now scanning "." from cwd: dir, #948) reports paths relative to the scan root already
    // in most cases, but normalize defensively: resolve against `dir` explicitly (not the ambient
    // process.cwd(), which need not equal `dir` — the exact class of bug this fix removes) so the
    // report never leaks local filesystem layout regardless of which form jscpd emits.
    for (const dup of report.duplicates) {
      dup.firstFile.name = relative(scanDir, resolve(scanDir, dup.firstFile.name));
      dup.secondFile.name = relative(scanDir, resolve(scanDir, dup.secondFile.name));
    }
    // GitLab #2457, #2464: how this run compared its clones, on each of them, so a merge of runs keeps each run's own.
    // The values are the ones written to jscpd above, with its defaults where the client set none (@jscpd/core
    // getDefaultOptions; Detector reads `minTokens || 50`).
    const compared: CloneComparison = {
      mode: typeof honoured.mode === "string" ? honoured.mode : "mild",
      ignoreCase: honoured.ignoreCase === true,
      minTokens: typeof honoured.minTokens === "number" && honoured.minTokens > 0 ? honoured.minTokens : 50,
      ignorePattern: Array.isArray(honoured.ignorePattern) ? honoured.ignorePattern as string[] : [],
      formatsExts: honoured.formatsExts,
      formatsNames: honoured.formatsNames,
    };
    for (const dup of report.duplicates) dup.compared = compared;
    // GitLab #2446: the target's credential-named files, listed once jscpd's run is over. GitLab #2498: a dotenv file the
    // walk lists is no file jscpd was asked to consider (it has no format), so it is left out here and is read only when
    // the target's own rules keep it out.
    const listed = credentialFilesInTarget(scanDir, outDir, honoured, ignoreEntries);
    const credentialFiles = listed?.filter((name) => jscpdFormatOf(name, honoured) !== undefined);
    // GitLab #2455: the ones only the target's own rules kept from jscpd. With no such rule there are none to walk for.
    const ignoredByTarget = listed === undefined ? undefined
      : targetRules.length === 0 ? { files: [], unreadable: [] }
      : withoutFilesGitKeeps(credentialFilesIgnoredByTarget(scanDir, outDir, honoured, clientAndHarveyIgnore, contextIgnore, listed, opts.ignoredListingLimits ?? IGNORED_LISTING_LIMITS, opts.ignoredListingClock), scanDir, honoured);
    const clientExcludes = [...(targetIgnore.length > 0 ? ["ignore"] : []), ...["pattern", "format", "formatsExts", "formatsNames"].filter((key) => honoured[key] !== undefined && !notApplied.includes(key))];
    return {
      ...report,
      settingsNotApplied: notApplied,
      ...(credentialFiles !== undefined ? { credentialFilesInTarget: credentialFiles } : { credentialFilesUnlisted: true as const }),
      ...(ignoredByTarget !== undefined ? { credentialFilesIgnoredByTarget: ignoredByTarget } : {}),
      credentialCheckClientExcludes: clientExcludes,
    };
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
}

/**
 * Reads the files a clone names, for the clone's quoted text (GitLab #2400): a regular file whose real path is inside
 * `dir`, through readFileInside, and nothing else. A name that leaves `dir`, a link out of it, a FIFO, a file that has
 * gone or that this process may not read gives undefined, and the clone's text is then judged on its own, as it was
 * before files were read. A file over CLONE_FILE_LIMIT is reported as too large without being read.
 */
export function cloneSourceIn(dir: string): CloneSource {
  const source: CloneSource = (name) => {
    try {
      const path = resolve(dir, name);
      const size = statSafe(path)?.size;
      if (size === undefined) return undefined;
      return size > CLONE_FILE_LIMIT ? { tooLarge: true } : { text: readFileInside(dir, path) };
    } catch {
      return undefined;
    }
  };
  source.compared = comparedTokens;
  return source;
}

/**
 * Files jscpd itself reads from the scan root and every directory it walks, as rules: a link out of the target under one
 * of these names would change which client files are compared, so the inventory's source-alias gap for it must keep M4
 * ungraded (GitLab #2254, 361-R1-1). The target's `.gitignore` is read for jscpd by runJscpd (GitLab #2315).
 */
export function isJscpdRuleFile(path: string): boolean {
  return [".gitignore", ".jscpdignore", ".jscpd.json"].includes(path.split("/").at(-1) ?? path);
}

/**
 * What a client reads when runJscpd threw (GitLab #2253, 361-R1-4), one true sentence per kind of failure: did not start
 * (a missing or non-executable binary), killed by us for time, ended by a signal, a non-zero exit, a report that is not
 * JSON, Harvey's own refusal of a client entry (shown as written), or a file-system error with its path written relative
 * to `dir`. jscpd's own stderr is shown only when it names no absolute path (foreignText withholds it whole otherwise: a
 * path can sit anywhere in prose, client-path-text.ts); the command line execFileSync puts in its message never is. The
 * raw error stays with the caller's operator log.
 */
export function jscpdFailureReason(err: unknown, dir: string, timeoutSeconds?: number): string {
  if (err instanceof JscpdConfigRefusal) return err.message;
  if (err instanceof SyntaxError) return "the jscpd duplication engine wrote a report that is not valid JSON";
  const failure = err as { code?: unknown; status?: unknown; signal?: unknown; stderr?: Buffer | string } | null;
  if (failure !== null && typeof failure === "object") {
    // Only an error from launching or timing the jscpd child carries a `spawn...` syscall (execFileSync's spawnSync). Any
    // other ENOENT or EACCES (a missing temp folder, a target that has gone) is a file-system error of Harvey's own and
    // falls through to errorCause below (361-R2-1).
    const launch = typeof (failure as { syscall?: unknown }).syscall === "string" && (failure as { syscall: string }).syscall.startsWith("spawn");
    if (launch && failure.code === "ETIMEDOUT") return `the jscpd duplication engine did not complete${timeoutSeconds === undefined ? "" : ` within ${timeoutSeconds}s`} and was stopped`;
    if (launch && failure.code === "ENOENT") return "the jscpd duplication engine is not installed on the machine that ran this scan";
    if (launch && typeof failure.code === "string") {
      return `the jscpd duplication engine could not be started on the machine that ran this scan (${/^[A-Z][A-Z0-9_]*$/.test(failure.code) ? failure.code : "spawn error"})`;
    }
    if ("status" in failure && "stderr" in failure) {
      const ended = typeof failure.status === "number" ? `exited with status ${failure.status}` : `was ended by signal ${String(failure.signal)}`;
      const lead = `the jscpd duplication engine ${ended}`;
      const stderr = failure.stderr?.toString().trim();
      return stderr ? foreignText(stderr, lead) : lead;
    }
  }
  return renderClientText(errorCause(err), reportFrame(dir));
}

/**
 * The line a CLI writes to its own stderr when jscpd fails, so a failure can be diagnosed from what jscpd printed (its
 * stderr, or the command line when it printed none). It is for the operator's log only: never the scorecard, a finding
 * or any client artifact, which take jscpdFailureReason (361-R1-4).
 */
export function jscpdOperatorLine(err: unknown): string {
  const e = err as { stderr?: Buffer | string; message?: string } | null;
  const detail = (e?.stderr ? e.stderr.toString() : undefined) || e?.message || String(err);
  return `  jscpd's own output: ${detail.trim().slice(0, 300)}`;
}

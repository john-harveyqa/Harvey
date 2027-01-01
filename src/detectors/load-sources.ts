// Shared source-file loader for the static AST detector passes: walks a target tree and
// returns SourceInput[] for the detector modules. Extracted from src/cli/static-detect.ts
// when the M6 free-tier indicator pass (#267) made runMechanicalScan a second consumer.

import { realpathSync } from "node:fs";
import { relative, resolve, sep } from "node:path";
import { isUnreadablePathError, readBytesInside, readEntriesSafe, readFileInside, RefusedTargetFileError, WalkedFolders } from "../fs-walk.js";
import { productSourceInventoryForTarget, type ProductSourceInventory } from "../source-inventory.js";
import type { SourceInput } from "./common.js";
import { folderLinkLeavesTarget } from "../scan/folder-link-outside-target.js";
import { jsonNestingReason } from "../json-nesting.js";
import { unwalkableReason, type UnwalkableSource } from "./walk-depth-screen.js";

// #1065: plain .js/.cjs (and .mts/.cts) were absent here until 2026-07-25, so every
// loadSources-based detector — M5 slop, M6 hand-rolled indicators, M7 code-tier perf, M8
// test-intent, M9 App Router, the M1 AST passes — read nothing at all on a JavaScript codebase
// (measured: targets/vuln-seam-app loaded 2 files and reported 0 findings). src/detectors/common.ts
// parses everything through ts.ScriptKind.TS/TSX, which handles plain JS, so widening the filter
// is all that was needed.
export const SOURCE_FILE = /\.(ts|tsx|jsx|js|mjs|cjs|mts|cts)$/;

export const SOURCE_LANGUAGES = [
  "javascript/typescript",
  "python",
  "go",
  "rust",
  "csharp",
  "c",
  "cpp",
] as const;
export type SourceLanguage = (typeof SOURCE_LANGUAGES)[number];

// #1928: this is the IDENTIFICATION surface, deliberately broader than SOURCE_FILE. Existing
// TypeScript-AST consumers keep using SOURCE_FILE; polyglot consumers enumerate this inventory and
// explicitly record which language populations they did and did not examine.
export const IDENTIFIED_SOURCE_FILE = /\.(?:[cm]?[jt]sx?|py|go|rs|cs|c|h|cc|cpp|cxx|hh|hpp|hxx)$/i;

// #1184: stylesheets and markup are a THIRD surface, read for the M5 unused-CSS pass only. Neither
// joins SOURCE_FILE (no TypeScript AST consumer can read them) nor IDENTIFIED_SOURCE_FILE (they are
// not a source LANGUAGE the polyglot receipts account for); the detector that reads them states its
// own population and bounds in its disclosure rows.
export const STYLESHEET_FILE = /\.(?:css|scss|sass|less|styl|stylus|pcss)$/i;
// GitLab #1414: server-side template languages are where non-JS stacks write their class
// attributes; leaving them out made a class used only in a `.hbs`/`.erb`/`.twig` template a false
// "unused selector". Every extension here is read as plain reference text, nothing more. Both are
// literals because the environment census only evaluates inert import-time data; a test pins the
// regex source to the list, so any drift between the two fails that test.
export const MARKUP_EXTENSIONS = [
  "html", "htm", "vue", "svelte", "astro", "mdx",
  "hbs", "handlebars", "mustache", "ejs", "pug", "jade", "njk", "liquid", "twig", "erb", "haml", "slim",
  "jinja", "jinja2", "j2", "tmpl", "gohtml", "tpl", "heex", "eex", "cshtml", "razor", "jsp", "marko",
  "php", "phtml", "xhtml", "ftl", "vm", "cfm", "mako",
] as const;
export const MARKUP_FILE = /\.(?:html|htm|vue|svelte|astro|mdx|hbs|handlebars|mustache|ejs|pug|jade|njk|liquid|twig|erb|haml|slim|jinja|jinja2|j2|tmpl|gohtml|tpl|heex|eex|cshtml|razor|jsp|marko|php|phtml|xhtml|ftl|vm|cfm|mako)$/i;
// Round 2 of GitLab #1414: the extension list above is a closed set, so a class used only in a file
// type it omits would still be a false "unused selector". These two predicates make that remainder
// MEASURED instead of assumed: a text file of a type no reference inventory reads, whose content
// carries a class attribute, is counted and disclosed by the M5 unused-CSS scope row.
const NON_TEXT_FILE = /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|heic|psd|woff2?|ttf|otf|eot|mp[34]|m4a|wav|ogg|webm|mov|avi|zip|gz|tgz|tar|bz2|xz|7z|rar|br|zst|wasm|exe|dll|so|dylib|bin|o|a|class|jar|war|pdf|sqlite3?|db|pyc|map|lock|csv|tsv|parquet)$/i;
const CLASS_ATTRIBUTE = /\bclass(?:Name)?\s*=\s*["'{]/;

/** A file name no M5 unused-CSS reference inventory reads and that could still be text. */
export function unreadClassBearingCandidate(name: string): boolean {
  return !SOURCE_FILE.test(name) && !IDENTIFIED_SOURCE_FILE.test(name) && !STYLESHEET_FILE.test(name) && !MARKUP_FILE.test(name) && !NON_TEXT_FILE.test(name);
}

export function carriesClassAttribute(text: string): boolean {
  return !text.includes("\0") && CLASS_ATTRIBUTE.test(text);
}

export function sourceLanguage(path: string): SourceLanguage | undefined {
  const lower = path.toLowerCase();
  if (/\.[cm]?[jt]sx?$/.test(lower)) return "javascript/typescript";
  if (lower.endsWith(".py")) return "python";
  if (lower.endsWith(".go")) return "go";
  if (lower.endsWith(".rs")) return "rust";
  if (lower.endsWith(".cs")) return "csharp";
  if (/\.(?:c|h)$/.test(lower)) return "c";
  if (/\.(?:cc|cpp|cxx|hh|hpp|hxx)$/.test(lower)) return "cpp";
  return undefined;
}
// Bundler output committed into a repo (public/ vendor scripts, prebuilt chunks) is machine-
// generated, not fixable in place, and would swamp the M5/M6 indicator detectors now that .js is
// read at all. Name check plus a content check, because minified filenames are not standardised.
// #1136: "any single line over 1000 chars" false-excluded real, hand-authored source that merely
// carries ONE long string literal (an LLM tool-description prompt, a SQL/GraphQL query) — dropping
// the whole file, and every finding in it, for an unrelated line. MEASURED (inbox-zero's
// apps/web/utils/ai/assistant/tools/rules/update-rule-tool.ts, pinned commit 2b78f2b3): 605 lines,
// one 1081-char line, that line is 5.7% of the file's bytes — real source, wrongly excluded pre-fix.
// A minified/generated file isn't "has a long line", it's "IS, almost entirely, long lines", so the
// check is now relative to the file: an outlier line over LONG_OUTLIER must exist (unchanged
// trigger) AND lines over LONG_LINE must account for at least LONG_LINE_FRACTION of the file's
// total bytes (the file's bulk, not an aside, is packed onto long lines). MEASURED on carbon's
// SVG-icon-path-data config files (packages/ee/src/{onshape,paperless-parts}/config.tsx, pinned
// commit 92e19c04), the case #1088 originally added this check for: 65% and 54% of file bytes
// respectively — both stay excluded, comfortably clear of inbox-zero's 5.7% on the other side of
// the threshold. Counted in the M1-EXT-00 disclosure (src/scan/ext-coverage.ts) so the exclusion
// is stated rather than silent.
const GENERATED_NAME = /\.min\.[cm]?jsx?$/;
const LONG_OUTLIER = 1000;
const LONG_LINE = 500;
const LONG_LINE_FRACTION = 0.3;
export const isGeneratedSource = (name: string, text: string): boolean => {
  if (GENERATED_NAME.test(name)) return true;
  const lines = text.split("\n");
  if (!lines.some((line) => line.length > LONG_OUTLIER)) return false;
  const longLineChars = lines.reduce((sum, line) => (line.length > LONG_LINE ? sum + line.length : sum), 0);
  return longLineChars / text.length >= LONG_LINE_FRACTION;
};
// tsconfig/jsconfig are loaded so the M9 App Router pass can resolve `paths` aliases
// (`@/…` imports) — without the file that defines what `@/` maps to, aliased imports are
// invisible to the server→client-leak and server-only-guard cross-file resolution (#380).
// #1479: the VARIANT names (`tsconfig.base.json`, `tsconfig.app.json`) are matched too. An Nx
// monorepo puts its whole `paths` map in tsconfig.base.json and ships no plain tsconfig.json at
// the root, so ghostfolio's `@ghostfolio/*` aliases resolved to nothing and collectPathAliases
// fell back to its bare `@/` default — leaving every cross-file import graph on such a repo
// (M9's leak/guard resolution, #1344's request-reachability gate, and #1479's) disconnected,
// silently, with no row saying so. MEASURED 2026-07-28 on ghostfolio (pinned 7bd6ca6d).
export const CONFIG_FILE = /^(next\.config\.(js|mjs|cjs|ts)|\.babelrc|\.babelrc\.json|babel\.config\.(js|json|mjs|cjs)|package\.json|tsconfig(\.[\w.-]+)?\.json|jsconfig(\.[\w.-]+)?\.json)$/;
// Compatibility export for independent coverage guards. Context-aware loader consumers use
// productSourceInventory below; only repository metadata and installed dependencies are globally
// non-product by name.
export const EXCLUDED_DIR = /^(node_modules|\.git)$/;
// Test/story/fixture files — excluded from the product-code detectors (perf, boundary, and
// indicator findings in test code aren't audit findings); the M8 test-intent pass loads the
// full set instead, because test files are its subject matter.
export const NON_PRODUCT = /\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)(__tests__|__mocks__|__fixtures__|__snapshots__)\/|\.stories\./;

// M6 corpus measurements count the same JS/TS source population as the detector loader. Keep
// this beside SOURCE_FILE rather than copying a smaller extension list into each measurement
// consumer: a newly supported suffix must either join every product-code denominator or be
// excluded by an explicit, testable policy.
export function isProductJavaScriptTypeScriptSource(path: string): boolean {
  return SOURCE_FILE.test(path) && !NON_PRODUCT.test(path);
}

export function isTestSourcePath(path: string): boolean {
  return NON_PRODUCT.test(path)
    || /(^|\/)tests?\/.*\.py$|(^|\/)test_[^/]+\.py$|[^/]+_test\.py$/.test(path)
    || /_test\.go$/.test(path)
    || /(^|\/)tests?\/.*\.rs$/.test(path);
}

/** A caller-owned inventory for an unchanged scope, consumed synchronously without caching. */
export interface SourceInventoryScope {
  root: string;
  inventory: ProductSourceInventory;
  /**
   * Paths the caller has already found unreadable and will disclose (a directory with a trailing `/`): the loader
   * leaves these out instead of failing (GitLab #2152). Any other path it may not read still throws.
   */
  disclosedUnreadable?: Pick<ReadonlySet<string>, "has">;
  /**
   * Paths the audited tree has and this copy of it does not hold. A pnpm-workspace.yaml among them still stands between
   * a manifest and any file higher up (GitLab #3305).
   */
  unheldPaths?: Pick<ReadonlySet<string>, "has">;
  /**
   * Files the caller declined under the target-path identity contract and discloses as not assessed: the loader
   * leaves these unopened, so the report gives one answer about them (GitLab #2116, #2117).
   */
  declinedPaths?: ReadonlySet<string>;
}

interface Workspace {
  catalog: () => SourceInput["pnpmWorkspace"];
  overrides: () => NonNullable<SourceInput["pnpmOverrides"]>;
}

/** A loaded population and the JS/TS files left out of it because their trees are too deep to walk. */
interface ScreenedSources {
  sources: SourceInput[];
  unwalkable: UnwalkableSource[];
}

const PNPM_WORKSPACE = "pnpm-workspace.yaml";
// pnpm lets these rewrite any manifest, so a catalog beside one is left unresolved.
const PNPMFILES = [".pnpmfile.cjs", ".pnpmfile.mjs"];
// Signs that another package manager, with its own catalogs, installs this folder.
const OTHER_LOCKFILES = ["yarn.lock", "bun.lock", "bun.lockb"];
// pnpm takes these as the root manifest where there is no package.json; this loader does not read them.
const OTHER_ROOT_MANIFESTS = ["package.json5", "package.yaml"];
// An .npmrc line that names a pnpmfile. Only this test is made of the file; none of its text is kept.
// The leading blanks stay on their line: \s also takes line breaks, which made a file of blank lines quadratic.
export const NPMRC_PNPMFILE = /^[^\S\r\n\u2028\u2029]*["']?(?:global-)?pnpmfile/im;
const NAMES_NEXT_OR_REACT = /"(?:next|react)"\s*:/;
// A catalog list and a root manifest are a few kilobytes. The bounds keep the parse of a client's files short and the
// text held for them small, per file and across one load.
export const PNPM_WORKSPACE_MAX_BYTES = 64 * 1024;
export const PNPM_ROOT_MANIFEST_MAX_BYTES = 256 * 1024;
export const PNPM_WORKSPACES_MAX_TOTAL_BYTES = 512 * 1024;

// GitLab !324 324-R1-1, 324-R2-1: every file the loader keeps that a TypeScript parse reads (JS/TS sources and
// CONFIG_FILE entries, JSON ones included: app-router parses every loaded source, and the path-alias reader
// parses tsconfig/jsconfig) is screened (walk-depth-screen.ts) before any caller sees it, so the M5-M9
// detectors, the quick-scan scorecard and the fix gate never walk a tree that overflows the stack. The
// left-out files come back beside the population for the disclosure row. The generated-file rule is
// separate and still applies to JS/TS sources only.
function loadTree(root: string, include: (entry: string) => boolean, scope?: SourceInventoryScope, only?: string): ScreenedSources {
  const files: SourceInput[] = [];
  const unwalkable: UnwalkableSource[] = [];
  const disclosed = (path: string, error: unknown): boolean => isUnreadablePathError(error)
    && (scope?.disclosedUnreadable?.has(path) === true || (only !== undefined && path !== only));
  if (scope && resolve(scope.root) !== resolve(root) && realpathSync.native(scope.root) !== realpathSync.native(root)) {
    throw new Error(`Source inventory belongs to a different scope: ${scope.root}; requested ${root}`);
  }
  const inventory = scope?.inventory ?? productSourceInventoryForTarget(root);
  const walked = new WalkedFolders(root);
  let workspaceBytes = 0;
  // What a manifest's `catalog:` resolves against in the folder that holds a pnpm-workspace.yaml, read at most once.
  // Any doubt (a file too large, linked out of the root, not regular, not permitted or not held by this copy, a
  // pnpmfile, the per-load total) leaves the reference unresolved, never a failed load.
  const workspaceAt = (listing: ReturnType<typeof readEntriesSafe>, prefix: string): Workspace => {
    let read: { value: SourceInput["pnpmWorkspace"] } | undefined;
    const held = (name: string) => listing.entries.some((item) => item.name === name) || listing.dangling.includes(name) || scope?.unheldPaths?.has(`${prefix}${name}`) === true;
    const bytes = (name: string, limit: number): Buffer => {
      const entry = listing.entries.find((item) => item.name === name);
      if (!entry || inventory.excludedDirectoryFor(`${prefix}${name}`)) throw new RefusedTargetFileError("not read: not held by this scan");
      // Every byte read counts towards the per-load total, and a file larger than what is left is not read.
      const read = readBytesInside(root, entry.path, Math.min(limit, PNPM_WORKSPACES_MAX_TOTAL_BYTES - workspaceBytes));
      workspaceBytes += read.length;
      return read;
    };
    // Read once for both readers, so its bytes count once towards the per-load total.
    let yamlRead: { text?: string } | undefined;
    const yamlText = (): { text?: string } => {
      if (yamlRead) return yamlRead;
      try {
        yamlRead = { text: bytes(PNPM_WORKSPACE, PNPM_WORKSPACE_MAX_BYTES).toString("utf8") };
      } catch {
        yamlRead = {};
      }
      return yamlRead;
    };
    const load = (): SourceInput["pnpmWorkspace"] => {
      if (PNPMFILES.some(held) || held(".yarnrc.yml") || (OTHER_LOCKFILES.some(held) && !held("pnpm-lock.yaml"))) return undefined;
      try {
        const { text } = yamlText();
        if (text === undefined) return undefined;
        if (held(".npmrc") && NPMRC_PNPMFILE.test(bytes(".npmrc", PNPM_WORKSPACE_MAX_BYTES).toString("utf8"))) return undefined;
        if (!held("package.json") && OTHER_ROOT_MANIFESTS.some(held)) return undefined;
        const manifest = held("package.json") ? bytes("package.json", PNPM_ROOT_MANIFEST_MAX_BYTES) : undefined;
        return { text, ...(manifest ? { rootManifest: manifest.toString("utf8") } : {}) };
      } catch {
        return undefined;
      }
    };
    // pnpm reads a package.json5 or package.yaml root manifest, with its own overrides, where there is no package.json.
    let overridesRead: NonNullable<SourceInput["pnpmOverrides"]> | undefined;
    const overrides = () => (overridesRead ??= !held("package.json") && OTHER_ROOT_MANIFESTS.some(held) ? { ...yamlText(), otherRootManifest: true } : yamlText());
    return { catalog: () => (read ??= { value: load() }).value, overrides };
  };
  const walk = (dir: string, inherited?: Workspace) => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(dir);
    } catch (error) {
      if (disclosed(`${relative(root, dir).split(sep).join("/")}/`, error)) return;
      throw error;
    }
    // The nearest one wins even when it is not readable, so a catalog higher up is never read in its place.
    const here = relative(root, dir).split(sep).join("/");
    const prefix = here ? `${here}/` : "";
    const shadows = listing.entries.some((item) => item.name === PNPM_WORKSPACE) || listing.dangling.includes(PNPM_WORKSPACE) || scope?.unheldPaths?.has(`${prefix}${PNPM_WORKSPACE}`) === true;
    const workspace = shadows ? workspaceAt(listing, prefix) : inherited;
    for (const item of listing.entries) {
      const { name: entry, path: full, isDirectory } = item;
      const path = relative(root, full).split(sep).join("/");
      // GitLab #2618, defensive: the inventory exclusion already skips such a link, so this check is the loader's own guard if that changes.
      if (isDirectory) {
        if (!inventory.excludedDirectoryFor(path) && !folderLinkLeavesTarget(root, item) && walked.enter(item)) walk(full, workspace);
      } else if (include(entry)) {
        if (inventory.excludedDirectoryFor(path) || scope?.declinedPaths?.has(path)) continue;
        let text: string;
        try {
          text = readFileInside(root, full);
        } catch (error) {
          // GitLab #2174: a link out of the root, or a FIFO, is not read; the scan context names it in M1-ALIAS-00.
          if (error instanceof RefusedTargetFileError) continue;
          if (disclosed(path, error)) continue;
          throw error;
        }
        const parsed = SOURCE_FILE.test(entry) || CONFIG_FILE.test(entry) || sourceLanguage(entry) === "javascript/typescript";
        if (SOURCE_FILE.test(entry) && !CONFIG_FILE.test(entry) && isGeneratedSource(entry, text)) continue;
        if (parsed) {
          // GitLab #2205: a JSON configuration is read by TypeScript's configuration parser, which overflows at a
          // shallower depth than the source walks do, so it is screened against that parser's limit too.
          const reason = unwalkableReason({ path, text }) ?? (CONFIG_FILE.test(entry) && !SOURCE_FILE.test(entry) ? jsonNestingReason(text) : undefined);
          if (reason !== undefined) {
            unwalkable.push({ path, text, reason });
            continue;
          }
        }
        const pnpmWorkspace = entry === "package.json" && text.includes('"catalog:') ? workspace?.catalog() : undefined;
        const pnpmOverrides = entry === "package.json" && NAMES_NEXT_OR_REACT.test(text) ? workspace?.overrides() : undefined;
        files.push({ path, text, ...(pnpmWorkspace ? { pnpmWorkspace } : {}), ...(pnpmOverrides ? { pnpmOverrides } : {}) });
      }
    }
  };
  walk(root);
  return { sources: files, unwalkable };
}

/**
 * Files in the order the loaders walk a tree: depth-first, each directory's names in UTF-8 byte
 * order, which is how libuv's readdirSync lists them. A detector that numbers its findings sorts by
 * this first, so an id depends on the file set and not on the order a caller passed it (GitLab
 * #1404: M6IND, M1EXC, M5EXC and M8VAC ids moved under a permuted source list). For a walked
 * population it is the identity, so no committed id changes.
 */
export function inWalkOrder<T extends { path: string }>(files: readonly T[]): T[] {
  const keyed = files.map((file) => ({ file, segments: file.path.split("/").map((segment) => Buffer.from(segment)) }));
  keyed.sort((a, b) => {
    for (let index = 0; index < Math.min(a.segments.length, b.segments.length); index++) {
      const order = Buffer.compare(a.segments[index]!, b.segments[index]!);
      if (order !== 0) return order;
    }
    return a.segments.length - b.segments.length;
  });
  return keyed.map(({ file }) => file);
}

/**
 * Exact source-language population for consumers that make polyglot coverage claims, with the files it
 * left out as too deeply nested (GitLab !324 324-R3-1). Its case-insensitive population reaches files
 * loadSources does not (Hero.TSX, a.test.mjsx), so a caller that discloses reports both lists
 * (unwalkableUnion).
 */
export function loadSourceInventory(root: string, scope?: SourceInventoryScope): ScreenedSources {
  return loadTree(root, (entry) => IDENTIFIED_SOURCE_FILE.test(entry), scope);
}

/** The left-out files of several screened loads, one entry per path. */
export function unwalkableUnion(...lists: readonly (readonly UnwalkableSource[])[]): UnwalkableSource[] {
  return [...new Map(lists.flat().map((file) => [file.path, file] as const)).values()];
}

/** loadSources plus the files it left out as too deeply nested, for callers that disclose them. */
export function loadSourcesScreened(root: string, scope?: SourceInventoryScope, only?: string): ScreenedSources {
  return loadTree(root, (entry) => SOURCE_FILE.test(entry) || CONFIG_FILE.test(entry), scope, only);
}

/**
 * `only`, for a caller that takes one file from the walk and reports nothing about the rest: any other path that is
 * refused or too long is passed over (GitLab #3379), and the scan that reads the tree names it.
 */
export function loadSources(root: string, scope?: SourceInventoryScope, only?: string): SourceInput[] {
  return loadSourcesScreened(root, scope, only).sources;
}

/** Stylesheet population for the M5 unused-CSS pass; the detector's own selector decides admission. */
export function loadStyleSheets(root: string, scope?: SourceInventoryScope): SourceInput[] {
  return loadTree(root, (entry) => STYLESHEET_FILE.test(entry), scope).sources;
}

/** Markup/SFC population searched for class and id references by the M5 unused-CSS pass. */
export function loadMarkupFiles(root: string, scope?: SourceInventoryScope): SourceInput[] {
  return loadTree(root, (entry) => MARKUP_FILE.test(entry), scope).sources;
}

/** Paths of files the M5 unused-CSS pass does not read although they carry class attributes. */
export function loadUnreadClassBearingPaths(root: string, scope?: SourceInventoryScope): string[] {
  return loadTree(root, unreadClassBearingCandidate, scope).sources.filter((file) => carriesClassAttribute(file.text)).map((file) => file.path);
}

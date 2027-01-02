// GitLab #3389: a check that follows imports goes silent when one stops resolving (a changed tsconfig
// path, workspace package name or other alias), with the code it reported unchanged. This lists the
// imports the check's own resolver (resolveImport) finds no file for on this run. A re-run has no
// earlier tree to compare with, so an import that never resolved counts too: it withholds.

import { realpathSync } from "node:fs";
import { isBuiltin } from "node:module";
import { join, posix, relative, sep } from "node:path";
import ts from "typescript";
import { resolvePnpmLockfileMerges } from "../client-workspace-yaml.js";
import { collectPathAliases, resolveImport, type PathAlias } from "../detectors/app-router.js";
import { parse, type SourceInput } from "../detectors/common.js";
import { SOURCE_FILE } from "../detectors/load-sources.js";
import { findEntriesNamed, readCitedTextInside } from "../fs-walk.js";
import { parseJsonObject } from "../workspaces.js";

// Specifiers no file in the tree answers to: a runtime's or bundler's own scheme, a framework's virtual module, an asset.
// Any other `name:` prefix may be a path alias, so it is not listed (GitLab #3434).
const NEVER_A_MODULE = /^(?:(?:https?|data|virtual|astro|cloudflare|bun|npm|jsr|workerd):|\$(?:app|env|service-worker)(?:\/|$)|(?:server-only|client-only)$)/i;
// Read without the query: `./icon.svg?react` is an asset, `./key?raw` is a module the check does not follow.
const ASSET = /\.(?:css|scss|sass|less|styl|svg|png|jpe?g|gif|webp|avif|ico|bmp|mp[34]|webm|woff2?|ttf|otf|eot|json|md|mdx|txt|html|wasm|ya?ml|toml|graphql|gql|sql|vue|svelte|astro)$/i;
// Build output a checkout need not hold.
const GENERATED = /(?<=^|\/)(?:generated|__generated__|\.prisma|\.next|\.svelte-kit)(?=\/|$)/g;
// The extensions resolveImport tries, to find a source file that shares a Node built-in's name.
const MODULE_EXTS = ["tsx", "ts", "jsx", "js", "mjs", "cjs", "mts", "cts"];
// A bound on what one probe or lockfile read holds; a larger file counts as not there.
const PROBE_MAX_BYTES = 32 * 1024 * 1024;
const bare = (specifier: string): string => specifier.split("?", 1)[0]!;

/** The names an import takes from its module; undefined when it takes the module whole. */
function importedNames(literal: ts.StringLiteralLike): string[] | undefined {
  const node = literal.parent;
  if (ts.isExportDeclaration(node)) return node.exportClause && ts.isNamedExports(node.exportClause) ? node.exportClause.elements.map((e) => (e.propertyName ?? e.name).text) : undefined;
  if (!ts.isImportDeclaration(node) || !node.importClause) return undefined;
  const { name, namedBindings } = node.importClause;
  if (namedBindings && !ts.isNamedImports(namedBindings)) return undefined;
  return [...(name ? ["default"] : []), ...(namedBindings?.elements.map((e) => (e.propertyName ?? e.name).text) ?? [])];
}

/**
 * The names the module itself defines and exports; "any" when its statements do not list them (CommonJS, `export *`
 * from the tree). A name it only destructures from a call or passes on from a package defines nothing to read there.
 */
function definedNames(sf: ts.SourceFile, inTree: (specifier: string) => boolean): ReadonlySet<string> | "any" {
  if (sf.text.includes("module.exports") || sf.text.includes("exports.")) return "any";
  const names = new Set<string>();
  for (const statement of sf.statements) {
    if (ts.isExportAssignment(statement)) names.add("default");
    else if (ts.isExportDeclaration(statement)) {
      const from = statement.moduleSpecifier;
      if (from && ts.isStringLiteral(from) && !inTree(from.text)) continue;
      const clause = statement.exportClause;
      if (!clause) return "any";
      for (const e of ts.isNamedExports(clause) ? clause.elements : [clause]) names.add(e.name.text);
    } else if (ts.canHaveModifiers(statement) && ts.getModifiers(statement)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
      if (ts.getModifiers(statement)!.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword)) names.add("default");
      const declared = ts.isVariableStatement(statement) ? statement.declarationList.declarations.map((d) => d.name) : [(statement as ts.DeclarationStatement).name];
      for (const name of declared) if (name && (ts.isIdentifier(name) || ts.isStringLiteral(name))) names.add(name.text);
    }
  }
  return names;
}

// The most files one subpath is read as, one re-run of the check each.
const LOOKALIKE_ROUNDS = 8;

// A dependency version that names a directory in the tree rather than a registry release.
const LOCAL_VERSION = /^(?:workspace|file|link|portal):/;
// The same, or `*`, which a workspace tree also writes for a member.
const MEMBER_VERSION = /^(?:workspace|file|link|portal):|^\*$/;
// Folders whose package.json is never a workspace member.
const NOT_MEMBER_FOLDERS = ["node_modules", ".git", ".next", ".turbo", ".vercel", ".svelte-kit"];
const DEPENDENCY_FIELDS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];

/** The value imports of a module: what a check can follow. Type-only imports are erased and skipped. */
function valueSpecifiers(sf: ts.SourceFile): ts.StringLiteralLike[] {
  const out: ts.StringLiteralLike[] = [];
  const erased = (bindings: ts.NodeArray<ts.ImportSpecifier | ts.ExportSpecifier>): boolean => bindings.length > 0 && bindings.every((e) => e.isTypeOnly);
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.importClause;
      const named = clause?.namedBindings;
      if (!clause?.isTypeOnly && !(named && ts.isNamedImports(named) && !clause?.name && erased(named.elements))) out.push(node.moduleSpecifier);
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.exportClause;
      if (!node.isTypeOnly && !(clause && ts.isNamedExports(clause) && erased(clause.elements))) out.push(node.moduleSpecifier);
    } else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require"))) {
      const [arg] = node.arguments;
      if (arg && ts.isStringLiteralLike(arg)) out.push(arg);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

const packageOf = (specifier: string): string => specifier.split("/").slice(0, specifier.startsWith("@") ? 2 : 1).join("/");

// The registry packages the tree's manifests declare. In a workspace, a name sharing a scope with a package of this
// tree is left out: a renamed member often keeps its old entry in a consumer's manifest.
function declaredPackages(files: readonly SourceInput[], workspace: boolean): Set<string> {
  const manifests: Record<string, unknown>[] = files.filter((f) => /(^|\/)package\.json$/.test(f.path)).flatMap((f) => { const m = parseJsonObject(f.text); return m ? [m] : []; });
  const ownScopes = new Set(workspace ? manifests.flatMap((m) => (typeof m.name === "string" && m.name.startsWith("@") ? [m.name.split("/")[0]!] : [])) : []);
  const local = workspace ? MEMBER_VERSION : LOCAL_VERSION;
  return new Set(
    manifests
      .flatMap((m) => DEPENDENCY_FIELDS.flatMap((field) => Object.entries((m[field] ?? {}) as Record<string, unknown>)))
      .filter(([name, version]) => !local.test(String(version)) && !ownScopes.has(name.split("/")[0]!))
      .map(([name]) => name),
  );
}

// The lockfile readers split on newlines and compare with string methods only: a lockfile is the audited project's
// text, and a pattern that backtracks over it can hold a run for hours.
interface Recorded {
  registry: Set<string>;
  /** Names the lockfile ties to a folder of the tree. */
  local: Set<string>;
}

const LOCAL_PROTOCOLS = ["workspace:", "file:", "link:", "portal:"];
const isLocal = (value: string): boolean => LOCAL_PROTOCOLS.some((protocol) => value.startsWith(protocol));
const unquoted = (value: string): string => (value.length > 1 && (value[0] === '"' || value[0] === "'") && value.at(-1) === value[0] ? value.slice(1, -1) : value);
/** The package name before the range or version of `name@range`. */
const nameOf = (entry: string): string => {
  const at = entry.indexOf("@", 1);
  return at < 0 ? entry : entry.slice(0, at);
};

function npmRecords(text: string, out: Recorded): void {
  const lock = parseJsonObject(text) as { packages?: Record<string, LockEntry>; dependencies?: Record<string, LockEntry> } | undefined;
  const add = (name: string, entry: LockEntry): void => {
    const from = [entry?.resolved, entry?.version].filter((value): value is string => typeof value === "string");
    if (entry?.link || from.some(isLocal)) out.local.add(name);
    else if (from.length > 0) out.registry.add(name);
  };
  for (const [at, entry] of Object.entries(lock?.packages ?? {})) {
    const nested = at.lastIndexOf("node_modules/");
    if (nested >= 0) add(at.slice(nested + "node_modules/".length), entry);
  }
  for (const [name, entry] of Object.entries(lock?.dependencies ?? {})) add(name, entry);
}
type LockEntry = { resolved?: unknown; version?: unknown; link?: unknown } | undefined;

// Registry entries are keyed by name and version (`name@1.0.0:`, `/name/1.0.0:`); a dependency listed with any other
// version than a folder's (an alias, a git source) is recorded under the name it was declared by.
function pnpmRecords(text: string, out: Recorded): void {
  let listed: number | undefined;
  let named: { indent: number; name: string } | undefined;
  const record = (name: string, value: string): void => void (isLocal(value) ? out.local : out.registry).add(name);
  for (const line of resolvePnpmLockfileMerges(text).split("\n")) {
    const body = line.trim();
    if (body === "") continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 2 && body.endsWith(":")) {
      const key = unquoted(body.slice(0, -1));
      const entry = key.startsWith("/") ? key.slice(1) : key;
      const at = entry.indexOf("@", 1);
      const slash = entry.indexOf("/", entry.startsWith("@") ? entry.indexOf("/") + 1 : 0);
      const end = at >= 0 ? at : slash;
      const first = end >= 0 ? entry[end + 1] : undefined;
      if (first !== undefined && first >= "0" && first <= "9") out.registry.add(entry.slice(0, end));
    }
    if (body === "dependencies:" || body === "devDependencies:" || body === "optionalDependencies:") {
      listed = indent;
      continue;
    }
    if (listed !== undefined && indent <= listed) listed = undefined;
    if (listed === undefined) continue;
    const colon = body.indexOf(": ");
    if (indent === listed + 2) {
      named = body.endsWith(":") ? { indent, name: unquoted(body.slice(0, -1)) } : undefined;
      if (colon > 0) record(unquoted(body.slice(0, colon)), unquoted(body.slice(colon + 2)));
    } else if (named && indent === named.indent + 2 && body.startsWith("version: ")) record(named.name, unquoted(body.slice("version: ".length)));
  }
}

// Classic and Berry: a header at no indent names the entry, and `resolved` or `resolution` below says where from.
function yarnRecords(text: string, out: Recorded): void {
  let names: string[] = [];
  // An entry's header names go into each set once, however many record lines follow it.
  const held = new Set<Set<string>>();
  const record = (into: Set<string>): void => {
    if (held.has(into)) return;
    held.add(into);
    for (const name of names) into.add(name);
  };
  for (const line of text.split("\n")) {
    const body = line.trim();
    if (body === "") continue;
    if (line[0] !== " ") {
      names = body.endsWith(":") ? body.slice(0, -1).split(", ").map((entry) => nameOf(unquoted(entry))) : [];
      held.clear();
    } else if (body.startsWith("resolved ")) {
      const from = unquoted(body.slice("resolved ".length));
      record(isLocal(from) ? out.local : out.registry);
    } else if (body.startsWith("resolution: ")) {
      const resolution = unquoted(body.slice("resolution: ".length));
      const name = nameOf(resolution);
      const into = isLocal(resolution.slice(name.length + 1)) ? out.local : out.registry;
      record(into);
      into.add(name);
    }
  }
}

// bun.lock writes one package to a line: `"name": ["name@1.0.0", …`.
function bunRecords(text: string, out: Recorded): void {
  for (const line of text.split("\n")) {
    const body = line.trim();
    if (body[0] !== '"') continue;
    const close = body.indexOf('"', 1);
    const open = close < 0 ? -1 : body.indexOf('["', close);
    const end = open < 0 ? -1 : body.indexOf('"', open + 2);
    if (end < 0) continue;
    const spec = body.slice(open + 2, end);
    (isLocal(spec.slice(nameOf(spec).length + 1)) ? out.local : out.registry).add(body.slice(1, close));
  }
}

const LOCKFILE_READERS: Record<string, (text: string, out: Recorded) => void> = {
  "package-lock.json": npmRecords,
  "npm-shrinkwrap.json": npmRecords,
  "pnpm-lock.yaml": pnpmRecords,
  "yarn.lock": yarnRecords,
  "bun.lock": bunRecords,
};

// Read once and shared by every finding of a run; an edited lockfile no longer equals the text it was read from.
const lastRead = new Map<string, { text: string; names: Set<string> }>();
function registryNames(path: string, file: string, text: string): Set<string> {
  const held = lastRead.get(path);
  if (held?.text === text) return held.names;
  const out: Recorded = { registry: new Set(), local: new Set() };
  LOCKFILE_READERS[file]!(text, out);
  const names = new Set([...out.registry].filter((name) => !out.local.has(name)));
  lastRead.set(path, { text, names });
  return names;
}

// GitLab #3389: in a workspace a name alone does not show a package comes from a registry, since a renamed member keeps
// its old entry. An installed copy under node_modules or a lockfile's record does.
function registryEvidence(targetDir: string): (from: string, name: string) => boolean {
  const read = new Map<string, string | undefined>();
  const textOf = (path: string): string | undefined => {
    if (!read.has(path)) read.set(path, readCitedTextInside(targetDir, path, PROBE_MAX_BYTES));
    return read.get(path);
  };
  const installed = (dir: string, name: string): boolean => {
    const path = posix.join(dir, "node_modules", name);
    // A workspace member is a link out of node_modules; a registry copy's real path stays inside one.
    return textOf(posix.join(path, "package.json")) !== undefined && relative(realpathSync.native(targetDir), realpathSync.native(join(targetDir, path))).split(sep).includes("node_modules");
  };
  const locks = new Map<string, Set<string> | undefined>();
  const locked = (path: string, file: string): Set<string> | undefined => {
    if (!locks.has(path)) {
      const text = textOf(path);
      locks.set(path, text === undefined ? undefined : registryNames(join(targetDir, path), file, text));
    }
    return locks.get(path);
  };
  return (from, name) => {
    const above = from.split("/").slice(0, -1);
    for (;;) {
      const dir = above.join("/");
      if (installed(dir, name) || Object.keys(LOCKFILE_READERS).some((file) => locked(posix.join(dir, file), file)?.has(name))) return true;
      if (above.pop() === undefined) return false;
    }
  };
}

/** Why the check's resolver has no file for an import: none answers it, or one does that this check does not read. */
export type ImportGap = "absent" | "unread";

/** `reads`: the source files the check selected, when it reads fewer than `files` (GitLab #3434). */
export function importReader(files: readonly SourceInput[], targetDir: string, reads?: ReadonlySet<string>) {
  const texts = new Map(files.map((f) => [f.path, f.text]));
  const paths = new Set(texts.keys());
  const aliases = collectPathAliases([...files]);
  const fromRegistry = registryEvidence(targetDir);
  // Another workspace's alias answers nothing for this file: resolveImport's repo-wide last resort would hide a removed one.
  const own = (from: string): PathAlias[] => aliases.filter((a) => a.scope === "" || from.startsWith(`${a.scope}/`));
  const resolve = (from: string, specifier: string): string | undefined => resolveImport(from, specifier, paths, own(from));
  // The resolver's own candidate paths, asked of the disk; a link out of the checkout answers nothing.
  const onDisk = { has: (path: string) => paths.has(path) || readCitedTextInside(targetDir, path, PROBE_MAX_BYTES) !== undefined } as Set<string>;
  // Every entry by any of these names; undefined when the walk of the tree did not finish.
  const walks = new Map<string, string[] | undefined>();
  const entries = (names: string[], skipFolders: string[]): string[] | undefined => {
    const key = names.join("/");
    if (!walks.has(key)) {
      const walk = findEntriesNamed(targetDir, names, { skipFolders });
      walks.set(key, walk.complete ? walk.found : undefined);
    }
    return walks.get(key);
  };
  // Where a baseUrl would plausibly point: the root, a folder holding a tsconfig or package.json, and its src folder.
  const bases = new Set([...files.filter((f) => /(^|\/)(?:package|[jt]sconfig(?:\.[\w.-]+)?)\.json$/.test(f.path)).map((f) => posix.dirname(f.path)), "."].flatMap((dir) => [dir, posix.join(dir, "src")]));
  // Only a second package.json makes a workspace, where a declared name may be a member that was renamed.
  let declared: { workspace: boolean; names: Set<string> } | undefined;
  const isExternal = (from: string, name: string): boolean => {
    if (!declared) {
      const workspace = entries(["package.json"], NOT_MEMBER_FOLDERS)?.length !== 1;
      declared = { workspace, names: declaredPackages(files, workspace) };
    }
    return declared.names.has(name) && (!declared.workspace || fromRegistry(from, name));
  };
  // Whether a configured alias places `specifier` in the tree. The built-in `@/` fallback declares nothing, and a
  // baseUrl places a bare name only where its first folder is there.
  const mapped = (from: string, specifier: string): boolean =>
    own(from).some((a) => {
      if (a.kind !== "base-url") return a.kind !== "fallback" && specifier.startsWith(a.prefix);
      const first = `${posix.join(a.baseDir, specifier.split("/")[0]!)}/`;
      return [...paths].some((path) => path.startsWith(first));
    });
  const classify = (from: string, literal: ts.StringLiteralLike): ImportGap | undefined => {
    const specifier = literal.text;
    if (NEVER_A_MODULE.test(specifier) || ASSET.test(bare(specifier)) || (specifier.startsWith("node:") && isBuiltin(specifier))) return undefined;
    const dotted = specifier.startsWith(".");
    const beside = posix.join(posix.dirname(from), specifier);
    // A specifier climbing out of the checkout is not probed: nothing outside it is part of the audit.
    if (dotted && (beside === ".." || beside.startsWith("../"))) return "absent";
    if (resolveImport(from, specifier, onDisk, own(from)) !== undefined) return "unread";
    const generated = specifier.match(GENERATED);
    // Only a path the configuration still places, or a relative one, shows the folder is missing build output.
    if (generated && (dotted || mapped(from, specifier)) && entries(generated, ["node_modules", ".git"])?.length === 0) return undefined;
    if (dotted) return "absent";
    if (isBuiltin(specifier)) {
      const name = specifier.split("/")[0]!;
      const found = entries([name, ...MODULE_EXTS.map((ext) => `${name}.${ext}`)], ["node_modules", ".git"]);
      return found?.every((path) => !bases.has(posix.dirname(path))) ? undefined : "absent";
    }
    return isExternal(from, packageOf(specifier)) ? undefined : "absent";
  };
  // A probe that fails (a name too long for the file system, a NUL, no permission) proves nothing, so the import is lost.
  const gap = (from: string, literal: ts.StringLiteralLike): ImportGap | undefined => {
    try {
      return classify(from, literal);
    } catch {
      return "absent";
    }
  };
  const specifiers = (path: string): ts.StringLiteralLike[] => {
    const text = texts.get(path);
    return text === undefined || !SOURCE_FILE.test(path) ? [] : valueSpecifiers(parse(path, text));
  };
  // The tree's source files by the last segment of each way a subpath can name them, built once for every import.
  let index: Map<string, { path: string; stems: string[] }[]> | undefined;
  const found = new Map<string, string[]>();
  const atSubpath = (subpath: string): string[] => {
    if (!index) {
      index = new Map();
      for (const path of paths) {
        if (!SOURCE_FILE.test(path)) continue;
        const stem = path.replace(SOURCE_FILE, "").replace(/\.d$/, "");
        const entry = { path, stems: [stem, stem.replace(/\/index$/, "")] };
        for (const key of new Set(entry.stems.map((s) => s.slice(s.lastIndexOf("/") + 1)))) index.set(key, [...(index.get(key) ?? []), entry]);
      }
    }
    let held = found.get(subpath);
    if (!held) {
      held = (index.get(subpath.slice(subpath.lastIndexOf("/") + 1)) ?? []).filter((e) => e.stems.some((s) => s === subpath || s.endsWith(`/${subpath}`))).map((e) => e.path);
      found.set(subpath, held);
    }
    return held;
  };
  // Read once a file: every import of every finding's subpath asks about the same few.
  const definitions = new Map<string, ReadonlySet<string> | "any">();
  /** Whether the file at `path` defines one of the names taken from it (any name, when it is taken whole). */
  const defines = (path: string, wanted: readonly string[] | undefined): boolean => {
    let names = definitions.get(path);
    if (!names) {
      names = definedNames(parse(path, texts.get(path)!), (next) => resolve(path, next) !== undefined);
      definitions.set(path, names);
    }
    if (names === "any") return true;
    return wanted === undefined ? names.size > 0 : wanted.some((name) => names.has(name));
  };
  // A declared package's subpath is also what a lost alias of the same first name looks like. These are the files of
  // the tree it could then have named.
  const candidates = (from: string, literal: ts.StringLiteralLike): string[] => {
    const specifier = literal.text;
    const name = packageOf(specifier);
    const subpath = specifier.slice(name.length + 1);
    if (!subpath || specifier.startsWith(".") || bare(specifier) !== specifier || resolve(from, specifier) !== undefined) return [];
    if (NEVER_A_MODULE.test(specifier) || ASSET.test(specifier) || isBuiltin(specifier)) return [];
    try {
      if (!isExternal(from, name)) return [];
    } catch {
      return [];
    }
    const wanted = importedNames(literal);
    return atSubpath(subpath).filter((path) => path !== from && defines(path, wanted));
  };
  return {
    resolve,
    specifiers,
    /**
     * The files of `files` with each such import pointed at a file of the tree, one rewriting for each file it could
     * name. A check that fires again under one of them has not been shown a fix (GitLab #3434).
     */
    lookalikes(sources: readonly SourceInput[]): Map<string, SourceInput>[] {
      const doubts = sources.flatMap((file) => {
        const pointed = specifiers(file.path).map((literal) => ({ literal, at: candidates(file.path, literal) })).filter((p) => p.at.length > 0);
        return pointed.length > 0 ? [{ file, pointed }] : [];
      });
      const rounds = Math.min(LOOKALIKE_ROUNDS, Math.max(0, ...doubts.flatMap((d) => d.pointed.map((p) => p.at.length))));
      return Array.from({ length: rounds }, (_, round) =>
        new Map(doubts.map(({ file, pointed }) => {
          const to = new Map(pointed.map((p) => [p.literal, relativeSpecifier(file.path, p.at[Math.min(round, p.at.length - 1)]!)]));
          return [file.path, repoint(file, [...to.keys()], (literal) => to.get(literal))] as const;
        })));
    },
    /** Each file among `roots` (and, when `deep`, every file they import) with the imports no file answers. */
    lost(roots: Iterable<string>, deep: boolean): { at: Map<string, ts.StringLiteralLike[]>; gaps: Set<ImportGap> } {
      const at = new Map<string, ts.StringLiteralLike[]>();
      const gaps = new Set<ImportGap>();
      const queue = [...roots];
      const seen = new Set(queue);
      for (let path = queue.pop(); path !== undefined; path = queue.pop()) {
        for (const literal of specifiers(path)) {
          const target = resolve(path, literal.text);
          // The check follows only targets among the files it selected, wherever else they resolve.
          const unselected = target !== undefined && reads !== undefined && SOURCE_FILE.test(target) && !reads.has(target);
          const why = target === undefined ? gap(path, literal) : unselected ? "unread" : undefined;
          if (why !== undefined) {
            gaps.add(why);
            at.set(path, [...(at.get(path) ?? []), literal]);
          } else if (target !== undefined && deep && !seen.has(target)) {
            seen.add(target);
            queue.push(target);
          }
        }
      }
      return { at, gaps };
    },
  };
}

/** `file` with each of `literals` rewritten to the specifier `to` gives for it. */
export function repoint(file: SourceInput, literals: readonly ts.StringLiteralLike[], to: (literal: ts.StringLiteralLike) => string | undefined): SourceInput {
  let text = file.text;
  for (const literal of [...literals].sort((a, b) => b.pos - a.pos)) {
    const specifier = to(literal);
    if (specifier !== undefined) text = `${text.slice(0, literal.getStart())}${JSON.stringify(specifier)}${text.slice(literal.getEnd())}`;
  }
  return { path: file.path, text };
}

/** The specifier by which `from` imports the file at `target`, both relative to the checkout. */
export function relativeSpecifier(from: string, target: string): string {
  const path = posix.relative(posix.dirname(from), target);
  return path.startsWith(".") ? path : `./${path}`;
}

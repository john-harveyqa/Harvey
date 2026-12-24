// GitLab #3389: a check that follows imports goes silent when one stops resolving (a changed tsconfig
// path, workspace package name or other alias), with the code it reported unchanged. This lists the
// imports the check's own resolver (resolveImport) finds no file for on this run. A re-run has no
// earlier tree to compare with, so an import that never resolved counts too: it withholds.

import { realpathSync } from "node:fs";
import { isBuiltin } from "node:module";
import { join, posix, relative, sep } from "node:path";
import ts from "typescript";
import { collectPathAliases, resolveImport, type PathAlias } from "../detectors/app-router.js";
import { parse, type SourceInput } from "../detectors/common.js";
import { SOURCE_FILE } from "../detectors/load-sources.js";
import { findEntriesNamed, readCitedTextInside } from "../fs-walk.js";
import { parseJsonObject } from "../workspaces.js";

// Specifiers no file in the tree answers to: a URL-like scheme, a framework's virtual module, an asset.
const NEVER_A_MODULE = /^(?:[a-z][\w+.-]*:|\$(?:app|env|service-worker)(?:\/|$)|(?:server-only|client-only)$)|\?|\.(?:css|scss|sass|less|styl|svg|png|jpe?g|gif|webp|avif|ico|bmp|mp[34]|webm|woff2?|ttf|otf|eot|json|md|mdx|txt|html|wasm|ya?ml|toml|graphql|gql|sql|vue|svelte|astro)$/i;
// Build output a checkout need not hold.
const GENERATED = /(?<=^|\/)(?:generated|__generated__|\.prisma|\.next|\.svelte-kit)(?=\/|$)/g;
// The extensions resolveImport tries, to find a source file that shares a Node built-in's name.
const MODULE_EXTS = ["tsx", "ts", "jsx", "js", "mjs", "cjs", "mts", "cts"];
// A bound on what one probe or lockfile read holds; a larger file counts as not there.
const PROBE_MAX_BYTES = 32 * 1024 * 1024;
// A dependency version that names a directory in the tree rather than a registry release.
const LOCAL_VERSION = /^(?:workspace|file|link|portal):|^\*$/;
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

// The registry packages the tree's manifests declare. A name sharing a scope with a package of this
// tree is left out: a renamed workspace member often keeps its old entry in a consumer's manifest.
function registryPackages(files: readonly SourceInput[]): Set<string> {
  const manifests: Record<string, unknown>[] = files.filter((f) => /(^|\/)package\.json$/.test(f.path)).flatMap((f) => { const m = parseJsonObject(f.text); return m ? [m] : []; });
  const ownScopes = new Set(manifests.flatMap((m) => (typeof m.name === "string" && m.name.startsWith("@") ? [m.name.split("/")[0]!] : [])));
  return new Set(
    manifests
      .flatMap((m) => DEPENDENCY_FIELDS.flatMap((field) => Object.entries((m[field] ?? {}) as Record<string, unknown>)))
      .filter(([name, version]) => !LOCAL_VERSION.test(String(version)) && !ownScopes.has(name.split("/")[0]!))
      .map(([name]) => name),
  );
}

const lockfileRecords: Record<string, (text: string, name: string, quoted: string) => boolean> = {
  "package-lock.json": (text, name) => {
    const lock = parseJsonObject(text) as { packages?: Record<string, LockEntry>; dependencies?: Record<string, LockEntry> } | undefined;
    const entries = Object.entries(lock?.packages ?? {}).filter(([at]) => at === `node_modules/${name}` || at.endsWith(`/node_modules/${name}`)).map(([, entry]) => entry);
    if (entries.some((entry) => entry?.link)) return false;
    return [...entries, lock?.dependencies?.[name]].some((entry) => typeof entry?.resolved === "string" && /^https?:/.test(entry.resolved));
  },
  // A registry entry's key is the name and a version number; a folder or workspace copy is keyed `file:` or `link:`.
  "pnpm-lock.yaml": (text, _name, quoted) => !new RegExp(`^ {6}'?${quoted}'?:\\r?\\n(?: {8}specifier:.*\\n)? {8}version: link:`, "m").test(text) && new RegExp(`^ {2}'?/?${quoted}[@/]\\d`, "m").test(text),
  // Berry records `resolution: "name@npm:…"`; the classic format a `resolved` URL under the entry's header.
  "yarn.lock": (text, _name, quoted) =>
    new RegExp(`^\\s+resolution: "${quoted}@npm:`, "m").test(text)
    || text.split(/\r?\n\r?\n/).some((block) => new RegExp(`^(?:.*[ "])?"?${quoted}@[^\\n]*:\\r?$`, "m").test(block) && /^ {2}resolved "https?:/m.test(block)),
};
type LockEntry = { resolved?: unknown; link?: unknown } | undefined;

// GitLab #3389: a name alone does not show a package comes from a registry, since a renamed workspace member keeps
// its old entry. An installed copy under node_modules or a lockfile's registry record does.
function registryEvidence(targetDir: string): (from: string, name: string) => boolean {
  const locks = new Map<string, string | undefined>();
  const read = (path: string): string | undefined => {
    if (!locks.has(path)) locks.set(path, readCitedTextInside(targetDir, path, PROBE_MAX_BYTES));
    return locks.get(path);
  };
  const installed = (dir: string, name: string): boolean => {
    const path = posix.join(dir, "node_modules", name);
    // A workspace member is a link out of node_modules; a registry copy's real path stays inside one.
    return read(posix.join(path, "package.json")) !== undefined && relative(realpathSync.native(targetDir), realpathSync.native(join(targetDir, path))).split(sep).includes("node_modules");
  };
  return (from, name) => {
    const quoted = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const above = from.split("/").slice(0, -1);
    for (;;) {
      const dir = above.join("/");
      if (installed(dir, name)) return true;
      for (const [file, records] of Object.entries(lockfileRecords)) {
        const text = read(posix.join(dir, file));
        if (text !== undefined && records(text, name, quoted)) return true;
      }
      if (above.pop() === undefined) return false;
    }
  };
}

/** Why the check's resolver has no file for an import: none answers it, or one does that this check does not read. */
export type ImportGap = "absent" | "unread";

export function importReader(files: readonly SourceInput[], targetDir: string) {
  const texts = new Map(files.map((f) => [f.path, f.text]));
  const paths = new Set(texts.keys());
  const aliases = collectPathAliases([...files]);
  const external = registryPackages(files);
  const fromRegistry = registryEvidence(targetDir);
  // Another workspace's alias answers nothing for this file: resolveImport's repo-wide last resort would hide a removed one.
  const own = (from: string): PathAlias[] => aliases.filter((a) => a.scope === "" || from.startsWith(`${a.scope}/`));
  const resolve = (from: string, specifier: string): string | undefined => resolveImport(from, specifier, paths, own(from));
  // The resolver's own candidate paths, asked of the disk; a link out of the checkout answers nothing.
  const onDisk = { has: (path: string) => paths.has(path) || readCitedTextInside(targetDir, path, PROBE_MAX_BYTES) !== undefined } as Set<string>;
  // True when the finished walk of the tree found no entry by any of these names.
  const absent = new Map<string, boolean>();
  const nowhere = (names: string[]): boolean => {
    const key = names.join("/");
    if (!absent.has(key)) {
      const walk = findEntriesNamed(targetDir, names, { skipFolders: ["node_modules", ".git"] });
      absent.set(key, walk.complete && walk.found.length === 0);
    }
    return absent.get(key)!;
  };
  const classify = (from: string, specifier: string): ImportGap | undefined => {
    if (resolve(from, specifier) !== undefined || NEVER_A_MODULE.test(specifier)) return undefined;
    const dotted = specifier.startsWith(".");
    const beside = posix.join(posix.dirname(from), specifier);
    // A specifier climbing out of the checkout is not probed: nothing outside it is part of the audit.
    if (dotted && (beside === ".." || beside.startsWith("../"))) return "absent";
    if (resolveImport(from, specifier, onDisk, own(from)) !== undefined) return "unread";
    const generated = specifier.match(GENERATED);
    if (generated && nowhere(generated)) return undefined;
    if (dotted) return "absent";
    if (isBuiltin(specifier)) {
      const name = specifier.split("/")[0]!;
      if (!own(from).some((a) => a.kind === "base-url") && nowhere([name, ...MODULE_EXTS.map((ext) => `${name}.${ext}`)])) return undefined;
      return "absent";
    }
    const name = packageOf(specifier);
    return external.has(name) && fromRegistry(from, name) ? undefined : "absent";
  };
  // A probe that fails (a name too long for the file system, a NUL, no permission) proves nothing, so the import is lost.
  const gap = (from: string, specifier: string): ImportGap | undefined => {
    try {
      return classify(from, specifier);
    } catch {
      return "absent";
    }
  };
  const specifiers = (path: string): ts.StringLiteralLike[] => {
    const text = texts.get(path);
    return text === undefined || !SOURCE_FILE.test(path) ? [] : valueSpecifiers(parse(path, text));
  };
  return {
    resolve,
    specifiers,
    /** Each file among `roots` (and, when `deep`, every file they import) with the imports no file answers. */
    lost(roots: Iterable<string>, deep: boolean): { at: Map<string, ts.StringLiteralLike[]>; gaps: Set<ImportGap> } {
      const at = new Map<string, ts.StringLiteralLike[]>();
      const gaps = new Set<ImportGap>();
      const queue = [...roots];
      const seen = new Set(queue);
      for (let path = queue.pop(); path !== undefined; path = queue.pop()) {
        for (const literal of specifiers(path)) {
          const target = resolve(path, literal.text);
          if (target === undefined) {
            const why = gap(path, literal.text);
            if (why === undefined) continue;
            gaps.add(why);
            at.set(path, [...(at.get(path) ?? []), literal]);
          } else if (deep && !seen.has(target)) {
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

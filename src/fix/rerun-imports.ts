// GitLab #3389: a check that follows imports goes silent when one stops resolving (a changed tsconfig
// path, workspace package name or other alias), with the code it reported unchanged. This reads which
// imports the check's own resolver (resolveImport) cannot place on this run. A re-run has no earlier
// tree to compare with, so an import that never resolved counts too: it withholds, it never closes.

import { existsSync, statSync } from "node:fs";
import { isBuiltin } from "node:module";
import { posix, join } from "node:path";
import ts from "typescript";
import { collectPathAliases, resolveImport } from "../detectors/app-router.js";
import { parse, type SourceInput } from "../detectors/common.js";
import { SOURCE_FILE } from "../detectors/load-sources.js";
import { parseJsonObject } from "../workspaces.js";

// Specifiers no file in the tree answers to: a URL-like scheme, a framework's virtual module, an asset.
const NEVER_A_MODULE = /^(?:[a-z][\w+.-]*:|\$(?:app|env|service-worker)(?:\/|$)|(?:server-only|client-only)$)|\?|\.(?:css|scss|sass|less|styl|svg|png|jpe?g|gif|webp|avif|ico|bmp|mp[34]|webm|woff2?|ttf|otf|eot|json|md|mdx|txt|html|wasm|ya?ml|toml|graphql|gql|sql|vue|svelte|astro)$/i;
// Build output a checkout need not hold.
const GENERATED = /(?:^|\/)(?:generated|__generated__|\.prisma|\.next|\.svelte-kit)(?:\/|$)/;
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

export function importReader(files: readonly SourceInput[], targetDir: string) {
  const texts = new Map(files.map((f) => [f.path, f.text]));
  const paths = new Set(texts.keys());
  const aliases = collectPathAliases([...files]);
  const external = registryPackages(files);
  const resolve = (from: string, specifier: string): string | undefined => resolveImport(from, specifier, paths, aliases);
  const lost = (from: string, specifier: string): boolean => {
    if (resolve(from, specifier) !== undefined || NEVER_A_MODULE.test(specifier) || GENERATED.test(specifier) || isBuiltin(specifier)) return false;
    if (!specifier.startsWith(".")) return !external.has(packageOf(specifier));
    const beside = posix.join(posix.dirname(from), specifier);
    // A specifier climbing out of the checkout is not probed: nothing outside it is part of the audit.
    if (beside === ".." || beside.startsWith("../")) return true;
    const onDisk = join(targetDir, beside);
    return !(existsSync(onDisk) && statSync(onDisk).isFile());
  };
  const specifiers = (path: string): ts.StringLiteralLike[] => {
    const text = texts.get(path);
    return text === undefined || !SOURCE_FILE.test(path) ? [] : valueSpecifiers(parse(path, text));
  };
  return {
    resolve,
    specifiers,
    /** Each file among `roots` (and, when `deep`, every file they import) with the imports no file answers. */
    lost(roots: Iterable<string>, deep: boolean): Map<string, ts.StringLiteralLike[]> {
      const out = new Map<string, ts.StringLiteralLike[]>();
      const queue = [...roots];
      const seen = new Set(queue);
      for (let path = queue.pop(); path !== undefined; path = queue.pop()) {
        for (const literal of specifiers(path)) {
          const target = resolve(path, literal.text);
          if (target === undefined) {
            if (lost(path, literal.text)) out.set(path, [...(out.get(path) ?? []), literal]);
          } else if (deep && !seen.has(target)) {
            seen.add(target);
            queue.push(target);
          }
        }
      }
      return out;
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

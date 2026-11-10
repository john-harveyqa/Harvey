// GitLab #1678: harvey-jsx-prop-allowlist-admits-type clears a spread whose `type` is guarded by a
// fixed literal list, and reads "fixed" off one file. A list this file exports and another module
// widens (`FIELD_TYPES.add("image")`) therefore still clears. Semgrep cannot see across files, so this
// is the export-aware pre-scan: it finds, over every source file of the scan, each exported list that an
// importing file mutates. src/scan/semgrep.ts re-runs the rule on the exporting file with a synthetic
// mutation of that list appended, which is the rule's own "not a fixed list" arm.
//
// Read off the text, not the meaning, and deliberately narrow: a list is `export const NAME = [...]` or
// `new Set([...])`; the importer names it in `import { NAME }`, `import { NAME as Alias }` or through
// `import * as ns`; the mutation is add/push/unshift/splice/fill/copyWithin, an index assignment or
// Object.assign onto it, directly, through optional chaining or through a non-null assertion. A list
// re-exported through a barrel, required with `require`, or handed by the importer to another function
// is not followed (the rule's own in-file "passed to a function" arm has no cross-file twin here).

export interface GuardListSource {
  /** Path relative to the scan root, POSIX separators. */
  path: string;
  text: string;
}

const EXPORT_LIST = /\bexport\s+const\s+([A-Za-z_$][\w$]*)\s*(?::[^=;]+)?=\s*(?:new\s+(?:Set|Array)\s*(?:<[^>()]*>)?\s*\(\s*)?\[/g;
const NAMED_IMPORT = /\bimport\s+(?:type\s+)?(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^}]*)\}\s*from\s*["']([^"']+)["']/g;
const NAMESPACE_IMPORT = /\bimport\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from\s*["']([^"']+)["']/g;
const COMMENTS = /\/\*[\s\S]*?\*\/|(?<![:"'`])\/\/[^\n]*/g;
const MUTATING_METHODS = "add|push|unshift|splice|fill|copyWithin";

const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const stripExtension = (path: string): string => path.replace(/\.(?:[cm]?[jt]sx?)$/, "");

function dirnameOf(path: string): string {
  const slash = path.lastIndexOf("/");
  return slash < 0 ? "" : path.slice(0, slash);
}

function normalizeSegments(path: string): string {
  const out: string[] = [];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") out.pop();
    else out.push(segment);
  }
  return out.join("/");
}

/** Whether import `specifier`, written in `importer`, can name the module at `exporter`. */
function specifierNames(specifier: string, importer: string, exporter: string): boolean {
  const target = stripExtension(exporter);
  if (specifier.startsWith(".")) {
    const resolved = stripExtension(normalizeSegments(`${dirnameOf(importer)}/${specifier}`));
    return resolved === target || `${resolved}/index` === target;
  }
  // An alias (`@/lib/types`, `~/lib/types`, a baseUrl-relative path) cannot be resolved without the
  // project's tsconfig, so it counts when its tail names the exporter's path. A bare package name that
  // happens to end the same way is a precision cost only: the rule still has to fire on the scratch copy.
  const tail = stripExtension(normalizeSegments(specifier.replace(/^[@~]\//, "")));
  return tail !== "" && (target === tail || target.endsWith(`/${tail}`) || `${tail}/index` === target || target.endsWith(`/${tail}/index`));
}

function mutates(text: string, reference: string): boolean {
  const ref = escapeRegExp(reference);
  return new RegExp(`\\b${ref}\\s*(?:!\\s*)?(?:\\?\\s*)?\\.\\s*(?:${MUTATING_METHODS})\\s*\\(`).test(text)
    || new RegExp(`\\b${ref}\\s*!?\\s*\\[[^\\]]*\\]\\s*=(?!=)`).test(text)
    || new RegExp(`Object\\s*\\.\\s*assign\\s*\\(\\s*${ref}\\b`).test(text);
}

/**
 * Exported list names, by exporting file, that at least one OTHER file imports and mutates. Empty when
 * the scan has no such pair, so the common case costs one regex pass and no Semgrep run.
 */
export function crossFileMutatedGuardLists(files: readonly GuardListSource[]): Map<string, string[]> {
  const exported = new Map<string, string[]>();
  for (const file of files) {
    const names = [...file.text.matchAll(EXPORT_LIST)].map((match) => match[1]!);
    if (names.length > 0) exported.set(file.path, names);
  }
  const affected = new Map<string, Set<string>>();
  if (exported.size === 0) return new Map();
  for (const importer of files) {
    const text = importer.text.replace(COMMENTS, "");
    const references: { specifier: string; name: string; local: string }[] = [];
    for (const match of text.matchAll(NAMED_IMPORT)) {
      for (const part of match[1]!.split(",")) {
        const [name, local] = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/);
        if (name && /^[A-Za-z_$][\w$]*$/.test(name)) references.push({ specifier: match[2]!, name, local: local?.trim() || name });
      }
    }
    const namespaces = [...text.matchAll(NAMESPACE_IMPORT)].map((match) => ({ local: match[1]!, specifier: match[2]! }));
    for (const [exporter, names] of exported) {
      if (exporter === importer.path) continue;
      for (const name of names) {
        const direct = references.some((ref) => ref.name === name && specifierNames(ref.specifier, importer.path, exporter) && mutates(text, ref.local));
        const viaNamespace = namespaces.some((ns) => specifierNames(ns.specifier, importer.path, exporter) && mutates(text, `${ns.local}.${name}`));
        if (direct || viaNamespace) {
          if (!affected.has(exporter)) affected.set(exporter, new Set());
          affected.get(exporter)!.add(name);
        }
      }
    }
  }
  return new Map([...affected].map(([path, names]) => [path, [...names].sort()]));
}

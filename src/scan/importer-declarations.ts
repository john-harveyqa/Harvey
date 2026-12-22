// GitLab #3268: what a lockfile records for ONE importer's declaration. "The lockfile records the name somewhere" is
// not "the lockfile records this manifest's declaration": a newly added pin beside another importer's copy of the same
// package is installed by nobody's record, and was judged by nothing.

import { basename } from "node:path";
import { parse as parseYaml } from "yaml";

export type ImporterRecord =
  /** The importer declares it in the lockfile. `version` is what that importer resolves, where the lockfile says. */
  | { state: "recorded"; version?: string }
  /** The lockfile keeps a record per importer and holds none for this declaration. */
  | { state: "unrecorded" }
  /** The lockfile keeps no record per importer that Harvey reads (yarn.lock, package-lock v1, unparseable text). */
  | { state: "unknown" };

export interface LockfileImporters {
  /** `dir` is the declaring manifest's directory relative to the lockfile's ("" for its own). */
  record(dir: string, name: string, specifier: string, peerOnly: boolean): ImporterRecord;
}

const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

const parsed = (parse: () => unknown): unknown => {
  try {
    return parse();
  } catch {
    return undefined;
  }
};

// An override or resolution key names the package it replaces as `name`, `name@range`, `parent>name` or `**/name`, and
// npm nests them under a parent's key.
function overrides(value: unknown, name: string): boolean {
  if (!isRecord(value)) return false;
  return Object.entries(value).some(([key, inner]) => {
    const target = key.slice(key.lastIndexOf(">") + 1);
    const at = target.indexOf("@", 1);
    const bare = at > 0 ? target.slice(0, at) : target;
    return bare === name || bare.endsWith(`/${name}`) && !name.startsWith("@") && !bare.startsWith("@") || overrides(inner, name);
  });
}

// pnpm writes a selection as `1.2.3`, `1.2.3(peer@2.0.0)`, `1.2.3_peer@2.0.0`, `name@1.2.3` or `/name/1.2.3`.
function pnpmSelection(selected: string, name: string): string {
  const bare = selected.split("(")[0]!.replace(/^\//, "");
  const unprefixed = bare.startsWith(`${name}@`) || bare.startsWith(`${name}/`) ? bare.slice(name.length + 1) : bare;
  return unprefixed.split("_")[0]!;
}

/**
 * The per-importer records of the lockfile at `lockfile`, whose text is `text`; `manifestText` is the package.json
 * beside it, read for the overrides that make a lockfile record a specifier other than the manifest's.
 */
export function lockfileImporters(lockfile: string, text: string | undefined, manifestText: string | undefined): LockfileImporters {
  const unknown: LockfileImporters = { record: () => ({ state: "unknown" }) };
  if (text === undefined) return unknown;
  const manifest = parsed(() => JSON.parse(manifestText ?? "{}"));
  const declaredOverrides = isRecord(manifest) ? [manifest.overrides, manifest.resolutions, isRecord(manifest.pnpm) ? manifest.pnpm.overrides : undefined] : [];
  const file = basename(lockfile);

  if (file === "pnpm-lock.yaml") {
    const lock = parsed(() => parseYaml(text));
    if (!isRecord(lock)) return unknown;
    const importers = isRecord(lock.importers) ? lock.importers : { ".": lock };
    return { record: (dir, name, specifier, peerOnly) => {
      const importer = importers[dir === "" ? "." : dir] ?? importers[`./${dir}`];
      for (const section of SECTIONS) {
        const entries = isRecord(importer) ? importer[section] : undefined;
        if (!isRecord(entries) || !Object.hasOwn(entries, name)) continue;
        const entry = entries[name];
        const locked = isRecord(entry) ? entry.specifier : isRecord(importer) && isRecord(importer.specifiers) ? importer.specifiers[name] : undefined;
        if (typeof locked === "string" && locked !== specifier && ![lock.overrides, ...declaredOverrides].some((map) => overrides(map, name))) return { state: "unrecorded" };
        const selected = isRecord(entry) ? entry.version : entry;
        return { state: "recorded", ...(typeof selected === "string" ? { version: pnpmSelection(selected, name) } : {}) };
      }
      // pnpm records a peer only when it installs it, so a peer it does not list says nothing.
      return { state: peerOnly ? "unknown" : "unrecorded" };
    } };
  }

  if (file !== "package-lock.json" && file !== "npm-shrinkwrap.json") return unknown;
  const lock = parsed(() => JSON.parse(text));
  if (!isRecord(lock) || !isRecord(lock.packages)) return unknown;
  const packages = lock.packages;
  return { record: (dir, name, specifier, peerOnly) => {
    const importer = packages[dir];
    const locked = isRecord(importer) ? SECTIONS.flatMap((section) => {
      const entries = importer[section];
      return isRecord(entries) && typeof entries[name] === "string" ? [entries[name] as string] : [];
    }) : [];
    if (locked.length === 0) return { state: peerOnly ? "unknown" : "unrecorded" };
    if (!locked.includes(specifier) && !declaredOverrides.some((map) => overrides(map, name))) return { state: "unrecorded" };
    // Node resolution: the importer's own node_modules, then each directory above it.
    const parts = dir === "" ? [] : dir.split("/");
    for (let depth = parts.length; depth >= 0; depth--) {
      const copy = packages[[...parts.slice(0, depth), "node_modules", name].join("/")];
      if (copy === undefined) continue;
      return { state: "recorded", ...(isRecord(copy) && typeof copy.version === "string" ? { version: copy.version } : {}) };
    }
    return { state: "recorded" };
  } };
}

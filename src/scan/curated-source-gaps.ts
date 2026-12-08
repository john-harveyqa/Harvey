// GitLab #2672: the installed copies of a curated package (src/scan/dependencies.ts CURATED_DEP_CVES,
// and next for the end-of-life check) that the lockfile records WITHOUT a version Harvey can compare
// with an advisory range: a git, file or URL source in the version slot, no version at all, a link to a
// local directory, or Yarn Berry's `0.0.0-use.local` stand-in for a local package. The curated checks
// draw no row for such a copy, so each one is named here and disclosed as not assessed instead of
// being left out of the report. A copy with a release version is never listed, wherever it came from.

import { basename } from "node:path";
import { parse as parseYaml } from "yaml";
import { redactSecrets } from "../secret-redact.js";

export interface CuratedSourceGap {
  /** The lockfile the copy is recorded in, relative to the scanned root. */
  lockfile: string;
  name: string;
  /** Where the lockfile says the copy came from (the git, file or URL source, or the specifier it carries). */
  source: string;
  /** Why no comparable version is known, in the words the client report uses. */
  why: string;
}

// Yarn Berry gives a workspace, link, portal or file-protocol package this fixed number; it names no release.
const BERRY_LOCAL_VERSION = "0.0.0-use.local";

/** A version Harvey can place against an advisory range. A source string in the version slot reads as 0.0.0 and is not one. */
export function isComparableVersion(version: string): boolean {
  return /^v?\d/.test(version) && version !== BERRY_LOCAL_VERSION;
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

const sourceInVersionSlot = (version: string): string =>
  version === BERRY_LOCAL_VERSION ? "a local workspace, link or portal package (Yarn records it as 0.0.0-use.local)" : version;

function whyUnknown(version: string | undefined): string {
  if (version === undefined) return "the lockfile entry records no version";
  return version === BERRY_LOCAL_VERSION
    ? "Yarn gives a local package the placeholder version 0.0.0-use.local, which names no release"
    : "the lockfile's version field holds a source, not a release version";
}

function npmGaps(lockfile: string, text: string, names: ReadonlySet<string>): CuratedSourceGap[] {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return [];
  }
  if (!isRecord(raw)) return [];
  const gaps: CuratedSourceGap[] = [];
  // `npm:real@range` is an alias descriptor: the copy is the named target, whose release is not recorded.
  const targetOf = (name: string, version: string | undefined): string => (version?.startsWith("npm:") ? /^npm:((?:@[^/@]+\/)?[^@]+)(?:@|$)/.exec(version)?.[1] ?? name : name);
  const judge = (name: string, meta: Record<string, unknown>, source: (version: string | undefined) => string): void => {
    const version = typeof meta.version === "string" && meta.version !== "" ? meta.version : undefined;
    const target = targetOf(name, version);
    if (!names.has(target)) return;
    if (meta.link === true) {
      gaps.push({ lockfile, name: target, source: typeof meta.resolved === "string" ? `link to ${meta.resolved}` : "a link to a local directory", why: "npm records it as a link to a local directory, so no registry release is installed" });
      return;
    }
    if (version !== undefined && isComparableVersion(version)) return;
    gaps.push({ lockfile, name: target, source: source(version), why: version?.startsWith("npm:") ? "the lockfile records an alias descriptor, not the release it selected" : whyUnknown(version) });
  };
  if (isRecord(raw.packages)) {
    for (const [path, meta] of Object.entries(raw.packages)) {
      // The root project ("") and a first-party workspace folder outside node_modules are not installed dependencies.
      if (!path.includes("node_modules/") || !isRecord(meta)) continue;
      const pathName = path.replace(/^(?:.*\/)?node_modules\//, "");
      judge(typeof meta.name === "string" && meta.name !== "" ? meta.name : pathName, meta, (version) => version ?? (typeof meta.resolved === "string" ? meta.resolved : "no source recorded"));
    }
  } else if (isRecord(raw.dependencies)) {
    const walk = (dependencies: Record<string, unknown>): void => {
      for (const [name, meta] of Object.entries(dependencies)) {
        if (!isRecord(meta)) continue;
        judge(name, meta, (version) => version ?? "no source recorded");
        if (isRecord(meta.dependencies)) walk(meta.dependencies);
      }
    };
    walk(raw.dependencies);
  }
  return gaps;
}

function pnpmSource(spec: string, resolution: unknown): string {
  if (!isRecord(resolution)) return spec;
  if (typeof resolution.tarball === "string") return resolution.tarball;
  if (typeof resolution.repo === "string") return typeof resolution.commit === "string" ? `${resolution.repo}#${resolution.commit}` : resolution.repo;
  if (typeof resolution.directory === "string") return `file:${resolution.directory}`;
  return spec;
}

function pnpmGaps(lockfile: string, text: string, names: ReadonlySet<string>): CuratedSourceGap[] {
  let lock: unknown;
  try {
    lock = parseYaml(text);
  } catch {
    return [];
  }
  if (!isRecord(lock)) return [];
  const gaps: CuratedSourceGap[] = [];
  if (isRecord(lock.packages)) {
    for (const [key, meta] of Object.entries(lock.packages)) {
      const entry = isRecord(meta) ? meta : {};
      // v6 and v9 write `name@spec`, v5 `/name/spec`; a v5 git key (`host/owner/repo/commit`) names no package, its `name:` field does.
      const split = /^\/?(@?[^@/\s]+(?:\/[^@/\s]+)?)@(.+)$/.exec(key) ?? /^\/((?:@[^/]+\/)?[^/]+)\/(.+)$/.exec(key);
      const name = typeof entry.name === "string" && entry.name !== "" ? entry.name : split?.[1];
      if (!name || !names.has(name)) continue;
      const spec = (split?.[2] ?? key).replace(/\(.*$/, "");
      if (isComparableVersion(spec)) continue;
      gaps.push({ lockfile, name, source: pnpmSource(spec, entry.resolution), why: "the lockfile's package key holds a source, not a release version" });
    }
  }
  // A workspace link is recorded on the importer, not as a package entry.
  const importers = isRecord(lock.importers) ? Object.values(lock.importers) : [lock];
  for (const importer of importers) {
    if (!isRecord(importer)) continue;
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
      const dependencies = importer[section];
      if (!isRecord(dependencies)) continue;
      for (const [name, rawDependency] of Object.entries(dependencies)) {
        const selected = isRecord(rawDependency) ? rawDependency.version : rawDependency;
        if (names.has(name) && typeof selected === "string" && selected.startsWith("link:")) gaps.push({ lockfile, name, source: selected, why: "pnpm records it as a link to a local directory, so no registry release is installed" });
      }
    }
  }
  return gaps;
}

function yarnGaps(lockfile: string, text: string, names: ReadonlySet<string>): CuratedSourceGap[] {
  const gaps: CuratedSourceGap[] = [];
  let entry: { name: string; range: string; version?: string; resolved?: string } | undefined;
  const flush = (): void => {
    if (entry && names.has(entry.name) && (entry.version === undefined || !isComparableVersion(entry.version))) {
      gaps.push({ lockfile, name: entry.name, source: entry.resolved ?? (entry.version === undefined ? entry.range : sourceInVersionSlot(entry.version)), why: whyUnknown(entry.version) });
    }
    entry = undefined;
  };
  for (const line of text.split("\n")) {
    if (/^\S/.test(line) && line.trimEnd().endsWith(":")) {
      flush();
      if (line.startsWith("__metadata:")) continue;
      const selector = line.trim().replace(/:$/, "").split(/,\s*/)[0]!.replace(/^"|"$/g, "");
      const name = /^(@?[^@\s][^@]*)@/.exec(selector)?.[1];
      if (name) entry = { name, range: selector.slice(name.length + 1) };
      continue;
    }
    if (!entry) continue;
    const version = /^\s+version:?\s+"?([^"\s]+)"?\s*$/.exec(line)?.[1];
    if (version) entry.version = version;
    const resolved = /^\s+resol(?:ution|ved):?\s+"?([^"\s]+)"?\s*$/.exec(line)?.[1];
    if (resolved) entry.resolved = resolved;
  }
  flush();
  return gaps;
}

/**
 * Every installed copy of one of `names` that `lockfile` (a path relative to the scanned root, whose
 * text is `text`) records without a comparable version, one gap per distinct lockfile, package, source
 * and reason, in a fixed order. A lockfile of a kind Harvey does not read yields none: the dependency
 * inventory discloses it as unsupported.
 */
export function curatedSourceGaps(lockfile: string, text: string, names: ReadonlySet<string>): CuratedSourceGap[] {
  const file = basename(lockfile);
  const found = file === "package-lock.json" || file === "npm-shrinkwrap.json" ? npmGaps(lockfile, text, names)
    : file === "pnpm-lock.yaml" ? pnpmGaps(lockfile, text, names)
      : file === "yarn.lock" ? yarnGaps(lockfile, text, names)
        : [];
  // A git or URL source can carry credentials (https://user:token@host/...); the report must not.
  const distinct = new Map(found.map((raw) => ({ ...raw, source: redactSecrets(raw.source) })).map((gap) => [JSON.stringify([gap.lockfile, gap.name, gap.source, gap.why]), gap] as const));
  return [...distinct.values()].sort((a, b) => a.lockfile.localeCompare(b.lockfile) || a.name.localeCompare(b.name) || a.source.localeCompare(b.source));
}

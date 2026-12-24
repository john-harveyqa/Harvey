// GitLab #3268: what a lockfile records for ONE importer's declaration. "The lockfile records the name somewhere" is
// not "the lockfile records this manifest's declaration": a newly added pin beside another importer's copy of the same
// package is installed by nobody's record, and was judged by nothing.

import { basename, posix } from "node:path";
import { isComparableVersion, pnpmLockfileDocuments } from "../sbom.js";
import semver from "semver";
import { parse as parseYaml } from "yaml";

export type ImporterRecord =
  /**
   * The importer declares it in the lockfile. `copy` is the one of the caller's copies that importer resolves, where
   * the lockfile says. It is the caller's string, so no text read here reaches a report.
   */
  | { state: "recorded"; copy?: string; linked?: true; packaged?: true; absent?: never; removed?: never; dropped?: never; inert?: never; refusesFrozen?: never }
  /**
   * The lockfile keeps a record per importer, holds none for this declaration, and nothing it records explains that.
   * `linked` on any state: the entry selects a `link:`. `packaged`: the `packages` section has a key for its selection.
   * `unlisted` when it has an entry for the importer and that entry names the package in no section.
   * `refusesFrozen` when its format is one whose package manager was measured to refuse a frozen install then.
   */
  | { state: "unrecorded"; unlisted?: true; refusesFrozen?: true; listed?: true; ignored?: true; linked?: true; packaged?: true; absent?: true; removed?: true; dropped?: true; inert?: never }
  /**
   * An override or a hook may account for the difference, and whether it does is not established here. `unlisted` when
   * the lockfile holds no specifier at all for the declaration.
   */
  | { state: "uncertain"; unlisted?: true; linked?: true; packaged?: true; absent?: true; removed?: true; dropped?: true; inert?: true; refusesFrozen?: true }
  /** No record of the declaration that Harvey reads (Yarn Berry, package-lock v1, a specifier yarn.lock has no key for, unparseable text). */
  | { state: "unknown"; linked?: true; packaged?: true; absent?: never; removed?: never; dropped?: never; inert?: never; refusesFrozen?: never };

/** One manifest's declaration of one package, as the lockfile is asked about it. */
export interface ImporterDeclaration {
  /** The declaring manifest's directory relative to the lockfile's ("" for its own). */
  dir: string;
  name: string;
  /** The specifier of every section that declares it: a package manager records one of them. */
  specifiers: readonly string[];
  /** The declaring package's own name, which a pnpm `parent>name` override is keyed by. */
  importerName?: string;
  /** The declaring package's name is not known, so every `parent>name` override is taken as one that may be its own. */
  anyParent?: true;
  /** Declared under `optionalDependencies`, the only section pnpm's `ignoredOptionalDependencies` takes from. */
  optional?: true;
  /** Declared under `optionalDependencies` and no other section. */
  onlyOptional?: true;
}

/** GitLab #3374: the settings an install beside a lockfile reads now, for the two that leave a dependency out. */
interface PnpmSettings {
  overrides: unknown;
  ignored: unknown;
}

export interface LockfileImporters {
  recordFor(declaration: ImporterDeclaration, copies: readonly string[]): ImporterRecord;
}

const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

interface Override {
  parent?: string;
  range?: string;
  value: unknown;
}

/**
 * GitLab #3374: the current settings, from the lockfile folder's `package.json` and `pnpm-workspace.yaml` (`undefined`
 * where there is no such file). `undefined` where either does not parse. The `pnpm` field of `package.json` counts only
 * where `packageManager` pins pnpm 10 or older: pnpm 11 ignores it. The YAML's key is not counted for a pnpm pinned
 * before 10.5.
 */
export function pnpmSettings(manifest: string, workspace: string | undefined): PnpmSettings | undefined {
  let pkg: unknown;
  let yaml: unknown;
  try {
    pkg = JSON.parse(manifest);
    yaml = (workspace === undefined ? undefined : parseYaml(workspace)) ?? {};
  } catch {
    return undefined;
  }
  if (!isRecord(pkg) || !isRecord(yaml)) return undefined;
  const pinned = typeof pkg.packageManager === "string" ? /^pnpm@(\d+)\.(\d+)\./.exec(pkg.packageManager) : null;
  const [major, minor] = pinned ? [Number(pinned[1]), Number(pinned[2])] : [undefined, undefined];
  const readsYaml = major === undefined || major > 10 || (major === 10 && minor! >= 5);
  const own = major !== undefined && major <= 10 && isRecord(pkg.pnpm) ? pkg.pnpm : {};
  const inForce = (key: string): unknown => (readsYaml && yaml[key] !== undefined ? yaml[key] : own[key]);
  return { overrides: inForce("overrides"), ignored: inForce("ignoredOptionalDependencies") };
}

// The pnpm lockfile formats whose `install --frozen-lockfile` was measured to refuse an importer entry missing a
// declared dependency (pnpm 8.6.12, 8.15.9, 9.15.9, 11.18.0). pnpm 7.33.7, which writes 5.4, accepted it.
const FROZEN_REFUSING_FORMATS: ReadonlySet<unknown> = new Set(["6.0", "9.0"]);

// pnpm's own reading of an override key: `>` separates a parent only where the character before it is not a space,
// `|` or `@`, which is where it is a version comparator instead (`axios@>=1.0.0 <1.22.0`).
// Indexed by the overridden package once per lockfile: a scan of the whole map for each declaration asked about
// is work that grows with both (242-S1-1).
function overridesByName(map: unknown): ReadonlyMap<string, Override[]> {
  const byName = new Map<string, Override[]>();
  if (!isRecord(map)) return byName;
  const bare = (selector: string): { name: string; range?: string } => {
    const at = selector.indexOf("@", 1);
    return at > 0 ? { name: selector.slice(0, at), range: selector.slice(at + 1) } : { name: selector };
  };
  for (const [key, value] of Object.entries(map)) {
    const delimiter = key.search(/[^ |@]>/);
    const child = bare(delimiter === -1 ? key : key.slice(delimiter + 2));
    const entry = { ...(delimiter === -1 ? {} : { parent: bare(key.slice(0, delimiter + 1)).name }), ...(child.range === undefined ? {} : { range: child.range }), value };
    const found = byName.get(child.name);
    if (found) found.push(entry);
    else byName.set(child.name, [entry]);
  }
  return byName;
}

// Whether the version a specifier starts at satisfies an override key's range. Only the plain comparator forms are read;
// anything else answers no, which leaves the override's effect unestablished.
function rangeTakes(range: string, specifier: string): boolean {
  const release = /^[\^~]?v?(\d+)\.(\d+)\.(\d+)$/;
  const floor = release.exec(specifier.trim())?.slice(1).map(Number);
  if (!floor) return false;
  const order = (other: number[]): number => Math.sign(floor[0]! - other[0]! || floor[1]! - other[1]! || floor[2]! - other[2]!);
  const comparators = range.trim().split(/\s+/).map((part) => /^(<=|>=|<|>|=)?(\d+)\.(\d+)\.(\d+)$/.exec(part));
  return comparators.every((found) => {
    if (!found) return false;
    const sign = order(found.slice(2).map(Number));
    return { "<": sign < 0, "<=": sign <= 0, ">": sign > 0, ">=": sign >= 0, "=": sign === 0 }[found[1] ?? "="];
  });
}

// `*` matched piece by piece: the pattern is the client's, so it is not compiled into a regular expression.
function globTakes(pattern: string, name: string): boolean {
  const [first, ...rest] = pattern.split("*");
  const last = rest.pop();
  if (last === undefined) return pattern === name;
  if (name.length < first!.length + last.length || !name.startsWith(first!) || !name.endsWith(last)) return false;
  let from = first!.length;
  return rest.every((piece) => {
    const at = name.indexOf(piece, from);
    from = at + piece.length;
    return at >= 0 && from <= name.length - last.length;
  });
}

// Whether `ignoredOptionalDependencies` takes a name, as pnpm's matcher reads the list: the last pattern to apply
// decides, a `!` one taking the name back, and a list of nothing but `!` patterns takes every name they leave. Split
// once per lockfile and answered once per name: both lists are the client's.
function ignoreMatcher(patterns: readonly unknown[]): (name: string) => boolean {
  const written = patterns.filter((pattern): pattern is string => typeof pattern === "string")
    .map((pattern, at) => ({ at, negated: pattern.startsWith("!"), glob: pattern.startsWith("!") ? pattern.slice(1) : pattern }));
  const exact = new Map(written.filter((each) => !each.glob.includes("*")).map((each) => [each.glob, each]));
  const wild = written.filter((each) => each.glob.includes("*")).reverse();
  const onlyNegated = written.length > 0 && written.every((each) => each.negated);
  const answered = new Map<string, boolean>();
  return (name) => {
    let taken = answered.get(name);
    if (taken === undefined) {
      let last = exact.get(name);
      const later = wild.find((each) => each.at < (last?.at ?? -1) || globTakes(each.glob, name));
      if (later && later.at > (last?.at ?? -1)) last = later;
      answered.set(name, taken = last ? !last.negated : onlyNegated);
    }
    return taken;
  };
}

// Whether an override key's range takes any version a declared range allows. `undefined` where either is not a range
// semver reads, or is too long to parse.
function rangesOverlap(keyRange: string, specifier: string): boolean | undefined {
  if (keyRange.length > 1_024 || specifier.length > 1_024) return undefined;
  try {
    return semver.intersects(keyRange, specifier);
  } catch {
    return undefined;
  }
}

// pnpm writes a selection as `1.2.3`, `1.2.3(peer@2.0.0)`, `1.2.3_peer@2.0.0`, `name@1.2.3` or `/name/1.2.3`.
function pnpmSelection(selected: string, name: string): string {
  const bare = selected.split("(")[0]!.replace(/^\//, "");
  const unprefixed = bare.startsWith(`${name}@`) || bare.startsWith(`${name}/`) ? bare.slice(name.length + 1) : bare;
  return unprefixed.split("_")[0]!;
}

// The `packages` keys a selection can name: the selection itself (a source or an alias), or the package at that version
// as 9.0 (`name@v`), 6.0 (`/name@v`) and 5.4 (`/name/v`) key it, with any peer suffix in brackets left off.
function packageKeysOf(selected: string, name: string): string[] {
  return [selected, selected.split("(")[0]!].flatMap((version) => [version, `${name}@${version}`, `/${name}@${version}`, `/${name}/${version}`]);
}

// The key of the importer at `dir` (`""` for the root): the first of its two spellings that is the map's own and holds
// a map. pnpmImporterKeys and recordFor both ask here, so a member is counted only by the entry that is then read.
function importerKey(importers: Record<string, unknown>, dir: string): string | undefined {
  return [dir === "" ? "." : dir, `./${dir}`].find((key) => Object.hasOwn(importers, key) && isRecord(importers[key]));
}

// GitLab#3367: the project's document of a pnpm lockfile, which every question about an importer is asked of, its
// `packages` keys included: pnpm installs the project from that document alone, so a package only pnpm's own document
// holds does not back an importer's selection. Pnpm's document with no project document yet records nothing for the root.
function projectLock(text: string): unknown {
  const [project, env] = pnpmLockfileDocuments(text);
  return project === "" && env !== undefined ? { importers: { ".": {} } } : parseYaml(project);
}

/**
 * GitLab #3322: the importers a pnpm lockfile's document holds an entry map for, however each is written (`apps/a: {}`,
 * a flow map, a trailing comment). Empty where the YAML does not parse or has no `importers` map.
 */
export function pnpmImporterKeys(text: string): string[] {
  try {
    const lock = projectLock(text);
    // Only a key spelled as recordFor looks it up (`dir` or `./dir`): another spelling would cover a manifest whose
    // entry is then never found.
    const asLookedUp = (key: string): boolean => { const dir = key.replace(/^\.\//, ""); return posix.normalize(dir) === dir && !dir.endsWith("/"); };
    if (!isRecord(lock) || !isRecord(lock.importers)) return [];
    const importers = lock.importers;
    return Object.keys(importers).filter((key) => asLookedUp(key) && importerKey(importers, key.replace(/^\.\//, "")) === key);
  } catch {
    return [];
  }
}

/**
 * GitLab #3322: what a pnpm importer's entry says of one declaration, whose `specifiers` are those of every section
 * declaring it: `recorded` when the entry records it, `listed` when the entry names it, `linked` when it selects a
 * `link:`, `packaged` when the lockfile has a package for what it selects, `explained` when an override, the
 * lockfile's pnpmfile checksum or `ignoredOptionalDependencies` may account for what the lockfile does not record,
 * `removed` when one of them can have left the declaration out of the entry altogether (GitLab #3374): a pnpmfile,
 * an override of `-` whose key range is not shown to miss the declared one, or an ignored optional dependency.
 * `dropped` when the lockfile and the current settings both show pnpm installs nothing for it, `inert` when one names it under a range that misses, and `absent`
 * when the importer's entry omits it with nothing that can have left it out.
 */
export function entryAnswer(records: LockfileImporters, declaration: { dir: string; name: string; specifiers: readonly string[]; importerName?: string; optional?: boolean; onlyOptional?: boolean }): { recorded: boolean; linked: boolean; packaged: boolean; listed: boolean; explained: boolean; removed: boolean; dropped: boolean; inert: boolean; absent: boolean; refusesFrozen: boolean } {
  const { dir, name, specifiers, importerName, optional, onlyOptional } = declaration;
  // An importer's entry may list a `jsr:` alias under either name.
  const jsr = specifiers.map((range) => /^jsr:(@[^/@]+\/[^@/]+)(?:@|$)/.exec(range.trim())?.[1]).find((found) => found !== undefined);
  const answers = [name, ...(jsr ? [jsr] : [])].map((each) => records.recordFor({ dir, name: each, specifiers, ...(optional ? { optional: true as const } : {}), ...(onlyOptional ? { onlyOptional: true as const } : {}), ...(importerName === undefined ? { anyParent: true as const } : { importerName }) }, []));
  return {
    removed: answers.some((answer) => answer.removed === true),
    // Of the declared name alone: an override or pattern naming a `jsr:` alias's other name proves nothing.
    dropped: answers[0]!.dropped === true,
    inert: answers.some((answer) => answer.inert === true),
    absent: answers.every((answer) => answer.absent === true),
    refusesFrozen: answers.at(-1)!.refusesFrozen === true,
    recorded: answers.some((answer) => answer.state === "recorded"),
    linked: answers.some((answer) => answer.linked === true),
    packaged: answers.some((answer) => answer.packaged === true),
    listed: answers.some((answer) => answer.state === "recorded" || (answer.state === "unrecorded" && answer.listed === true) || (answer.state === "uncertain" && answer.unlisted !== true)),
    explained: answers.some((answer) => answer.state === "uncertain" || (answer.state === "unrecorded" && answer.ignored === true)),
  };
}

type EntryAnswer = ReturnType<typeof entryAnswer>;

/**
 * GitLab #3374: the row the lockfile-sync check draws for one pnpm declaration, if any. The inventory asks the same
 * function before it counts an importer as covered. `recorded`: the lockfile records the package under some name.
 * `quiet`: see `quietWhenExplained`. `compared`: not a local or source range, or a workspace sibling.
 *
 * GitLab #3322: an unrecorded name draws no drift where its entry selects a `link:`, or where a package stands for
 * what the entry selects (a `file:` source names no version), for an entry that records the declaration, one an
 * override or hook may have rewritten, and a quiet unit. A selection with no package is a broken lockfile.
 */
export function syncVerdict(said: EntryAnswer, unit: { hooked: boolean; compared: boolean; recorded: boolean; quiet: boolean }): "left-out" | "elsewhere" | "drift" | undefined {
  if (!said.listed && (said.removed || unit.hooked)) return "left-out";
  if (!unit.compared) return undefined;
  if (unit.recorded) return said.absent && !unit.hooked ? "elsewhere" : undefined;
  const rewritten = said.listed && said.explained;
  if (said.linked || (said.packaged && (said.recorded || rewritten || unit.quiet)) || (unit.quiet && (unit.hooked || rewritten))) return undefined;
  return "drift";
}

// Whether a line of a pnpm settings file, comments apart, names a pnpmfile.
export function namesPnpmfile(text: string): boolean {
  return text.split("\n").some((line) => !/^\s*[#;]/.test(line) && line.toLowerCase().includes("pnpmfile"));
}

/** The per-importer records of the lockfile at `lockfile`, whose text is `text`. */
export function lockfileImporters(lockfile: string, text: string | undefined, settings?: PnpmSettings): LockfileImporters {
  const unknown: LockfileImporters = { recordFor: () => ({ state: "unknown" }) };
  if (text === undefined) return unknown;
  const file = basename(lockfile);

  if (file === "pnpm-lock.yaml") {
    let lock: unknown;
    try {
      lock = projectLock(text);
    } catch {
      return unknown;
    }
    if (!isRecord(lock)) return unknown;
    const importers = isRecord(lock.importers) ? lock.importers : { ".": lock };
    const overrides = overridesByName(lock.overrides);
    const refusesFrozen = FROZEN_REFUSING_FORMATS.has(lock.lockfileVersion);
    // pnpm matches these with `*` wildcards and `!` negations. `ignored` takes either as matching any name; `removed`,
    // which takes a drift row away, matches them against the name.
    const patterns: unknown[] = Array.isArray(lock.ignoredOptionalDependencies) ? lock.ignoredOptionalDependencies : [];
    const anyMayBeIgnored = patterns.some((pattern) => typeof pattern !== "string" || pattern.includes("*") || pattern.startsWith("!"));
    const ignoredNames = new Set(patterns);
    const ignoreTakes = ignoreMatcher(patterns);
    const packageKeys = new Set(isRecord(lock.packages) ? Object.keys(lock.packages) : []);
    const configured = overridesByName(settings?.overrides);
    const stillIgnored = ignoreMatcher(Array.isArray(settings?.ignored) ? settings.ignored : []);
    return { recordFor: ({ dir, name, specifiers, importerName, anyParent, optional, onlyOptional }, copies) => {
      const key = importerKey(importers, dir);
      const importer = key === undefined ? undefined : importers[key];
      let locked: unknown;
      let selected: unknown;
      let listed = false;
      for (const section of SECTIONS) {
        const entries = isRecord(importer) ? importer[section] : undefined;
        if (!isRecord(entries) || !Object.hasOwn(entries, name)) continue;
        const entry = entries[name];
        locked = isRecord(entry) ? entry.specifier : isRecord(importer) && isRecord(importer.specifiers) ? importer.specifiers[name] : undefined;
        selected = isRecord(entry) ? entry.version : entry;
        listed = true;
        break;
      }
      // pnpm writes a `workspace:` or `link:` dependency as `link:` and gives it no `packages` entry. Every other form
      // (a registry version, an alias, a tarball, a git or `file:` source) has one, whether or not it names a version.
      const holds: { linked?: true; packaged?: true } = typeof selected !== "string" ? {} : selected.startsWith("link:") ? { linked: true }
        : packageKeysOf(selected, name).some((key) => packageKeys.has(key)) ? { packaged: true } : {};
      const recorded = (): ImporterRecord => {
        const version = typeof selected === "string" ? pnpmSelection(selected, name) : undefined;
        return { state: "recorded", ...holds, copy: copies.find((copy) => copy === version && isComparableVersion(copy)) };
      };
      if (listed && (typeof locked !== "string" || specifiers.includes(locked))) return recorded();
      // A .pnpmfile hook rewrites specifiers in ways the lockfile does not record.
      const uncertain: ImporterRecord = { state: "uncertain", ...holds, ...(listed ? {} : { unlisted: true as const }) };
      // A `parent>name` override reaches a direct dependency only of the package named `parent`.
      const applies = (entry: Override): boolean => anyParent || entry.parent === undefined || entry.parent === importerName;
      const applicable = (overrides.get(name) ?? []).filter(applies);
      const removals = listed ? [] : applicable.filter((entry) => entry.value === "-")
        .map((entry) => ({ entry, overlaps: entry.range === undefined ? specifiers.map(() => true) : specifiers.map((specifier) => rangesOverlap(entry.range!, specifier)) }));
      const mayRemove = removals.some((each) => each.overlaps.some((overlap) => overlap !== false));
      // 271-S3-1, 271-R3-1: a lockfile can be stale, so nothing is taken as not installed unless the current settings
      // say so too: the same `-` override, keyed by no parent, taking every declared range with no other override of
      // the name beside it; or an ignore pattern for a declaration only `optionalDependencies` holds.
      const current = (configured.get(name) ?? []).filter(applies);
      const overridden = [...applicable, ...current].every((entry) => entry.value === "-")
        && removals.some(({ entry, overlaps }) => entry.parent === undefined && overlaps.every((overlap) => overlap === true)
          && current.some((now) => now.parent === undefined && now.range === entry.range));
      const skipped = onlyOptional === true && ignoreTakes(name) && stillIgnored(name);
      const dropped = !listed && lock.pnpmfileChecksum === undefined && (overridden || skipped);
      const removal = { removed: true as const, ...(dropped ? { dropped: true as const } : {}) };
      if (lock.pnpmfileChecksum !== undefined) return listed ? uncertain : { ...uncertain, ...removal };
      // GitLab #3374: a version override rewrites an entry and never leaves one out.
      const removed = !listed && (mayRemove || (optional === true && ignoreTakes(name)));
      const absence = listed ? {} : removed ? removal : isRecord(importer) ? { absent: true as const, ...(refusesFrozen ? { refusesFrozen: true as const } : {}) } : {};
      if (applicable.length === 0) {
        // pnpm leaves a name matched by `ignoredOptionalDependencies` out of the importer's entry on purpose.
        const ignored = anyMayBeIgnored || ignoredNames.has(name);
        return { ...absence, state: "unrecorded", ...holds, ...(listed ? { listed: true as const } : {}), ...(!listed && ignored ? { ignored: true as const } : {}), ...(!listed && !ignored && isRecord(importer) ? { unlisted: true as const, ...(refusesFrozen ? { refusesFrozen: true as const } : {}) } : {}) };
      }
      // pnpm writes the override's value as the specifier it records for a direct dependency the override took.
      const took = listed && applicable.some((entry) => entry.value === locked && (entry.range === undefined || specifiers.some((specifier) => rangeTakes(entry.range!, specifier))));
      return took ? recorded() : { ...uncertain, ...absence, ...(removals.length > 0 && !removed ? { inert: true as const } : {}) };
    } };
  }

  if (file === "yarn.lock") {
    if (/^__metadata:\s*$/m.test(text)) return unknown;
    // Yarn v1 keys each entry by every `name@specifier` it answers, a specifier a resolution replaced among them, so a
    // key is a record of the declaration. No copy is returned: the key names no importer to credit one to.
    const keys = new Set(text.split("\n").filter((line) => /^\S.*:\s*$/.test(line))
      .flatMap((line) => line.trim().replace(/:$/, "").split(/,\s*/).map((selector) => selector.replace(/^"|"$/g, ""))));
    return { recordFor: ({ name, specifiers }) => ({ state: specifiers.some((specifier) => keys.has(`${name}@${specifier}`)) ? "recorded" : "unknown" }) };
  }

  if (file !== "package-lock.json" && file !== "npm-shrinkwrap.json") return unknown;
  let lock: unknown;
  try {
    lock = JSON.parse(text);
  } catch {
    return unknown;
  }
  if (!isRecord(lock) || !isRecord(lock.packages)) return unknown;
  const packages = lock.packages;
  // npm copies each importer's declarations into its entry. A lockfile with none anywhere keeps no record to compare.
  const keepsRecords = Object.entries(packages).some(([key, entry]) => !key.includes("node_modules/") && isRecord(entry)
    && SECTIONS.some((section) => isRecord(entry[section]) && Object.keys(entry[section] as object).length > 0));
  if (!keepsRecords) return unknown;
  return { recordFor: ({ dir, name, specifiers }, copies) => {
    const importer = packages[dir];
    // npm records the manifest's own specifier, override or not (it refuses one that changes a direct dependency).
    const listed = isRecord(importer) && SECTIONS.some((section) => {
      const entries = importer[section];
      return isRecord(entries) && specifiers.includes(entries[name] as string);
    });
    if (!listed) return { state: "unrecorded", ...(isRecord(importer) && !SECTIONS.some((section) => isRecord(importer[section]) && Object.hasOwn(importer[section] as object, name)) ? { unlisted: true as const } : {}) };
    // Node resolution: the importer's own node_modules, then each directory above it.
    const parts = dir === "" ? [] : dir.split("/");
    for (let depth = parts.length; depth >= 0; depth--) {
      const installed = packages[[...parts.slice(0, depth), "node_modules", name].join("/")];
      if (installed === undefined) continue;
      return { state: "recorded", copy: copies.find((copy) => isRecord(installed) && copy === installed.version && isComparableVersion(copy)) };
    }
    return { state: "recorded" };
  } };
}

// GitLab #1509, revised by #1544: whether each lockfile entry is the npm registry's artifact, for the
// OSV tier rule (osvMatchTier). OSV's npm ranges describe the artifacts the npm registry published
// under a name and version. An entry carrying different bytes under the same name and version (a
// fork that patched the bug, or one that never had it) is not an exact version match, so it stays at
// review. manifest-osv.ts refuses non-registry specifiers on the declared-range path for the same
// reason ("not a registry version range").
//
// #1544 (operator ruling 2026-10-23) decides this by CONTENT, not by host: an entry is the registry
// artifact when the integrity hash the lockfile recorded equals the npm registry's published
// `dist.integrity` for that name@version (src/scan/registry-integrity.ts), whichever server, mirror
// or file delivered it. A different hash (a fork, an internally patched build) stays review with the
// mismatch named; no hash, a failed lookup, or a version the registry does not publish stays review
// too (fail closed). This replaced MR !76's host allow-list, which kept every private-mirror npm and
// Yarn classic entry at review while accepting any pnpm or Berry entry whatever registry served it.
//
// What records the bytes, per format Harvey selects for osv-scanner (OSV_LOCKFILES):
//   package-lock.json v2/v3  packages["…node_modules/<name>"].integrity (and .resolved, for the reason)
//   package-lock.json v1     the nested `dependencies` tree, with the same two fields
//   yarn.lock classic        `integrity` (and `resolved`)
//   pnpm-lock.yaml           packages[key].resolution.integrity, whether or not a `tarball` is named
//   yarn.lock Berry          `checksum`, a hash of Yarn's own cache archive: a different format from
//                            the registry's dist.integrity, so it is NOT compared. A Berry entry keeps
//                            MR !76's rule (an `<name>@npm:<version>` resolution with a checksum) and
//                            every row it reaches says so: the ruling's "disclosed, not silently
//                            treated as matching".
import { parse as parseYaml } from "yaml";
import { pnpmLockfileDocuments } from "../sbom.js";
import { RegistryIntegrityAbort, type RegistryIntegrityInput } from "./registry-integrity.js";

/** One lockfile entry's evidence of what it installs. */
export type ArtifactEvidence =
  | { kind: "gap"; reason: string }
  | { kind: "integrity"; integrity: string; from?: string }
  | { kind: "yarn-berry" };

/** Whether an identity's entries are the registry artifact: the basis the row states, or the gap. */
export type ArtifactProvenance = { gap: string } | { basis: string };

const identity = (name: string, version: string): string => `${name}@${version}`;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** The package an npm-shaped tarball URL names (`…/<name>/-/<basename>-<version>.tgz`) on any host. */
function tarballPackageName(url: URL, version: string): string | undefined {
  let path: string;
  try { path = decodeURIComponent(url.pathname); } catch { return undefined; }
  const match = /(?:^|\/)((?:@[^/]+\/)?[^/@][^/]*)\/-\/([^/]+)$/.exec(path);
  if (!match) return undefined;
  const name = match[1]!;
  return match[2] === `${name.split("/").at(-1)}-${version}.tgz` ? name : undefined;
}

/** The basis sentence a Yarn Berry high row carries; the free report's per-package rollup finds its
 *  rows by this text (src/quick-scan-dependency-rollup.ts). */
export const BERRY_DISCLOSURE = "Yarn Berry records an npm: registry resolution with a checksum, but Berry's checksum hashes Yarn's own cache archive, a different format from the npm registry's dist.integrity, so its bytes were not compared with the registry's; the entry is accepted on its npm: resolution, whichever registry .yarnrc.yml names";

/** Where a source specifier says an entry came from, for the row's reason; or a gap when the
 *  specifier names no fetched package at all (a link or a workspace). */
function sourceOf(spec: string): { from: string } | { gap: string } {
  const host = (() => { try { return new URL(spec.replace(/^git\+/, "")).hostname || undefined; } catch { return undefined; } })();
  if (/^(?:git[+:]|github:|gitlab:|bitbucket:|gist:)/.test(spec)) return { from: `a git repository${host ? ` (${host})` : ""}` };
  if (spec.startsWith("file:")) return { from: "a local file (file:)" };
  if (/^(?:link:|portal:)/.test(spec)) return { gap: "linked from a local directory, not fetched as a package" };
  if (spec.startsWith("workspace:")) return { gap: "a workspace package, not fetched as a package" };
  if (spec.startsWith("patch:")) return { gap: "a Yarn patch: resolution, which modifies the published package" };
  let url: URL;
  try { url = new URL(spec); } catch { return { from: "a source Harvey does not recognise" }; }
  return { from: ["https:", "http:"].includes(url.protocol) ? `${url.protocol}//${url.hostname}` : `a ${url.protocol} source` };
}

/** The evidence of an entry whose bytes are recorded (or not) as `integrity`, fetched from `spec`. */
function hashed(integrity: string | undefined, spec: string | undefined, missingSource: string): ArtifactEvidence {
  const source = spec ? sourceOf(spec) : undefined;
  if (source && "gap" in source) return { kind: "gap", reason: source.gap };
  const from = source?.from;
  if (integrity) return { kind: "integrity", integrity, ...(from ? { from } : {}) };
  return { kind: "gap", reason: `recorded with no integrity hash${from ? ` (fetched from ${from})` : missingSource}, so its bytes are not established as the npm registry's` };
}

/** Accumulates every distinct entry recorded for a name@version: osv-scanner reports the identity
 *  once without saying which entry, so each one must be the registry artifact. */
class Entries {
  private readonly entries = new Map<string, Map<string, ArtifactEvidence>>();
  add(name: string, version: string, evidence: ArtifactEvidence): void {
    const key = identity(name, version);
    const known = this.entries.get(key) ?? new Map<string, ArtifactEvidence>();
    known.set(JSON.stringify(evidence), evidence);
    this.entries.set(key, known);
  }
  get all(): Map<string, ArtifactEvidence[]> {
    return new Map([...this.entries].map(([key, known]) => [key, [...known.values()]]));
  }
}

function packageLockSources(text: string): Map<string, ArtifactEvidence[]> {
  const raw: unknown = JSON.parse(text);
  if (!record(raw)) throw new Error("package-lock.json is not an object");
  const entries = new Entries();
  const entry = (name: string, meta: Record<string, unknown>): void => {
    if (typeof meta.version !== "string" || !meta.version) return;
    const resolved = typeof meta.resolved === "string" && meta.resolved ? meta.resolved : undefined;
    const integrity = typeof meta.integrity === "string" && meta.integrity ? meta.integrity : undefined;
    entries.add(name, meta.version, hashed(integrity, resolved, meta.inBundle || meta.bundled ? " (bundled inside its parent's tarball)" : " and no resolved source"));
  };
  if (record(raw.packages)) {
    for (const [path, meta] of Object.entries(raw.packages)) {
      if (!path.includes("node_modules/") || !record(meta) || meta.link) continue;
      entry(typeof meta.name === "string" && meta.name ? meta.name : path.replace(/^(?:.*\/)?node_modules\//, ""), meta);
    }
  } else if (record(raw.dependencies)) {
    const walk = (dependencies: Record<string, unknown>): void => {
      for (const [name, meta] of Object.entries(dependencies)) {
        if (!record(meta)) continue;
        entry(name, meta);
        if (record(meta.dependencies)) walk(meta.dependencies);
      }
    };
    walk(raw.dependencies);
  }
  return entries.all;
}

function pnpmSources(text: string): Map<string, ArtifactEvidence[]> {
  const { project, env } = pnpmLockfileDocuments(text);
  const documents: unknown[] = [project, ...(env === undefined ? [] : [env])].map((document) => parseYaml(document));
  const entries = new Entries();
  for (const [key, meta] of documents.flatMap((raw) => {
    if (!record(raw)) throw new Error("pnpm-lock.yaml is not a mapping");
    return Object.entries(record(raw.packages) ? raw.packages : {});
  })) {
    if (!record(meta)) continue;
    // The same key shapes src/sbom.ts parsePnpmLock reads: v5 /name/1.0.0, v6 /name@1.0.0(peer), v9 name@1.0.0.
    const keyed = /^\/?(@?[^@\s/]+(?:\/[^@\s/]+)?)[@/]([0-9][^(:\s]*)/.exec(key);
    // v9 keys a source entry by its source (`name@git+https://…`, `name@https://…`): no numeric version in
    // the key, so the name is the scope-aware prefix and the version comes from `version:`.
    const sourceKeyed = /^\/?(@?[^@\s/]+(?:\/[^@\s/]+)?)@/.exec(key);
    const name = typeof meta.name === "string" ? meta.name : keyed?.[1] ?? (typeof meta.version === "string" ? sourceKeyed?.[1] : undefined);
    const version = typeof meta.version === "string" ? meta.version : keyed?.[2];
    if (!name || !version) continue;
    const resolution = record(meta.resolution) ? meta.resolution : undefined;
    const integrity = typeof resolution?.integrity === "string" && resolution.integrity ? resolution.integrity : undefined;
    if (!resolution) entries.add(name, version, { kind: "gap", reason: "recorded with no resolution, so its bytes are not established as the npm registry's" });
    else if (resolution.type === "directory" || "directory" in resolution) entries.add(name, version, { kind: "gap", reason: "linked from a local directory, not fetched as a package" });
    else if (resolution.type === "git" || "repo" in resolution || "commit" in resolution) entries.add(name, version, hashed(integrity, `git+${typeof resolution.repo === "string" ? resolution.repo : ""}`, ""));
    // An integrity-only resolution is pnpm's registry protocol: the registry's host lives in .npmrc,
    // not in the lockfile, so the content comparison is the only provenance check there is.
    else entries.add(name, version, hashed(integrity, typeof resolution.tarball === "string" ? resolution.tarball : undefined, ""));
  }
  return entries.all;
}

function yarnSources(text: string): Map<string, ArtifactEvidence[]> {
  const berry = /^__metadata:\s*$/m.test(text);
  const entries = new Entries();
  const blocks = text.split(/\n(?=\S)/);
  for (const block of blocks) {
    const [header, ...body] = block.split("\n");
    if (!header || header.startsWith("#") || header.startsWith("__metadata:") || !header.trimEnd().endsWith(":")) continue;
    const field = (name: RegExp): string | undefined => {
      for (const line of body) {
        const match = new RegExp(`^ {2}${name.source}:?\\s+"?([^"\\s]+)"?\\s*$`).exec(line);
        if (match) return match[1];
      }
      return undefined;
    };
    const version = field(/version/);
    const headerName = /^"?(@?[^@"\s][^@"]*)@/.exec(header)?.[1];
    if (!version || !headerName) continue;
    if (berry) {
      const resolution = field(/resolution/);
      const located = resolution ? /^(@?[^@]+)@(.+)$/.exec(resolution) : undefined;
      const name = located?.[1] ?? headerName;
      const locator = located?.[2];
      const source = locator && locator !== `npm:${version}` ? sourceOf(locator) : undefined;
      if (!locator) entries.add(name, version, { kind: "gap", reason: "recorded with no resolution, so its bytes are not established as the npm registry's" });
      else if (source) entries.add(name, version, { kind: "gap", reason: "gap" in source ? source.gap : `resolved from ${source.from}, not an npm: registry resolution, and Yarn Berry records no hash comparable with the registry's dist.integrity` });
      else entries.add(name, version, field(/checksum/) ? { kind: "yarn-berry" } : { kind: "gap", reason: "recorded with no checksum, so its bytes are not established as the npm registry's" });
      continue;
    }
    const resolved = field(/resolved/);
    let url: URL | undefined;
    try { url = resolved ? new URL(resolved) : undefined; } catch { url = undefined; }
    // A classic alias (`foo@npm:bar@1`) resolves bar's tarball; the URL names the package OSV reports.
    const name = (url && tarballPackageName(url, version)) ?? headerName;
    entries.add(name, version, hashed(field(/integrity/), resolved, " and no resolved source"));
  }
  return entries.all;
}

/**
 * Every name@version a lockfile records, mapped to the evidence of each distinct entry carrying it.
 * Undefined when the lockfile fails to parse; a format other than package-lock, pnpm-lock or
 * yarn.lock is refused, never guessed at.
 */
export function lockfileArtifactSources(path: string, text: string): Map<string, ArtifactEvidence[]> | undefined {
  try {
    if (path.endsWith("package-lock.json")) return packageLockSources(text);
    if (path.endsWith("pnpm-lock.yaml")) return pnpmSources(text);
    if (path.endsWith("yarn.lock")) return yarnSources(text);
  } catch { /* An unparseable lockfile establishes no source; the caller keeps its rows at review. */ }
  return undefined;
}

/** SRI hashes by algorithm: `sha512-abc sha1-def` -> sha512 -> {abc}, sha1 -> {def}. */
function sriHashes(value: string): Map<string, Set<string>> {
  const hashes = new Map<string, Set<string>>();
  for (const token of value.trim().split(/\s+/)) {
    const match = /^([a-z0-9]+)-([^?]+)/i.exec(token);
    if (!match) continue;
    const algorithm = match[1]!.toLowerCase();
    hashes.set(algorithm, (hashes.get(algorithm) ?? new Set()).add(match[2]!));
  }
  return hashes;
}

/** "match" when every algorithm both sides carry agrees; "incomparable" when they share none. */
function compareIntegrity(recorded: string, published: string): "match" | "mismatch" | "incomparable" {
  const mine = sriHashes(recorded);
  const theirs = sriHashes(published);
  const shared = [...mine.keys()].filter((algorithm) => theirs.has(algorithm));
  if (shared.length === 0) return "incomparable";
  return shared.every((algorithm) => [...mine.get(algorithm)!].some((digest) => theirs.get(algorithm)!.has(digest))) ? "match" : "mismatch";
}

/**
 * Whether every entry of name@version is the npm registry's artifact, by content (#1544). Looks the
 * registry up at most once. A lookup failure becomes a gap; a RegistryIntegrityAbort (a stale
 * committed snapshot) propagates, because a replay that lacks an answer must not become a review row.
 */
export async function registryArtifactProvenance(evidence: readonly ArtifactEvidence[], name: string, version: string, registry: RegistryIntegrityInput): Promise<ArtifactProvenance> {
  const subject = identity(name, version);
  if (evidence.length === 0) return { gap: "recorded with no entry Harvey could read" };
  const provenance = "unavailable" in registry ? "" : registry.provenance;
  let published: { integrity: string | null } | { failure: string } | undefined;
  const publishedIntegrity = async (): Promise<{ integrity: string | null } | { failure: string }> => {
    if ("unavailable" in registry) return { failure: registry.unavailable };
    try {
      return { integrity: await registry.publishedIntegrity(name, version) };
    } catch (error) {
      if (error instanceof RegistryIntegrityAbort) throw error;
      return { failure: `the lookup failed: ${error instanceof Error ? error.message : String(error)}` };
    }
  };
  const gaps: string[] = [];
  const bases = new Set<string>();
  for (const entry of evidence) {
    if (entry.kind === "gap") { gaps.push(entry.reason); continue; }
    if (entry.kind === "yarn-berry") { bases.add(BERRY_DISCLOSURE); continue; }
    const recorded = `recorded with integrity ${entry.integrity}${entry.from ? ` (fetched from ${entry.from})` : ""}`;
    published ??= await publishedIntegrity();
    if ("failure" in published) {
      gaps.push(`${recorded}, which was not compared with the npm registry's published dist.integrity for ${subject} because ${published.failure}`);
    } else if (published.integrity === null) {
      gaps.push(`${recorded}, but the npm registry publishes no ${subject} to compare it with (${provenance}), so it is not established as a registry artifact`);
    } else {
      const verdict = compareIntegrity(entry.integrity, published.integrity);
      if (verdict === "match") bases.add(`its recorded integrity equals the npm registry's published dist.integrity for ${subject}, ${provenance}`);
      else if (verdict === "mismatch") gaps.push(`${recorded}, which differs from the npm registry's published dist.integrity for ${subject} (${published.integrity}): the same name and version with different bytes, such as a fork or an internally patched build`);
      else gaps.push(`${recorded}, which shares no hash algorithm with the npm registry's published dist.integrity for ${subject} (${published.integrity}), so the two were not compared`);
    }
  }
  return gaps.length ? { gap: gaps.join("; ") } : { basis: [...bases].join("; ") };
}

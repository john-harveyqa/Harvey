// GitLab #1509: where each lockfile entry was fetched from, for the OSV tier rule (osvMatchTier).
// OSV's npm ranges describe the artifacts the npm registry published under a name and version. An
// entry fetched from a git repository, a non-registry URL or a local file can share that name and
// version while carrying different code (a fork that patched the bug, or one that never had it), so
// a version match against it is not exact and stays at review. An entry with no integrity hash has
// no recorded bytes either, so it is held to the same bar. manifest-osv.ts refuses the same sources
// on the declared-range path ("not a registry version range").
//
// What records the source, per format Harvey selects for osv-scanner (OSV_LOCKFILES):
//   package-lock.json v2/v3  packages["…node_modules/<name>"].resolved (a URL) and .integrity
//   package-lock.json v1     the nested `dependencies` tree, with the same two fields
//   yarn.lock classic        `resolved "<url>"` and `integrity`
//   yarn.lock Berry          `resolution: "<name>@<protocol>:…"` (npm: is the registry) and `checksum`
//   pnpm-lock.yaml           packages[key].resolution: {integrity} alone is the registry protocol;
//                            `tarball`, `repo`/`commit`/`type: git` and `directory` name another source
// Berry and pnpm record a registry resolution without the registry's host (that lives in .yarnrc.yml
// or .npmrc, which the lockfile does not carry), so a registry-protocol resolution is accepted as a
// registry artifact. package-lock and Yarn classic record the URL itself, which must be a tarball of
// this exact name and version on the npm registry (registry.npmjs.org, or registry.yarnpkg.com, Yarn's
// alias of it) or on a registry the lockfile declares. The only declaration Harvey reads is a pnpm
// lockfile's top-level `registry:`; package-lock and yarn.lock have no such field.
import { parse as parseYaml } from "yaml";

const NPM_REGISTRIES = ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"];

const identity = (name: string, version: string): string => `${name}@${version}`;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** The package a registry tarball URL names, when its path is `<name>/-/<basename>-<version>.tgz`
 *  under one of `registries`. */
function registryTarballName(url: URL, version: string, registries: readonly string[]): string | undefined {
  const base = registries.find((registry) => url.href.startsWith(registry));
  if (!base) return undefined;
  let path: string;
  try { path = decodeURIComponent(url.pathname.slice(new URL(base).pathname.length)); } catch { return undefined; }
  const match = /^(@[^/]+\/[^/]+|[^/@][^/]*)\/-\/([^/]+)$/.exec(path);
  if (!match) return undefined;
  const name = match[1]!;
  return match[2] === `${name.split("/").at(-1)}-${version}.tgz` ? name : undefined;
}

function hostOf(spec: string): string | undefined {
  try { return new URL(spec.replace(/^git\+/, "")).hostname || undefined; } catch { return undefined; }
}

/** Why a source specifier is not the registry artifact `name@version`, or undefined when it is. */
function sourceGap(spec: string, name: string, version: string, registries: readonly string[]): string | undefined {
  const host = hostOf(spec);
  if (/^(?:git[+:]|github:|gitlab:|bitbucket:|gist:)/.test(spec)) return `fetched from a git repository${host ? ` (${host})` : ""}, not the npm registry`;
  if (spec.startsWith("file:")) return "fetched from a local file (file:), not the npm registry";
  if (/^(?:link:|portal:)/.test(spec)) return "linked from a local directory, not fetched from the npm registry";
  if (spec.startsWith("workspace:")) return "a workspace package, not fetched from the npm registry";
  if (spec.startsWith("patch:")) return "a Yarn patch: resolution, which modifies the published package";
  let url: URL;
  try { url = new URL(spec); } catch { return "fetched from a source Harvey does not recognise as the npm registry"; }
  if (!["https:", "http:"].includes(url.protocol)) return `fetched from a ${url.protocol} source, not the npm registry`;
  if (!registries.some((registry) => url.href.startsWith(registry))) return `fetched from ${url.protocol}//${url.hostname}, a URL outside the npm registry`;
  if (registryTarballName(url, version, registries) !== name) return `fetched from a registry tarball (${url.hostname}) whose path does not name ${name}@${version}`;
  return undefined;
}

/** Accumulates one verdict per name@version: an identity is a registry artifact only when every
 *  entry carrying it is, because osv-scanner reports the identity once without saying which entry. */
class Verdicts {
  private readonly gaps = new Map<string, Set<string>>();
  add(name: string, version: string, gaps: (string | undefined)[]): void {
    const key = identity(name, version);
    const reasons = this.gaps.get(key) ?? new Set<string>();
    for (const gap of gaps) if (gap) reasons.add(gap);
    this.gaps.set(key, reasons);
  }
  get entries(): Map<string, string | undefined> {
    return new Map([...this.gaps].map(([key, reasons]) => [key, reasons.size ? [...reasons].join("; ") : undefined]));
  }
}

function packageLockSources(text: string): Map<string, string | undefined> {
  const raw: unknown = JSON.parse(text);
  if (!record(raw)) throw new Error("package-lock.json is not an object");
  const verdicts = new Verdicts();
  const entry = (name: string, meta: Record<string, unknown>): void => {
    if (typeof meta.version !== "string" || !meta.version) return;
    const resolved = typeof meta.resolved === "string" && meta.resolved ? meta.resolved : undefined;
    verdicts.add(name, meta.version, [
      resolved ? sourceGap(resolved, name, meta.version, NPM_REGISTRIES) : `recorded with no resolved source${meta.inBundle || meta.bundled ? " (bundled inside its parent's tarball)" : ""}`,
      typeof meta.integrity === "string" && meta.integrity ? undefined : "recorded with no integrity hash",
    ]);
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
  return verdicts.entries;
}

function pnpmSources(text: string): Map<string, string | undefined> {
  const raw: unknown = parseYaml(text);
  if (!record(raw)) throw new Error("pnpm-lock.yaml is not a mapping");
  const registries = typeof raw.registry === "string" && /^https?:\/\//.test(raw.registry)
    ? [...NPM_REGISTRIES, raw.registry.endsWith("/") ? raw.registry : `${raw.registry}/`]
    : NPM_REGISTRIES;
  const verdicts = new Verdicts();
  for (const [key, meta] of Object.entries(record(raw.packages) ? raw.packages : {})) {
    if (!record(meta)) continue;
    // The same key shapes src/sbom.ts parsePnpmLock reads: v5 /name/1.0.0, v6 /name@1.0.0(peer), v9 name@1.0.0.
    const keyed = /^\/?(@?[^@\s/]+(?:\/[^@\s/]+)?)[@/]([0-9][^(:\s]*)/.exec(key);
    const name = typeof meta.name === "string" ? meta.name : keyed?.[1];
    const version = typeof meta.version === "string" ? meta.version : keyed?.[2];
    if (!name || !version) continue;
    const resolution = record(meta.resolution) ? meta.resolution : undefined;
    const integrity = typeof resolution?.integrity === "string" && resolution.integrity ? resolution.integrity : undefined;
    let gap: string | undefined;
    if (!resolution) gap = "recorded with no resolution";
    else if (resolution.type === "git" || "repo" in resolution || "commit" in resolution) gap = sourceGap(`git+${typeof resolution.repo === "string" ? resolution.repo : ""}`, name, version, registries);
    else if (resolution.type === "directory" || "directory" in resolution) gap = "linked from a local directory, not fetched from the npm registry";
    else if (typeof resolution.tarball === "string") gap = sourceGap(resolution.tarball, name, version, registries);
    else if (Object.keys(resolution).some((field) => field !== "integrity")) gap = `recorded with a resolution Harvey does not recognise (${Object.keys(resolution).sort().join(", ")})`;
    verdicts.add(name, version, [gap, integrity ? undefined : "recorded with no integrity hash"]);
  }
  return verdicts.entries;
}

function yarnSources(text: string): Map<string, string | undefined> {
  const berry = /^__metadata:\s*$/m.test(text);
  const verdicts = new Verdicts();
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
      verdicts.add(name, version, [
        !locator ? "recorded with no resolution" : locator === `npm:${version}` ? undefined : sourceGap(locator, name, version, NPM_REGISTRIES),
        field(/checksum/) ? undefined : "recorded with no checksum",
      ]);
      continue;
    }
    const resolved = field(/resolved/);
    let url: URL | undefined;
    try { url = resolved ? new URL(resolved) : undefined; } catch { url = undefined; }
    // A classic alias (`foo@npm:bar@1`) resolves bar's tarball; the URL names the package OSV reports.
    const name = (url && registryTarballName(url, version, NPM_REGISTRIES)) ?? headerName;
    verdicts.add(name, version, [
      resolved ? sourceGap(resolved, name, version, NPM_REGISTRIES) : "recorded with no resolved source",
      field(/integrity/) ? undefined : "recorded with no integrity hash",
    ]);
  }
  return verdicts.entries;
}

/**
 * Every name@version a lockfile records, mapped to undefined when each of its entries is an npm
 * registry artifact with an integrity hash, or to why not. Undefined when the lockfile fails to
 * parse; a format other than package-lock, pnpm-lock or yarn.lock is refused, never guessed at.
 */
export function lockfileArtifactSources(path: string, text: string): Map<string, string | undefined> | undefined {
  try {
    if (path.endsWith("package-lock.json")) return packageLockSources(text);
    if (path.endsWith("pnpm-lock.yaml")) return pnpmSources(text);
    if (path.endsWith("yarn.lock")) return yarnSources(text);
  } catch { /* An unparseable lockfile establishes no source; the caller keeps its rows at review. */ }
  return undefined;
}

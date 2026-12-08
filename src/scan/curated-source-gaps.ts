// GitLab #2672: the installed copies of a curated package (src/scan/dependencies.ts CURATED_DEP_CVES,
// and next for the end-of-life check) that a lockfile records WITHOUT a version a consumer can compare with
// an advisory range: a git, file or URL source in the version slot, no version at all, a link to a local
// directory, or Yarn Berry's `0.0.0-use.local` stand-in for a local package. The curated checks draw no row
// for such a copy, so each one is named here and disclosed as not assessed instead of being left out.
//
// The copies are the ones the sbom.ts parsers report as uncomparable (`ParsedLock.uncomparable`), the same
// parsers whose components the checks judge, so a copy is either judged or named and never both: a link
// whose target entry records a version, and a pnpm source entry that records one, are components and are
// not listed. The source a lockfile records can hold a credential, so it is printed only through
// lockfileSourceForReport.

import { basename } from "node:path";
import { parsePackageLock, parsePnpmLock, parseYarnLock } from "../sbom.js";
import { redactSecrets } from "../secret-redact.js";

export interface CuratedSourceGap {
  /** The lockfile the copy is recorded in, relative to the scanned root. */
  lockfile: string;
  name: string;
  /** Where the lockfile says the copy came from, already stripped of anything that can carry a credential. */
  source: string;
  /** Why no comparable version is known, in the words the client report uses. */
  why: string;
}

const COMMIT_ISH = /^(?:commit=)?[0-9a-f]{7,40}$/i;
const SEMVER_RANGE = /^semver:[\w.^~<>=*| -]{1,64}$/;
const safeFragment = (fragment: string): string => (COMMIT_ISH.test(fragment) || SEMVER_RANGE.test(fragment) ? `#${fragment}` : "");
const MAX_SOURCE_CHARS = 160;
const ABSOLUTE_PATH = /^(?:[\\/]|~|[A-Za-z]:)/;

function localSource(scheme: string, rest: string): string {
  const path = rest.replace(/[?#][\s\S]*$/, "");
  // `file:///abs/path` and `file://host/share` name a place outside the project, as does any rooted or home path.
  return path.startsWith("//") || ABSOLUTE_PATH.test(path) ? "an absolute path outside the project" : `${scheme}:${path}`;
}

function sourceKind(raw: string): string {
  if (/^git\+|^(?:ssh|git):/i.test(raw) || /\.git(?:[#?]|$)/i.test(raw) || /^[^\s/:@]+@[^\s/:@]+:/.test(raw)) return "a git source";
  if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.includes("/")) return "a URL source";
  return "a source that is not a URL";
}

/**
 * A lockfile source as the client report may print it. Built from the source's structure, never from a
 * pattern that recognises a credential: a `git+` prefix is dropped; the user name and password of a URL
 * are dropped whole (a token is as often the user name as the password); the whole query is dropped; the
 * fragment stays only when it is a commit hash or a `semver:` range; a git URL keeps scheme, host and path;
 * an http(s) tarball keeps scheme, host and its last path segment, because registries that put a token in
 * a path segment put it before the file name; a relative `file:` or `link:` path stays and an absolute one
 * is not printed. A source that does not parse is reduced to its kind (a git source, a URL source), so the
 * helper fails closed. redactSecrets runs over the result as a second layer.
 */
export function lockfileSourceForReport(source: string | undefined): string {
  if (source === undefined || source.trim() === "") return "no source recorded";
  const stripped = structurallyStripped(source.trim());
  // The fragment is already known to be a commit hash or a semver range, which redactSecrets would read as a token.
  const hash = stripped.indexOf("#");
  const [head, fragment] = hash === -1 ? [stripped, ""] : [stripped.slice(0, hash), stripped.slice(hash)];
  return `${redactSecrets(head)}${fragment}`.replace(/[^\x20-\x7e…]/g, "").slice(0, MAX_SOURCE_CHARS);
}

function structurallyStripped(raw: string): string {
  const local = /^(file|link|portal|workspace):([\s\S]*)$/i.exec(raw);
  if (local) return localSource(local[1]!.toLowerCase(), local[2]!);
  if (ABSOLUTE_PATH.test(raw)) return "an absolute path outside the project";
  if (/^\.\.?\//.test(raw)) return localSource("file", raw);
  const shorthand = /^(github|gitlab|bitbucket|gist):([\w.-]+(?:\/[\w.-]+)?)(?:#([\s\S]*))?$/i.exec(raw);
  if (shorthand) return `${shorthand[1]!.toLowerCase()}:${shorthand[2]}${safeFragment(shorthand[3] ?? "")}`;
  const alias = /^npm:((?:@[\w.-]+\/)?[\w.-]+)(?:@([\w.^~<>=*| -]{0,64}))?$/.exec(raw);
  if (alias) return `npm:${alias[1]}${alias[2] === undefined ? "" : `@${alias[2]}`}`;
  const gitPrefixed = /^git\+/i.test(raw);
  let url: URL;
  try {
    url = new URL(raw.replace(/^git\+/i, ""));
  } catch {
    return sourceKind(raw);
  }
  const scheme = url.protocol.toLowerCase();
  if (!["http:", "https:", "ssh:", "git:"].includes(scheme) || url.host === "") return sourceKind(raw);
  const fragment = safeFragment(url.hash.slice(1));
  if (gitPrefixed || scheme === "ssh:" || scheme === "git:" || /\.git$/i.test(url.pathname)) return `${scheme}//${url.host}${url.pathname}${fragment}`;
  const file = url.pathname.split("/").filter((segment) => segment !== "").at(-1);
  return `${scheme}//${url.host}/…/${file ?? ""}${fragment}`;
}

/**
 * Every copy of one of `names` that `lockfile` (a path relative to the scanned root, whose text is `text`)
 * records without a comparable version, one gap per distinct lockfile, package, source and reason, in a fixed
 * order. A lockfile of a kind Harvey does not read, or text that does not parse, yields none: the dependency
 * inventory discloses those.
 */
export function curatedSourceGaps(lockfile: string, text: string, names: ReadonlySet<string>): CuratedSourceGap[] {
  const file = basename(lockfile);
  const parse = file === "package-lock.json" || file === "npm-shrinkwrap.json" ? parsePackageLock : file === "pnpm-lock.yaml" ? parsePnpmLock : file === "yarn.lock" ? parseYarnLock : undefined;
  if (!parse) return [];
  let found;
  try {
    found = parse(text).uncomparable;
  } catch {
    return [];
  }
  const gaps = found.filter((copy) => names.has(copy.name)).map((copy) => ({ lockfile, name: copy.name, source: lockfileSourceForReport(copy.source), why: copy.why }));
  const distinct = new Map(gaps.map((gap) => [JSON.stringify([gap.lockfile, gap.name, gap.source, gap.why]), gap] as const));
  return [...distinct.values()].sort((a, b) => a.lockfile.localeCompare(b.lockfile) || a.name.localeCompare(b.name) || a.source.localeCompare(b.source));
}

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
// lockfileSourceForReport (src/sbom.ts).

import { basename } from "node:path";
import { lockfileSourceForReport, parsePackageLock, parsePnpmLock, parseYarnLock } from "../sbom.js";

export interface CuratedSourceGap {
  /** The lockfile the copy is recorded in, relative to the scanned root. */
  lockfile: string;
  name: string;
  /** Where the lockfile says the copy came from, already stripped of anything that can carry a credential. */
  source: string;
  /** Why no comparable version is known, in the words the client report uses. */
  why: string;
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

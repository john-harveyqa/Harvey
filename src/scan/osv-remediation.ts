import type { PrecisionTier } from "../findings.js";
import type { ArtifactProvenance } from "./lockfile-artifact-source.js";

interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

interface OsvRange {
  type?: string;
  events?: OsvRangeEvent[];
}

export interface OsvAffectedPackage {
  package?: { name?: string; ecosystem?: string };
  ranges?: OsvRange[];
  versions?: string[];
}

interface OsvRemediation {
  fixedVersions: string[];
  fix: string;
  /** True when `fix` names releases the record proves outside every affected interval of the advisory. */
  establishedSafe: boolean;
}

interface Semver {
  major: bigint;
  minor: bigint;
  patch: bigint;
  prerelease: string[];
  original: string;
}

interface Interval {
  start?: Semver;
  end?: Semver;
  endInclusive: boolean;
}

interface ParsedEvent {
  kind: keyof OsvRangeEvent;
  version?: Semver;
  original: string;
}

const SEMVER = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

function parseSemver(value: string): Semver | undefined {
  const match = SEMVER.exec(value.trim());
  if (!match) return undefined;
  const prerelease = match[4]?.split(".") ?? [];
  if (prerelease.some((identifier) => /^\d+$/.test(identifier) && identifier.length > 1 && identifier.startsWith("0"))) return undefined;
  return {
    major: BigInt(match[1]!),
    minor: BigInt(match[2]!),
    patch: BigInt(match[3]!),
    prerelease,
    original: value.trim().replace(/^v/, ""),
  };
}

function compareIdentifiers(left: string[], right: string[]): number {
  if (left.length === 0 && right.length === 0) return 0;
  if (left.length === 0) return 1;
  if (right.length === 0) return -1;
  for (let index = 0; index < Math.max(left.length, right.length); index++) {
    const a = left[index];
    const b = right[index];
    if (a === undefined) return -1;
    if (b === undefined) return 1;
    const aNumeric = /^\d+$/.test(a);
    const bNumeric = /^\d+$/.test(b);
    if (aNumeric !== bNumeric) return aNumeric ? -1 : 1;
    if (aNumeric) {
      const difference = BigInt(a) - BigInt(b);
      if (difference !== 0n) return difference < 0n ? -1 : 1;
    } else if (a !== b) {
      return a < b ? -1 : 1;
    }
  }
  return 0;
}

function compare(left: Semver, right: Semver): number {
  for (const key of ["major", "minor", "patch"] as const) {
    const difference = left[key] - right[key];
    if (difference !== 0n) return difference < 0n ? -1 : 1;
  }
  return compareIdentifiers(left.prerelease, right.prerelease);
}

function event(entry: OsvRangeEvent): ParsedEvent | string {
  const populated = Object.entries(entry)
    .filter(([, value]) => value !== undefined);
  if (populated.length !== 1) return "an event does not contain exactly one supported boundary";
  const [kind, raw] = populated[0]!;
  if (!["introduced", "fixed", "last_affected", "limit"].includes(kind)) return `the ${String(kind)} event is unsupported`;
  if (typeof raw !== "string") return `the ${kind} boundary is not a string`;
  const original = raw.trim();
  const supportedKind = kind as keyof OsvRangeEvent;
  if (supportedKind === "introduced" && original === "0") return { kind: supportedKind, original };
  const version = parseSemver(original);
  if (!version) return `the ${supportedKind} boundary ${JSON.stringify(original)} is not an exact semantic version`;
  return { kind: supportedKind, version, original: version.original };
}

function inInterval(version: Semver, interval: Interval): boolean {
  if (interval.start && compare(version, interval.start) < 0) return false;
  if (!interval.end) return true;
  const endComparison = compare(version, interval.end);
  return interval.endInclusive ? endComparison <= 0 : endComparison < 0;
}

function remediationUnavailable(pkg: string, installed: string, advisory: string, fixedVersions: string[], reason: string): OsvRemediation {
  const prefix = fixedVersions.length === 0 ? `No fixed version is published for ${pkg} in ${advisory}. ` : "";
  return {
    fixedVersions,
    establishedSafe: false,
    fix: `${prefix}A safe concrete upgrade cannot be established from the advisory's OSV ranges for ${pkg}@${installed}: ${reason}. Review ${advisory}, select a published version outside every affected interval, and verify the resolved lockfile version.`,
  };
}

interface ParsedAffected {
  intervals: Interval[];
  candidates: Semver[];
  explicitlyAffected: Semver[];
}

// The advisory's affected SEMVER intervals for this package identity, or the reason they are not read
// exactly. Shared by the remediation below and by the tier rule (osvMatchTier), so "the range is
// plain SEMVER" means the same thing in the advice and in the tier.
function parseAffected(pkg: string, affected: OsvAffectedPackage[] | undefined, ecosystem?: string): ParsedAffected | string {
  const matching = (affected ?? []).filter((entry) =>
    entry.package?.name === pkg && (!ecosystem || !entry.package.ecosystem || entry.package.ecosystem === ecosystem));
  if (matching.length === 0) return "the advisory has no affected entry for this package identity";

  const intervals: Interval[] = [];
  const candidates: Semver[] = [];
  const explicitlyAffected: Semver[] = [];
  for (const affectedPackage of matching) {
    if (affectedPackage.versions !== undefined && !Array.isArray(affectedPackage.versions)) return "the explicitly affected versions field is not an array";
    for (const affectedVersion of affectedPackage.versions ?? []) {
      if (typeof affectedVersion !== "string") return "an explicitly affected version is not a string";
      const parsed = parseSemver(affectedVersion);
      if (!parsed) return `the explicitly affected version ${JSON.stringify(affectedVersion)} is not an exact semantic version`;
      explicitlyAffected.push(parsed);
    }
    for (const range of affectedPackage.ranges ?? []) {
      if (range.type !== "SEMVER") return range.type ? `it includes an unsupported ${range.type} range` : "it includes a range with no declared type";
      // OSV limits filter the whole range; closing an interval at each limit invents safe gaps.
      // https://ossf.github.io/osv-schema/#evaluation defines the separate BeforeLimits step.
      if (range.events?.some((entry) => entry.limit !== undefined)) return "limit-bearing SEMVER ranges are not supported for safe upgrade selection";
      const parsed: ParsedEvent[] = [];
      for (const entry of range.events ?? []) {
        const result = event(entry);
        if (typeof result === "string") return result;
        parsed.push(result);
      }
      const unique = [...new Map(parsed.map((entry) => [`${entry.kind}:${entry.original}`, entry])).values()];
      unique.sort((left, right) => {
        if (!left.version) return right.version ? -1 : 0;
        if (!right.version) return 1;
        const order = compare(left.version, right.version);
        if (order !== 0) return order;
        // A closed interval ends before another begins at the same version.
        return left.kind === "introduced" ? 1 : right.kind === "introduced" ? -1 : left.kind.localeCompare(right.kind);
      });
      let start: Semver | undefined;
      let open = false;
      for (const boundary of unique) {
        if (boundary.kind === "introduced") {
          if (open) return "an affected interval is introduced before the preceding interval is closed";
          start = boundary.version;
          open = true;
          continue;
        }
        if (!open || !boundary.version) return `a ${boundary.kind} boundary has no preceding introduced boundary`;
        intervals.push({ start, end: boundary.version, endInclusive: boundary.kind === "last_affected" });
        if (boundary.kind === "fixed") candidates.push(boundary.version);
        start = undefined;
        open = false;
      }
      if (open) intervals.push({ start, endInclusive: false });
      if (unique.length === 0) return "an affected range has no interval events";
    }
  }
  return { intervals, candidates, explicitlyAffected };
}

// What the rollup reads back to decide whether a release is outside one advisory's affected range
// (GitLab #1565). Written onto every advisory's fix sentence so the check needs no OSV record at
// rollup time: the intervals the code above evaluated, and any explicitly listed affected version no
// interval already covers. The braces make each term unambiguous, since version strings hold dots.
function affectedRangeSentence(intervals: readonly Interval[], explicitlyAffected: readonly Semver[]): string {
  const uncovered = [...new Map(explicitlyAffected
    .filter((version) => !intervals.some((interval) => inInterval(version, interval)))
    .map((version) => [version.original, version])).values()];
  const terms = [...intervals.map(describeInterval), ...uncovered.map((version) => `exactly ${version.original}`)];
  return `Affected SEMVER range: ${terms.map((term) => `{${term}}`).join(" ")}.`;
}

function describeInterval(interval: Interval): string {
  const from = interval.start ? `>= ${interval.start.original}` : "";
  const to = interval.end ? `${interval.endInclusive ? "<=" : "<"} ${interval.end.original}` : "";
  return [from, to].filter(Boolean).join(" ") || "every version";
}

// Each fix is labelled with the release line it belongs to — "16.x", or "15.5.x" when two fixes
// share a major — so a reader can tell which line each one patches.
function lineLabels(fixes: readonly Semver[]): string[] {
  return fixes.map((fix) => {
    const sharedMajor = fixes.filter((other) => other.major === fix.major).length > 1;
    return `${fix.original} (${sharedMajor ? `${fix.major}.${fix.minor}.x` : `${fix.major}.x`} line)`;
  });
}

/**
 * Derive advice only when the OSV record itself proves one exact published fix is outside all of
 * its affected SEMVER intervals. A branch-specific fix is not a universal lower bound: a later
 * release line can be vulnerable again, so when more than one published fix is safe the advice
 * names every one of them by its line (the multi-range guidance GitLab #1503 added to the curated
 * Next.js rows, which OSV-sourced rows carry since #1509 retired those rows). Naming only the
 * nearest fix read as "upgrade past it", and a release on a later line can sit inside that line's
 * own affected range (next@16.0.0..16.2.4 for CVE-2026-44578, whose 15.x fix is 15.5.16).
 */
export function osvRemediation(pkg: string, installed: string, advisory: string, affected: OsvAffectedPackage[] | undefined, ecosystem?: string, resolution: "lockfile" | "no-lockfile" = "lockfile"): OsvRemediation {
  const rawFixed = (affected ?? []).filter((entry) =>
    entry.package?.name === pkg && (!ecosystem || !entry.package.ecosystem || entry.package.ecosystem === ecosystem))
    .flatMap((entry) => entry.ranges ?? []).flatMap((range) => range.events ?? [])
    .flatMap((entry) => typeof entry.fixed === "string" && entry.fixed.trim() ? [entry.fixed.trim().replace(/^v/, "")] : []);
  const fixedVersions = [...new Set(rawFixed)].sort((left, right) => {
    const a = parseSemver(left);
    const b = parseSemver(right);
    return a && b ? compare(a, b) : a ? -1 : b ? 1 : left.localeCompare(right);
  });
  const current = parseSemver(installed);
  if (!current) return remediationUnavailable(pkg, installed, advisory, fixedVersions, "the installed version is not an exact semantic version");
  const parsed = parseAffected(pkg, affected, ecosystem);
  if (typeof parsed === "string") return remediationUnavailable(pkg, installed, advisory, fixedVersions, parsed);
  const { intervals, candidates, explicitlyAffected } = parsed;

  if (!intervals.some((interval) => inInterval(current, interval)) && !explicitlyAffected.some((version) => compare(version, current) === 0)) {
    return remediationUnavailable(pkg, installed, advisory, fixedVersions, "the installed version does not fall in any SEMVER interval the parser can verify, despite the provider match");
  }
  const safe = [...new Map(candidates
    .filter((candidate) => compare(candidate, current) > 0 &&
      !intervals.some((interval) => inInterval(candidate, interval)) &&
      !explicitlyAffected.some((version) => compare(version, candidate) === 0))
    .map((candidate) => [candidate.original, candidate])).values()]
    .sort(compare);
  if (safe.length === 0) {
    return remediationUnavailable(pkg, installed, advisory, fixedVersions, fixedVersions.length === 0
      ? "no affected interval has a published fixed boundary"
      : "no published fixed boundary is newer than the installed version and outside every affected interval");
  }
  // A manifest with no lockfile has nothing to "resolve" the release; the install does, and a lockfile is what would record it.
  const verify = (release: string): string => resolution === "lockfile"
    ? `Verify that the lockfile resolves ${release} after updating.`
    : `Verify that an install resolves ${release} after updating, and commit a lockfile so the version that resolves is auditable.`;
  if (safe.length === 1) {
    return {
      fixedVersions,
      establishedSafe: true,
      fix: `Upgrade ${pkg} from ${installed} to ${safe[0]!.original}, a published fix outside every affected SEMVER interval in ${advisory}. ${affectedRangeSentence(intervals, explicitlyAffected)} ${verify(safe[0]!.original)}`,
    };
  }
  const [nearest, ...later] = lineLabels(safe);
  return {
    fixedVersions,
    establishedSafe: true,
    fix: `Upgrade ${pkg} from ${installed} to ${nearest}, or to a later line's fix: ${later.join(", ")}. Each is a published fix outside every affected SEMVER interval in ${advisory}; a release between them can sit inside a later affected range, so do not read any one of them as "this version or later". ${affectedRangeSentence(intervals, explicitlyAffected)} ${verify("the chosen release")}`,
  };
}

// The releases an osvRemediation `fix` sentence names as published fixes outside every affected
// interval of its advisory, read back from the sentence written above (a Finding carries its advice
// as text, so the rollup reads it here, beside the code that writes it; the round trip is tested).
function fixTargets(fix: string): Semver[] | undefined {
  const tail = /^Upgrade .+? from \S+ to (.+?)(?:, a published fix outside every affected SEMVER interval| \(\S+ line\), or to a later line's fix: (.+?)\. Each is a published fix outside)/.exec(fix);
  if (!tail) return undefined;
  const named = [tail[1]!, ...(tail[2]?.split(/,\s+/) ?? [])].map((label) => parseSemver(label.replace(/\s+\(\S+ line\)$/, "")));
  return named.every((version) => version) ? (named as Semver[]) : undefined;
}

// The advisory's affected range, read back from the sentence affectedRangeSentence wrote, as a test
// of whether a release lies inside it. Undefined when the sentence is absent or any term does not
// parse, so a release is never counted outside a range this function could not read in full.
function affectedRangeOf(fix: string): ((release: Semver) => boolean) | undefined {
  const sentence = /Affected SEMVER range: ((?:\{[^}]*\} ?)+)\./.exec(fix);
  if (!sentence) return undefined;
  const tests: ((release: Semver) => boolean)[] = [];
  for (const term of [...sentence[1]!.matchAll(/\{([^}]*)\}/g)].map((m) => m[1]!)) {
    const exact = /^exactly (\S+)$/.exec(term);
    if (exact) {
      const version = parseSemver(exact[1]!);
      if (!version) return undefined;
      tests.push((release) => compare(release, version) === 0);
      continue;
    }
    if (term === "every version") {
      tests.push(() => true);
      continue;
    }
    const bounds = /^(?:>= (\S+))?(?: )?(?:(<=?) (\S+))?$/.exec(term);
    if (!bounds || (!bounds[1] && !bounds[3])) return undefined;
    const start = bounds[1] ? parseSemver(bounds[1]) : undefined;
    const end = bounds[3] ? parseSemver(bounds[3]) : undefined;
    if ((bounds[1] && !start) || (bounds[3] && !end)) return undefined;
    const interval: Interval = { ...(start ? { start } : {}), ...(end ? { end } : {}), endInclusive: bounds[2] === "<=" };
    tests.push((release) => inInterval(release, interval));
  }
  return (release) => tests.some((test) => test(release));
}

/** The release a per-package summary of several advisories names, and what the advisories' own fix
 *  sentences establish about it. `highest-nearest` carries `outside`, the number of advisories whose
 *  affected range the release is established to lie outside; for every other advisory it is not
 *  shown to (GitLab #1565: a bare "at least X" claimed it was). */
export type UpgradeTarget =
  | { release: string; basis: "every-advisory" }
  | { release: string; basis: "highest-nearest"; outside: number };

/**
 * The release to name in a per-package summary of several advisories, read from each advisory's own
 * fix sentence. `every-advisory`: the lowest release that appears in EVERY advisory's list of published
 * fixes, so each one is established safe. Otherwise `highest-nearest`: the highest of the advisories'
 * nearest fixes, which clears every advisory's first fix. Whether it also clears the rest is decided
 * per advisory, from what that advisory's sentence proves: the release is one of its published fixes,
 * or lies outside every interval of the affected range the sentence states. `outside` counts those
 * advisories; for the others a release between fixes can sit inside a later affected range, so the
 * summary must say so rather than read as "this version or later". Undefined when any row names no
 * concrete fix.
 */
export function upgradeTarget(fixes: readonly string[]): UpgradeTarget | undefined {
  const lists = fixes.map(fixTargets);
  if (lists.length === 0 || lists.some((list) => !list)) return undefined;
  const [first, ...rest] = lists as Semver[][];
  const shared = first!.filter((candidate) => rest.every((list) => list.some((other) => compare(other, candidate) === 0))).sort(compare)[0];
  if (shared) return { release: shared.original, basis: "every-advisory" };
  const highest = (lists as Semver[][]).map((list) => list[0]!).sort(compare).at(-1)!;
  const outside = fixes.filter((fix, index) => {
    const range = affectedRangeOf(fix);
    return (lists[index] as Semver[]).some((other) => compare(other, highest) === 0) || (range !== undefined && !range(highest));
  }).length;
  return { release: highest.original, basis: "highest-nearest", outside };
}

/** Why an advisory's affected ranges for `pkg` are not plain SEMVER, or undefined when they are —
 *  the range half of osvMatchTier, without a version. osv-staleness checks it for every advisory
 *  waived as reaching the free report (src/scan/advisory-waivers.ts). */
export function osvRangeNotPlainSemver(pkg: string, affected: OsvAffectedPackage[] | undefined, ecosystem?: string): string | undefined {
  const parsed = parseAffected(pkg, affected, ecosystem);
  if (typeof parsed === "string") return parsed;
  return parsed.intervals.length === 0 ? "it states no SEMVER interval" : undefined;
}

/** Whether `version` falls inside one of the advisory's plain SEMVER intervals for `pkg`: the
 *  interval it falls in, or why the match does not rest on one. */
function osvSemverMatch(pkg: string, version: string, affected: OsvAffectedPackage[] | undefined, ecosystem?: string): { interval: string } | { reason: string } {
  const current = parseSemver(version);
  if (!current) return { reason: "the version is not an exact semantic version" };
  const parsed = parseAffected(pkg, affected, ecosystem);
  if (typeof parsed === "string") return { reason: parsed };
  const hit = parsed.intervals.find((interval) => inInterval(current, interval));
  if (!hit) {
    return { reason: parsed.explicitlyAffected.some((listed) => compare(listed, current) === 0)
      ? "the advisory names this version in an explicit version list, not in a SEMVER range"
      : "no SEMVER interval of the advisory contains this version" };
  }
  return { interval: describeInterval(hit) };
}

/** The sentence an exact-pin high row carries about the provenance check it could not make. The free
 *  report's per-package rollup (src/quick-scan-dependency-rollup.ts) finds the rows it applies to by
 *  this text, so the row and the rollup stay in step. */
export const EXACT_PIN_UNCHECKED = "No registry-provenance check was possible: with no lockfile there is no recorded integrity hash to compare with the npm registry's published one, so whether an install fetches the registry's artifact or a same-named package from a mirror or private registry an .npmrc names is not established.";

/** Stated on a row whose package the manifest lists only under devDependencies. The free report's
 *  per-package rollup finds the rows it labels "(dev dependency)" by this text (GitLab #1558), the way
 *  it finds exact-pin rows by EXACT_PIN_UNCHECKED. */
export const DEV_ONLY_DECLARED = "The manifest declares it only under devDependencies, not dependencies or optionalDependencies.";

/** Where the version an OSV advisory was matched against came from. */
type OsvVersionSource =
  // `artifact`: whether the entry is the npm registry's artifact, by content (GitLab #1544,
  // src/scan/lockfile-artifact-source.ts): the gap that keeps it review, or the basis the high row
  // states. Required, so no caller can skip the question.
  | { kind: "lockfile"; path: string; artifact: ArtifactProvenance }
  | { kind: "exact-pin"; manifest: string }
  | { kind: "declared-range"; manifest: string; spec: string };

/**
 * GitLab #1509 (operator ruling 2026-10-22, option 2): an OSV-sourced dependency row earns HIGH
 * (free-report) tier only when BOTH hold — the version is lockfile-resolved or exactly pinned, and
 * the advisory's affected range for the package is plain SEMVER (no ECOSYSTEM/GIT range, no
 * limit event, exact bounds) and contains that version. Either failing keeps the row at review. A
 * lockfile version counts only when its entry is the npm registry's artifact BY CONTENT (GitLab #1544,
 * operator ruling 2026-10-23): the integrity hash the lockfile recorded equals the registry's
 * published dist.integrity, whichever server delivered it. OSV's npm ranges describe the registry's
 * published artifacts, and a fork or patched build can share a name and version with one while
 * carrying different code. An exact pin has no lockfile and so no recorded hash: #1509's ruling made
 * it high regardless, and its high sentence says that no provenance check was possible.
 * Before the ruling every OSV-sourced row was review by doctrine (#213/#260) and 17 hand-curated
 * entries carried the same advisories into the free report; this rule is what replaced them.
 * `precisionTier` is confidence in the VERSION MATCH; the Dependency CVE category still stays out
 * of the free grade (src/quick-scan.ts NON_GRADING_CATEGORIES) because a match is not proof of
 * exploitability. `sentence` states the reason on the row, so a row that leaves the free report
 * says why.
 */
export function osvMatchTier(source: OsvVersionSource, pkg: string, version: string, advisory: string, affected: OsvAffectedPackage[] | undefined, ecosystem?: string): { tier: PrecisionTier; sentence: string } {
  if (source.kind === "declared-range") {
    return { tier: "review", sentence: ` Review tier: ${source.manifest} declares ${pkg}@${source.spec}, a range rather than a version, so this states what the range allows; only a lockfile-resolved or exactly pinned version is tiered high.` };
  }
  if (source.kind === "lockfile" && "gap" in source.artifact) {
    return { tier: "review", sentence: ` Review tier: ${source.path} resolves ${pkg}@${version}, but that entry is ${source.artifact.gap}. OSV's npm ranges describe the artifacts the npm registry published, and a package with other bytes can carry the same name and version with different code, so the version match is not exact; check which code is actually installed.` };
  }
  const basis = source.kind === "lockfile" && "basis" in source.artifact ? ` (${source.artifact.basis})` : "";
  const subject = source.kind === "lockfile" ? `${pkg}@${version} is resolved by ${source.path}${basis}` : `${pkg}@${version} is pinned exactly in ${source.manifest}`;
  const match = osvSemverMatch(pkg, version, affected, ecosystem);
  if ("reason" in match) {
    return { tier: "review", sentence: ` Review tier: ${subject}, but ${advisory}'s affected range is not a plain SEMVER range containing it that Harvey can evaluate exactly (${match.reason}).` };
  }
  // GitLab #1544 scope note: an exact pin reaches high with no registry-provenance check, so its row says so.
  const unchecked = source.kind === "exact-pin" ? ` ${EXACT_PIN_UNCHECKED}` : "";
  return { tier: "high", sentence: ` High tier: ${subject}, and ${advisory} states its affected range as plain SEMVER (${match.interval}) containing that version, so the version match is exact.${unchecked}` };
}

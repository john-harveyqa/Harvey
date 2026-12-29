// The checks behind `pnpm osv-staleness` (src/cli/osv-staleness.ts), separated from the CLI's
// network and printing so the decisions can be tested against captured primary records.
//
//   1. CLAIMS (#247, #212): every curated claim's advisory still exists, still lists the claimed
//      fixed version, and that fixed version is not itself affected.
//   2. BOUNDS (GitLab #1506): every OTHER bound of the claim — introduced, its exclusivity, the
//      inclusive last-affected version — equals the primary record's. Before this only `fixed` was
//      compared, so an introduced bound mutated to 11.0.0 still exited 0.
//   3. KEPT REASONS (GitLab #1503): the reason a curated entry exists is re-tested, so it does not
//      quietly decay (an `osv-missing` entry whose advisory OSV has since ingested fails).
//   4. DISCOVERY (GitLab #1503 part 2): for every package Harvey curates, list every high/critical
//      advisory from OSV and from the vendor's GitHub repository advisories, and fail on any that is
//      neither represented by a curated claim nor waived with a written reason. Re-checking old
//      claims never notices a NEW advisory; this is what would have caught the 2026-10-14 Next.js
//      release (#1499) instead of the operator.
//   5. FREE-TIER WAIVERS (GitLab #1509): an advisory waived as reaching the free report through OSV
//      must still have plain SEMVER ranges in OSV, because that is what tiers a lockfile-resolved
//      or pinned match high (osvMatchTier). OSV re-expressing it as an ECOSYSTEM or limit-bearing
//      range would silently drop it to review, the free-report loss the curated entries guarded.

import { assertCredential } from "../credential-value.js";
import type { Severity } from "../findings.js";
import type { CuratedClaim } from "./dependencies.js";
import type { AdvisoryWaiver, FreeTierPromise } from "./advisory-waivers.js";
import { osvRangeNotPlainSemver, type OsvAffectedPackage } from "./osv-remediation.js";

interface Semver {
  major: bigint;
  minor: bigint;
  patch: bigint;
  prerelease: string[];
}

interface Event {
  kind: "introduced" | "fixed" | "last_affected" | "limit";
  raw: string;
  version?: Semver;
}

const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const EVENT_KEYS = ["introduced", "fixed", "last_affected", "limit"] as const;

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseSemver(value: string): Semver | undefined {
  const match = SEMVER.exec(value);
  if (!match) return undefined;
  const prerelease = match[4]?.split(".") ?? [];
  if (prerelease.some((part) => /^\d+$/.test(part) && part.length > 1 && part[0] === "0")) return undefined;
  return { major: BigInt(match[1]!), minor: BigInt(match[2]!), patch: BigInt(match[3]!), prerelease };
}

function compare(left: Semver, right: Semver): number {
  for (const key of ["major", "minor", "patch"] as const) {
    const difference = left[key] - right[key];
    if (difference !== 0n) return difference < 0n ? -1 : 1;
  }
  if (left.prerelease.length === 0) return right.prerelease.length === 0 ? 0 : 1;
  if (right.prerelease.length === 0) return -1;
  for (let index = 0; index < Math.max(left.prerelease.length, right.prerelease.length); index++) {
    const a = left.prerelease[index];
    const b = right.prerelease[index];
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

function parseEvent(value: unknown): Event | string {
  if (!record(value) || Object.keys(value).length !== 1) return "an event must contain exactly one boundary";
  const [kind, raw] = Object.entries(value)[0]!;
  if (!EVENT_KEYS.some((key) => key === kind)) return `unsupported ${kind} event`;
  if (typeof raw !== "string" || raw.length === 0) return `${kind} boundary is not a nonempty string`;
  if (kind === "introduced" && raw === "0") return { kind, raw };
  if (kind === "limit" && raw.includes("*")) return { kind, raw };
  const version = parseSemver(raw);
  if (!version) return `${kind} boundary ${JSON.stringify(raw)} is not an exact semantic version`;
  return { kind: kind as Event["kind"], raw, version };
}

function eventOrder(left: Event, right: Event): number {
  if (!left.version) return right.version ? -1 : 0;
  if (!right.version) return 1;
  return compare(left.version, right.version);
}

const describeOpen = (introduced: string, exclusive: boolean): string => (introduced === "0" ? "from the first release" : `${exclusive ? ">" : ">="} ${introduced}`);

// #1506: every bound of the claim against the OSV range that carries its fixed version. OSV's
// SEMVER `introduced` is always inclusive; GitHub-reviewed records carry the advisory's inclusive
// last-affected version as database_specific.last_known_affected_version_range ("<= 15.5.27").
function boundDrift(claim: CuratedClaim, events: readonly Event[], lastKnown: unknown): string | undefined {
  const problems: string[] = [];
  const introduced = events.find((event) => event.kind === "introduced")?.raw;
  if (introduced !== undefined && (introduced !== claim.introduced || claim.introducedExclusive)) {
    problems.push(`introduced bound: the claim opens ${describeOpen(claim.introduced, Boolean(claim.introducedExclusive))} but OSV opens ${describeOpen(introduced, false)}`);
  }
  const osvLast = typeof lastKnown === "string" ? /^<=\s*v?(\S+)$/.exec(lastKnown.trim())?.[1] : undefined;
  if (typeof lastKnown === "string" && osvLast === undefined) problems.push(`lastAffected bound: OSV's last_known_affected_version_range ${JSON.stringify(lastKnown)} is not an inclusive "<= x.y.z" bound`);
  else if (osvLast !== claim.lastAffected) {
    problems.push(`lastAffected bound: the claim records ${claim.lastAffected === undefined ? "none" : `<= ${claim.lastAffected}`} but OSV records ${osvLast === undefined ? "none" : `<= ${osvLast}`}`);
  }
  return problems.length ? problems.join("; ") : undefined;
}

// OSV's evaluation algorithm tests each affected entry's versions and ranges as a union. Limits
// filter a whole range before its sorted status events are evaluated, not individual intervals.
// https://ossf.github.io/osv-schema/#evaluation
export function osvRecordDrift(claim: CuratedClaim, vuln: unknown): string | undefined {
  if (!record(vuln) || !Array.isArray(vuln.affected)) return "the advisory has no valid affected array";
  const candidate = parseSemver(claim.fixed);
  if (!candidate) return `our fixed boundary ${claim.fixed} is not an exact semantic version`;
  let matched = false;
  let claimRange: { events: Event[]; lastKnown: unknown } | undefined;
  let vulnerable = false;

  for (const [affectedIndex, affected] of vuln.affected.entries()) {
    if (!record(affected) || !record(affected.package) ||
        typeof affected.package.name !== "string" || typeof affected.package.ecosystem !== "string") {
      return `affected[${affectedIndex}] has malformed package identity`;
    }
    if (affected.package.ecosystem === "npm" && affected.package.name === "*") {
      return `affected[${affectedIndex}] has an unsupported wildcard package identity for npm; ecosystem-wide affectedness is not verified`;
    }
    if (affected.package.name !== claim.pkg || affected.package.ecosystem !== "npm") continue;
    matched = true;
    const where = `affected[${affectedIndex}] for npm/${claim.pkg}`;
    if (affected.versions !== undefined && !Array.isArray(affected.versions)) return `${where} has a malformed versions array`;
    if (affected.ranges !== undefined && !Array.isArray(affected.ranges)) return `${where} has a malformed ranges array`;
    if (affected.versions === undefined && affected.ranges === undefined) return `${where} has no versions or ranges`;
    for (const version of (affected.versions ?? []) as unknown[]) {
      if (typeof version !== "string") return `${where} has a non-string affected version`;
      if (version === claim.fixed) vulnerable = true;
    }
    for (const [rangeIndex, range] of ((affected.ranges ?? []) as unknown[]).entries()) {
      const rangeWhere = `${where} range[${rangeIndex}]`;
      if (!record(range) || range.type !== "SEMVER" || !Array.isArray(range.events) || range.events.length === 0) {
        return `${rangeWhere} has an unsupported type or malformed events`;
      }
      const events: Event[] = [];
      for (const raw of range.events) {
        const parsed = parseEvent(raw);
        if (typeof parsed === "string") return `${rangeWhere}: ${parsed}`;
        events.push(parsed);
      }
      if (events.some((event) => event.kind === "fixed" && event.raw === claim.fixed)) {
        claimRange ??= { events, lastKnown: record(affected.database_specific) ? affected.database_specific.last_known_affected_version_range : undefined };
      }
      if (!events.some((event) => event.kind === "introduced")) return `${rangeWhere} has no introduced event`;
      if (events.some((event) => event.kind === "fixed") && events.some((event) => event.kind === "last_affected")) {
        return `${rangeWhere} mixes fixed and last_affected events`;
      }
      const statusEvents = events.filter((event) => event.kind !== "limit").sort(eventOrder);
      let open = false;
      for (const [index, event] of statusEvents.entries()) {
        const previous = statusEvents[index - 1];
        if (previous && eventOrder(previous, event) === 0) return `${rangeWhere} has conflicting boundaries at one version`;
        if (event.kind === "introduced") {
          if (open) return `${rangeWhere} introduces an already open interval`;
          open = true;
        } else {
          if (!open) return `${rangeWhere} closes an unopened interval`;
          open = false;
        }
      }
      const limits = events.filter((event) => event.kind === "limit");
      if (limits.length > 0 && !limits.some((event) => !event.version || compare(candidate, event.version) < 0)) continue;
      let inRange = false;
      for (const event of statusEvents) {
        if (event.kind === "introduced" && (!event.version || compare(candidate, event.version) >= 0)) inRange = true;
        else if (event.kind === "fixed" && event.version && compare(candidate, event.version) >= 0) inRange = false;
        else if (event.kind === "last_affected" && event.version && compare(candidate, event.version) > 0) inRange = false;
      }
      if (inRange) vulnerable = true;
    }
  }
  if (!matched) return `the advisory lists no affected entry for npm/${claim.pkg}`;
  if (!claimRange) return `the advisory lists no fixed event at ${claim.fixed} for npm/${claim.pkg}`;
  if (vulnerable) return `npm/${claim.pkg}@${claim.fixed} remains affected by a matching range or explicit version`;
  return boundDrift(claim, claimRange.events, claimRange.lastKnown);
}

const compareRaw = (left: string, right: string): number => compare(parseSemver(left)!, parseSemver(right)!);

// #1520: the OSV -> claim direction. osvRecordDrift starts from a claim and checks its own range, so
// an affected interval OSV adds later, in a new range or a second interval of the claim's range, is
// never looked at and the curated row under-states the affected versions. Every SEMVER interval OSV
// states for npm/`pkg` must be mirrored by a claim of the same advisory with the same opening bound
// and the same fixed version; a range OSV closes with last_affected or leaves open has no `fixed` for
// a claim to carry. `claims` are every claim of one advisory and package. Records osvRecordDrift
// already refuses (non-SEMVER ranges, malformed events) are left to it.
export function unmirroredOsvRanges(claims: readonly CuratedClaim[], vuln: unknown): string[] {
  if (!record(vuln) || !Array.isArray(vuln.affected)) return [];
  const pkg = claims[0]?.pkg;
  const missing: string[] = [];
  for (const affected of vuln.affected) {
    if (!record(affected) || !record(affected.package) || affected.package.ecosystem !== "npm" || affected.package.name !== pkg || !Array.isArray(affected.ranges)) continue;
    for (const range of affected.ranges) {
      if (!record(range) || range.type !== "SEMVER" || !Array.isArray(range.events)) continue;
      const events = range.events.map(parseEvent);
      if (events.some((event) => typeof event === "string")) continue;
      const status = (events as Event[]).filter((event) => event.kind !== "limit").sort(eventOrder);
      const limit = (events as Event[]).find((event) => event.kind === "limit" && event.version);
      let opened: string | undefined;
      const unmirrored = (introduced: string, closed: Event | undefined): void => {
        if (closed?.kind === "fixed" && claims.some((claim) => claim.introduced === introduced && !claim.introducedExclusive && claim.fixed === closed.raw)) return;
        // A range OSV leaves open but caps with a limit states affectedness only below the limit, so a
        // claim that opens no later and fixes no earlier covers it.
        if (!closed && limit?.version && claims.some((claim) => (introduced === "0" ? claim.introduced === "0" : claim.introduced === "0" || compareRaw(claim.introduced, introduced) <= 0) && compareRaw(claim.fixed, limit.raw) >= 0)) return;
        missing.push(`${describeOpen(introduced, false)} ${closed ? `${closed.kind === "fixed" ? "<" : "<="} ${closed.raw}` : limit ? `< ${limit.raw} (a limit)` : "with no end"}`);
      };
      for (const event of status) {
        if (event.kind === "introduced") opened = event.raw;
        else if (opened !== undefined) { unmirrored(opened, event); opened = undefined; }
      }
      if (opened !== undefined) unmirrored(opened, undefined);
    }
  }
  return [...new Set(missing)].map((range) => `OSV states the affected range ${range} for npm/${pkg} that no curated claim of this advisory mirrors, so the curated row under-states the affected versions`);
}

// #1527: the curated table keys an entry by its CVE once one is assigned. A claim whose finding id is
// still a GHSA drifts the day OSV aliases a CVE onto the record.
export function idConventionDrift(claim: Pick<CuratedClaim, "id">, vuln: unknown): string | undefined {
  if (!claim.id?.startsWith("GHSA-") || !record(vuln) || !Array.isArray(vuln.aliases)) return undefined;
  const cves = vuln.aliases.filter((alias): alias is string => typeof alias === "string" && /^CVE-\d{4}-\d+$/.test(alias));
  return cves.length ? `the curated finding id ${claim.id} is a GHSA, but OSV now aliases ${cves.join(", ")}: key the entry by its CVE (id ${cves[0]}) and keep the GHSA as its OSV record, renaming the finding id for any consumer that keys on it` : undefined;
}

// A GitHub repository advisory's `vulnerable_version_range` (">= 10.0.0  <= 15.5.27", "> 16.0.0
// <= 16.4.0", "< 0.35.5") as bounds, or undefined when it holds a shape this does not parse. A
// maintainer may state several release lines in ONE string ("< 5.2.8, >= 6.0.0 < 6.2.7, >= 7.0.0 <
// 7.5.14", ws GHSA-37g9-w4hg-h9qr, GitLab #1944): a lower bound that follows an upper bound opens the
// next interval, so each line is returned on its own instead of the last bounds overwriting the first.
type RepoRangeBounds = { introduced: string; exclusive: boolean; lastAffected?: string; below?: string };
function repoRangeBounds(range: string): RepoRangeBounds[] | undefined {
  const tokens = range.replace(/(>=|<=|>|<|=)\s+/g, "$1").split(/[\s,]+/).filter(Boolean);
  const intervals: RepoRangeBounds[] = [];
  let current: RepoRangeBounds = { introduced: "0", exclusive: false };
  let closed = false;
  for (const token of tokens) {
    const m = /^(>=|<=|>|<)v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(token);
    if (!m) return undefined;
    if (m[1] === ">=" || m[1] === ">") {
      if (closed) { intervals.push(current); current = { introduced: "0", exclusive: false }; closed = false; }
      Object.assign(current, { introduced: m[2], exclusive: m[1] === ">" });
    } else {
      if (m[1] === "<=") current.lastAffected = m[2]; else current.below = m[2];
      closed = true;
    }
  }
  intervals.push(current);
  return intervals;
}

// #1499's fallback, extended by #1506: a repository advisory reaches OSV only once GitHub reviews
// it, so until then the repository advisory IS the primary record, and every bound is compared there.
export function repoAdvisoryDrift(claim: CuratedClaim, advisory: unknown): string | undefined {
  if (!record(advisory) || !Array.isArray(advisory.vulnerabilities)) return "malformed repository advisory";
  if (advisory.withdrawn_at) return `WITHDRAWN on its repository advisory at ${String(advisory.withdrawn_at)}`;
  const entry = advisory.vulnerabilities.find((candidate: unknown) => record(candidate) && record(candidate.package) &&
    candidate.package.ecosystem === "npm" && candidate.package.name === claim.pkg && typeof candidate.patched_versions === "string" &&
    candidate.patched_versions.split(",").map((value) => value.trim()).includes(claim.fixed)) as Record<string, unknown> | undefined;
  if (!entry) return `not in OSV, and the repository advisory lists no patched version ${claim.fixed} for npm/${claim.pkg}`;
  const intervals = typeof entry.vulnerable_version_range === "string" ? repoRangeBounds(entry.vulnerable_version_range) : undefined;
  // The claim restates one interval; compare it with the one the advisory closes at the claimed fix, or
  // failing that opens where the claim does, so a sibling release line is never read as this claim's bounds.
  const bounds = intervals && (intervals.find((candidate) => candidate.below === claim.fixed) ?? intervals.find((candidate) => candidate.introduced === claim.introduced) ?? intervals[0]);
  if (!bounds) return `the repository advisory's vulnerable_version_range ${JSON.stringify(entry.vulnerable_version_range)} is not a range this check parses`;
  const problems: string[] = [];
  if (bounds.introduced !== claim.introduced || bounds.exclusive !== Boolean(claim.introducedExclusive)) {
    problems.push(`introduced bound: the claim opens ${describeOpen(claim.introduced, Boolean(claim.introducedExclusive))} but the repository advisory opens ${describeOpen(bounds.introduced, bounds.exclusive)}`);
  }
  if (bounds.lastAffected !== claim.lastAffected) {
    problems.push(`lastAffected bound: the claim records ${claim.lastAffected === undefined ? "none" : `<= ${claim.lastAffected}`} but the repository advisory records ${bounds.lastAffected === undefined ? "none" : `<= ${bounds.lastAffected}`}`);
  }
  if (bounds.below !== undefined && bounds.below !== claim.fixed) problems.push(`fixed bound: the repository advisory's range ends below ${bounds.below}, not at the claimed fix ${claim.fixed}`);
  return problems.length ? problems.join("; ") : undefined;
}

const OSV_SEVERITY: Record<string, Severity> = { CRITICAL: "Critical", HIGH: "High", MODERATE: "Medium", MEDIUM: "Medium", LOW: "Low" };

// GitLab #1503: the entry's recorded reason for existing, re-tested against OSV's current state.
export function keptReasonDrift(claim: CuratedClaim, osv: { found: false } | { found: true; record: unknown }): string | undefined {
  if (claim.kept === "osv-missing") {
    return osv.found ? "kept because OSV had no record of the advisory, but OSV now carries it: remove the curated entry or record another reason" : undefined;
  }
  if (!osv.found) return `kept as ${claim.kept}, a reason that holds only for an advisory OSV carries, but OSV has no record of it`;
  if (claim.kept === "severity-divergence") {
    const label = record(osv.record) && record(osv.record.database_specific) && typeof osv.record.database_specific.severity === "string" ? osv.record.database_specific.severity.toUpperCase() : undefined;
    const current = label ? OSV_SEVERITY[label] : undefined;
    if (current !== claim.osvSeverity) return `kept for diverging from OSV's ${claim.osvSeverity ?? "(unrecorded)"} rating, but OSV now rates it ${current ?? "with no recognised label"}`;
  }
  return undefined;
}

// ---- discovery (GitLab #1503 part 2) ----

type Source = "osv" | "vendor";

/** One advisory record for one package, as one source states it. */
export interface AdvisorySighting {
  id: string;
  aliases: string[];
  pkg: string;
  source: Source;
  severity: string; // the source's own label, upper-cased ("" when it gives none)
  withdrawn: boolean;
  summary: string;
  /** OSV sightings only: why the record's ranges for the package are not plain SEMVER, or
   *  undefined when they are. */
  notPlainSemver?: string;
}

interface DiscoveredAdvisory {
  id: string;
  aliases: string[];
  pkg: string;
  severity: "CRITICAL" | "HIGH";
  ratedHighBy: Source[];
  carriedBy: Source[]; // every source that publishes the record, whatever its rating
  summary: string;
  /** Why OSV's record is not plain SEMVER for the package; undefined when it is, or when OSV does
   *  not carry the advisory at all (carriedBy says which). */
  notPlainSemver?: string;
}

const HIGH_OR_ABOVE = new Set(["CRITICAL", "HIGH"]);

/** One OSV record as a sighting for npm/`pkg`, or undefined when the record names no npm/`pkg`
 *  affected entry (OSV then does not carry the advisory for this package). */
export function sightingFromOsvRecord(pkg: string, vuln: unknown): AdvisorySighting | undefined {
  if (!record(vuln) || typeof vuln.id !== "string") throw new Error(`OSV returned an advisory with no id for npm/${pkg}`);
  const affected = Array.isArray(vuln.affected) ? vuln.affected : [];
  if (!affected.some((entry: unknown) => record(entry) && record(entry.package) && entry.package.ecosystem === "npm" && entry.package.name === pkg)) return undefined;
  const notPlainSemver = osvRangeNotPlainSemver(pkg, affected as OsvAffectedPackage[], "npm");
  return {
    id: vuln.id,
    aliases: Array.isArray(vuln.aliases) ? vuln.aliases.filter((a): a is string => typeof a === "string") : [],
    pkg,
    source: "osv",
    severity: record(vuln.database_specific) && typeof vuln.database_specific.severity === "string" ? vuln.database_specific.severity.toUpperCase() : "",
    withdrawn: Boolean(vuln.withdrawn),
    summary: typeof vuln.summary === "string" ? vuln.summary : vuln.id,
    ...(notPlainSemver === undefined ? {} : { notPlainSemver }),
  };
}

/** Every advisory for npm/`pkg` in an OSV /v1/query response body. The query omits withdrawn
 *  records, so a vendor-only sighting is looked up by id as well (see the CLI). */
export function sightingsFromOsv(pkg: string, body: unknown): AdvisorySighting[] {
  if (!record(body) || (body.vulns !== undefined && !Array.isArray(body.vulns))) throw new Error(`OSV query for npm/${pkg} returned a malformed body`);
  return ((body.vulns ?? []) as unknown[]).flatMap((vuln) => sightingFromOsvRecord(pkg, vuln) ?? []);
}

/** Every published advisory naming npm/`pkg` in a GitHub repository security-advisories list. */
export function sightingsFromVendor(pkg: string, list: unknown): AdvisorySighting[] {
  if (!Array.isArray(list)) throw new Error(`the repository advisory list for npm/${pkg} is not an array`);
  return list.flatMap((advisory) => {
    if (!record(advisory) || typeof advisory.ghsa_id !== "string") throw new Error(`the repository advisory list for npm/${pkg} holds an entry with no ghsa_id`);
    const forPkg = Array.isArray(advisory.vulnerabilities) && advisory.vulnerabilities.some((v: unknown) => record(v) && record(v.package) && v.package.ecosystem === "npm" && v.package.name === pkg);
    if (!forPkg || (advisory.state !== undefined && advisory.state !== "published")) return [];
    return [{
      id: advisory.ghsa_id,
      aliases: typeof advisory.cve_id === "string" ? [advisory.cve_id] : [],
      pkg,
      source: "vendor" as const,
      severity: typeof advisory.severity === "string" ? advisory.severity.toUpperCase() : "",
      withdrawn: Boolean(advisory.withdrawn_at),
      summary: typeof advisory.summary === "string" ? advisory.summary : advisory.ghsa_id,
    }];
  });
}

/** Merge both sources' sightings into the advisories either source rates high or critical. A record
 *  OSV marks withdrawn is out: the reviewed database retracted it, even where the vendor's
 *  repository copy still reads as published (MEASURED 2026-10-22, axios GHSA-rm8p-cx58-hcvx). */
export function discoverHighAdvisories(sightings: readonly AdvisorySighting[]): DiscoveredAdvisory[] {
  const byKey = new Map<string, AdvisorySighting[]>();
  for (const sighting of sightings) byKey.set(`${sighting.pkg}\0${sighting.id}`, [...(byKey.get(`${sighting.pkg}\0${sighting.id}`) ?? []), sighting]);
  const discovered: DiscoveredAdvisory[] = [];
  for (const group of byKey.values()) {
    if (group.some((sighting) => sighting.withdrawn)) continue;
    const high = group.filter((sighting) => HIGH_OR_ABOVE.has(sighting.severity));
    if (high.length === 0) continue;
    const osvSighting = group.find((sighting) => sighting.source === "osv");
    discovered.push({
      ...(osvSighting?.notPlainSemver !== undefined ? { notPlainSemver: osvSighting.notPlainSemver } : {}),
      id: group[0]!.id,
      aliases: [...new Set(group.flatMap((sighting) => sighting.aliases))],
      pkg: group[0]!.pkg,
      severity: high.some((sighting) => sighting.severity === "CRITICAL") ? "CRITICAL" : "HIGH",
      ratedHighBy: [...new Set(high.map((sighting) => sighting.source))].sort(),
      carriedBy: [...new Set(group.map((sighting) => sighting.source))].sort(),
      summary: group[0]!.summary,
    });
  }
  return discovered.sort((a, b) => a.pkg.localeCompare(b.pkg) || a.id.localeCompare(b.id));
}

interface DiscoveryVerdict {
  unrepresented: DiscoveredAdvisory[];
  invalidWaivers: { waiver: AdvisoryWaiver; reason: string }[];
  represented: number;
  waived: number;
}

/** Every discovered advisory must be a curated claim or carry a valid waiver; every waiver must
 *  still name a discovered advisory, so the waiver list never silently outlives its reason. */
export function judgeDiscovered(discovered: readonly DiscoveredAdvisory[], claims: readonly Pick<CuratedClaim, "advisory" | "pkg">[], waivers: readonly AdvisoryWaiver[]): DiscoveryVerdict {
  const verdict: DiscoveryVerdict = { unrepresented: [], invalidWaivers: [], represented: 0, waived: 0 };
  const ids = (advisory: DiscoveredAdvisory): string[] => [advisory.id, ...advisory.aliases];
  const used = new Set<AdvisoryWaiver>();
  for (const advisory of discovered) {
    if (claims.some((claim) => claim.pkg === advisory.pkg && ids(advisory).includes(claim.advisory))) {
      verdict.represented++;
      continue;
    }
    const waiver = waivers.find((candidate) => candidate.pkg === advisory.pkg && ids(advisory).includes(candidate.advisory));
    if (!waiver) {
      verdict.unrepresented.push(advisory);
      continue;
    }
    used.add(waiver);
    if (!waiver.reason.trim()) verdict.invalidWaivers.push({ waiver, reason: "the waiver carries no written reason" });
    else if (!advisory.carriedBy.includes("osv")) {
      verdict.invalidWaivers.push({ waiver, reason: "waived as delivered by the live OSV pass, but OSV has no record of it (only the vendor repository does), so no target would get it" });
    } else if (advisory.notPlainSemver !== undefined) {
      // Every waiver's stated reason says OSV carries the advisory "with SEMVER ranges" (#1520), so the
      // range type is re-checked for both kinds; only the free-tier kind also promises the high tier.
      verdict.invalidWaivers.push({ waiver, reason: waiver.kind === "osv-delivered-free-tier"
        ? `waived as reaching the free report at high tier, but OSV's record for npm/${advisory.pkg} is not plain SEMVER (${advisory.notPlainSemver}), so a lockfile-resolved or pinned match is tiered review`
        : `waived as delivered by the live OSV pass with SEMVER ranges, but OSV's record for npm/${advisory.pkg} is not plain SEMVER (${advisory.notPlainSemver}), so the delivery the waiver states is no longer established` });
    } else verdict.waived++;
  }
  for (const waiver of waivers) {
    if (!used.has(waiver)) verdict.invalidWaivers.push({ waiver, reason: "stale: no live high/critical advisory with this id was discovered for the package (withdrawn, re-rated below high, or mistyped)" });
  }
  return verdict;
}

/** GitLab #1509: each advisory promised to the free report must still be returned by OSV for its
 *  package, unwithdrawn, with plain SEMVER ranges, whatever its severity. judgeDiscovered sees only
 *  high/critical advisories, so a retired MODERATE or LOW advisory re-expressed as an ECOSYSTEM range
 *  would otherwise move to the paid report unnoticed. Reads every OSV sighting, not the discovered set. */
export function brokenFreeTierPromises(promises: readonly FreeTierPromise[], sightings: readonly AdvisorySighting[]): { promise: FreeTierPromise; reason: string }[] {
  return promises.flatMap((promise) => {
    const osv = sightings.filter((s) => s.source === "osv" && s.pkg === promise.pkg && (s.id === promise.advisory || s.aliases.includes(promise.advisory)));
    const notPlainSemver = osv.map((s) => s.notPlainSemver).find((why) => why !== undefined);
    const reason = osv.length === 0 ? `OSV's query for npm/${promise.pkg} no longer returns it (withdrawn, moved to another package, or removed), so no target gets it`
      : osv.some((s) => s.withdrawn) ? "OSV marks it withdrawn"
        : notPlainSemver !== undefined ? `OSV's record for npm/${promise.pkg} is not plain SEMVER (${notPlainSemver}), so a lockfile-resolved or pinned match is tiered review`
          : undefined;
    return reason ? [{ promise, reason }] : [];
  });
}

/** GitLab #1511: the request options for one api.github.com call. A token, when the run has one, is
 *  sent as a bearer credential (5000 requests/hour instead of 60 per source IP); with none the call
 *  stays unauthenticated, which is the disclosed fallback. A blank token counts as none. */
export const GITHUB_API_ORIGIN = "https://api.github.com";

/** The credential goes only to GITHUB_API_ORIGIN: a `Link: rel=next` URL comes from the response, so
 *  it must never carry the token to another host. */
export function githubRequestInit(token: string | undefined, url: string): { headers: Record<string, string> } {
  const bearer = token?.trim();
  if (bearer) assertCredential("HARVEY_GITHUB_ADVISORY_TOKEN", bearer);
  const sameOrigin = (() => { try { return new URL(url).origin === GITHUB_API_ORIGIN; } catch { return false; } })();
  return { headers: { accept: "application/vnd.github+json", ...(bearer && sameOrigin ? { authorization: `Bearer ${bearer}` } : {}) } };
}

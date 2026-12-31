// GitLab #1503 part 1 — a lockfile-less manifest's DECLARED dependencies checked against OSV at
// engagement time, the way osv-scanner checks a lockfile's resolved ones (dependencies.ts
// runOsvScanner). Before this, a manifest with no lockfile was disclosed as not assessed
// (DEP-OSV-00) and covered only by the hand-curated tables, which rot: they missed the 2026-10-14
// Next.js advisories (#1499) on exactly the manifest-only targets they exist for.
//
// Three rules carry the design:
//   1. A declared range ALLOWS a vulnerable version; it does not install one (#874). Every row here
//      says which allowed version the advisory covers and that no lockfile records what resolves.
//      A range row is review tier. An EXACT pin is the one manifest declaration any install lands
//      on, so since GitLab #1509 a pinned row whose advisory range is plain SEMVER is high tier,
//      by the same rule as a lockfile-resolved osv-scanner row (osvMatchTier). Transitive rows stay
//      review: the framework's own spec is a range, and nothing records which child resolved.
//   2. Fail closed and loud. A dependency whose OSV query failed, whose specifier is not a semver
//      range, or whose advisory range is not evaluable is named in DEP-OSVQ-00 with its reason;
//      it is never silently dropped and never reported clean.
//   3. Deterministic callers replay a committed snapshot keyed by query (see
//      src/cli/manifest-osv-snapshot.ts); a query the snapshot lacks is a hard error, because a
//      degraded artifact must not be committed. Only real engagements query api.osv.dev live.
//
// #1506's second half lives here too: a framework version that is itself fixed can still DECLARE a
// vulnerable transitive range (next@15.5.28 declares `sharp: ^0.34.3 || ^0.35.5`, and sharp < 0.35.5
// is GHSA-wq5f-xc86-pv6w). A lockfile records which sharp resolved; a manifest-only target records
// nothing, so the framework's own dependency specs are read from the npm registry for the declared
// floor and checked the same way, at review tier, naming the dependency spec.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Finding } from "../findings.js";
import { mechanicalFinding } from "./common.js";
import { declaredSpecForReport } from "../sbom.js";
import { curatedAdvisoryIds, osvImpact, osvVulnerableFunctions, relateMaliciousRecords, resolveOsvSeverity, upstreamRefs, type OsvInputInventory, type OsvVulnerability } from "./dependencies.js";
import { DEV_ONLY_DECLARED, EXACT_PIN_UNCHECKED, EXACT_PIN_UNCHECKED_LEFT_OUT, osvMatchTier, osvRemediation, type OsvAffectedPackage } from "./osv-remediation.js";
import { recordEgress } from "./egress.js";

// ---- version algebra (npm semver, the subset a manifest specifier and an OSV event can carry) ----

interface Version {
  core: [number, number, number];
  pre: string[];
}

interface Bound {
  version: Version;
  inclusive: boolean;
}

// An undefined bound is unbounded on that side.
interface Interval {
  lo?: Bound;
  hi?: Bound;
}

const VERSION = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;

function parseVersion(value: string): Version | undefined {
  const m = VERSION.exec(value.trim());
  return m ? { core: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4]?.split(".") ?? [] } : undefined;
}

function compare(a: Version, b: Version): number {
  for (let i = 0; i < 3; i++) if (a.core[i] !== b.core[i]) return a.core[i]! - b.core[i]!;
  if (a.pre.length === 0 || b.pre.length === 0) return b.pre.length - a.pre.length;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i];
    const y = b.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn !== yn) return xn ? -1 : 1;
    const d = xn ? Number(x) - Number(y) : x < y ? -1 : x > y ? 1 : 0;
    if (d !== 0) return d;
  }
  return 0;
}

const show = (v: Version): string => `${v.core.join(".")}${v.pre.length ? `-${v.pre.join(".")}` : ""}`;
const release = (major: number, minor: number, patch: number): Version => ({ core: [major, minor, patch], pre: [] });
// The lowest version of a tuple: the exclusive upper bound npm writes as `<2.0.0-0`.
const lowest = (major: number, minor: number, patch: number): Version => ({ core: [major, minor, patch], pre: ["0"] });

function inInterval(v: Version, interval: Interval): boolean {
  if (interval.lo && (interval.lo.inclusive ? compare(v, interval.lo.version) < 0 : compare(v, interval.lo.version) <= 0)) return false;
  if (interval.hi && (interval.hi.inclusive ? compare(v, interval.hi.version) > 0 : compare(v, interval.hi.version) >= 0)) return false;
  return true;
}

function intersect(a: Interval, b: Interval): Interval {
  const lo = !a.lo ? b.lo : !b.lo ? a.lo : compare(a.lo.version, b.lo.version) > 0 || (compare(a.lo.version, b.lo.version) === 0 && !a.lo.inclusive) ? a.lo : b.lo;
  const hi = !a.hi ? b.hi : !b.hi ? a.hi : compare(a.hi.version, b.hi.version) < 0 || (compare(a.hi.version, b.hi.version) === 0 && !a.hi.inclusive) ? a.hi : b.hi;
  return { ...(lo ? { lo } : {}), ...(hi ? { hi } : {}) };
}

// The smallest RELEASE version inside an interval, or undefined when it holds none. npm never
// resolves a range to a prerelease the range does not name, so an overlap made only of prereleases
// (5.0.0-beta.x against ^4.24.0) is not an allowed vulnerable version.
function lowestRelease(interval: Interval): Version | undefined {
  const lo = interval.lo;
  const [a, b, c] = lo?.version.core ?? [0, 0, 0];
  const candidate = !lo ? release(0, 0, 0) : lo.version.pre.length ? release(a, b, c) : lo.inclusive ? lo.version : release(a, b, c + 1);
  return inInterval(candidate, interval) ? candidate : undefined;
}

function describeInterval(interval: Interval): string {
  const lo = interval.lo ? `${interval.lo.inclusive ? ">=" : ">"} ${show(interval.lo.version)}` : "";
  const hi = interval.hi ? `${interval.hi.inclusive ? "<=" : "<"} ${show(interval.hi.version)}` : "";
  return [lo, hi].filter(Boolean).join(" ") || "every version";
}

// ---- declared specifiers ----

type Partial = { major: number; minor?: number; patch?: number; pre: string[] };

function parsePartial(token: string): Partial | undefined {
  const m = /^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/.exec(token);
  if (!m || /^[xX*]$/.test(m[1]!)) return undefined;
  const part = (s: string | undefined): number | undefined => (s === undefined || /^[xX*]$/.test(s) ? undefined : Number(s));
  const minor = part(m[2]);
  const patch = minor === undefined ? undefined : part(m[3]);
  return { major: Number(m[1]), minor, patch, pre: patch === undefined ? [] : m[4]?.split(".") ?? [] };
}

const floorOf = (p: Partial): Version => ({ core: [p.major, p.minor ?? 0, p.patch ?? 0], pre: p.pre });
// The exclusive upper bound of an X-range: 1 -> <2.0.0-0, 1.2 -> <1.3.0-0.
const xCeiling = (p: Partial): Version => (p.minor === undefined ? lowest(p.major + 1, 0, 0) : lowest(p.major, p.minor + 1, 0));

function comparator(token: string): Interval | "any" | undefined {
  if (/^[xX*]?$/.test(token)) return "any";
  const m = /^(>=|<=|>|<|=|\^|~)?(.+)$/.exec(token)!;
  const p = parsePartial(m[2]!);
  if (!p) return /^[xX*](?:\.[xX*])*$/.test(m[2]!) && (m[1] === undefined || m[1] === "=") ? "any" : undefined;
  const full = p.patch !== undefined;
  const floor = { version: floorOf(p), inclusive: true };
  switch (m[1]) {
    case undefined:
    case "=":
      return full ? { lo: floor, hi: { version: floorOf(p), inclusive: true } } : { lo: floor, hi: { version: xCeiling(p), inclusive: false } };
    case ">=":
      return { lo: floor };
    case ">":
      return full ? { lo: { version: floorOf(p), inclusive: false } } : { lo: { version: xCeiling(p), inclusive: true } };
    case "<":
      return { hi: { version: full ? floorOf(p) : lowest(p.major, p.minor ?? 0, 0), inclusive: false } };
    case "<=":
      return full ? { hi: { version: floorOf(p), inclusive: true } } : { hi: { version: xCeiling(p), inclusive: false } };
    case "~":
      return { lo: floor, hi: { version: p.minor === undefined ? lowest(p.major + 1, 0, 0) : lowest(p.major, p.minor + 1, 0), inclusive: false } };
    default: {
      // Caret: the left-most non-zero part of the floor may not change.
      const ceiling = p.major > 0 || p.minor === undefined ? lowest(p.major + 1, 0, 0)
        : p.minor > 0 || p.patch === undefined ? lowest(0, p.minor + 1, 0)
          : lowest(0, 0, p.patch + 1);
      return { lo: floor, hi: { version: ceiling, inclusive: false } };
    }
  }
}

interface DeclaredRange {
  spec: string;
  intervals: Interval[];
  exact?: Version;
}

// An scp-style git address (`user@host:path`) is a git source too, not a dist-tag (GitLab #2700).
const NOT_A_RANGE = /^(?:workspace:|file:|link:|portal:|git[+:]|github:|gitlab:|bitbucket:|https?:|[\w.-]+\/[\w.-]+(?:#.*)?$|[^\s/:@]+@[^\s/:@]+:)/;

/** A declared specifier as the version intervals it admits, or the reason it is not assessable. */
function parseDeclaredRange(spec: string): DeclaredRange | { reason: string } {
  const trimmed = spec.trim();
  if (NOT_A_RANGE.test(trimmed)) return { reason: `"${declaredSpecForReport(spec)}" is not a registry version range (workspace/file/git/URL source)` };
  // 512-R1-2: any other `<scheme>:` (pnpm `catalog:`, `jsr:`, Yarn `patch:` or `exec:`) is a protocol, not a dist-tag.
  if (/^[a-z][a-z+.-]{1,15}:/i.test(trimmed)) return { reason: `"${declaredSpecForReport(spec)}" is a package-manager protocol specifier, not an npm registry version range` };
  const normalized = trimmed.replace(/(>=|<=|>|<|=|\^|~)\s+/g, "$1");
  const intervals: Interval[] = [];
  for (const alternative of normalized.split(/\s*\|\|\s*/)) {
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(alternative);
    let interval: Interval = {};
    if (hyphen) {
      const from = parsePartial(hyphen[1]!);
      const to = parsePartial(hyphen[2]!);
      if (!from || !to) return { reason: `"${declaredSpecForReport(spec)}" has a hyphen range Harvey cannot parse` };
      interval = { lo: { version: floorOf(from), inclusive: true }, hi: to.patch !== undefined ? { version: floorOf(to), inclusive: true } : { version: xCeiling(to), inclusive: false } };
    } else {
      for (const token of alternative.split(/\s+/)) {
        const bound = comparator(token);
        if (bound === undefined) return { reason: `"${declaredSpecForReport(spec)}" is not a semver range (a dist-tag such as "latest" resolves to whatever is newest when installed)` };
        if (bound !== "any") interval = intersect(interval, bound);
      }
    }
    if (!interval.lo && !interval.hi) return { reason: `"${declaredSpecForReport(spec)}" admits every published version, so no declared floor bounds what an install resolves` };
    intervals.push(interval);
  }
  const only = intervals.length === 1 ? intervals[0]! : undefined;
  const exact = only?.lo && only.hi?.inclusive && compare(only.lo.version, only.hi.version) === 0 ? only.lo.version : undefined;
  return { spec: trimmed, intervals, ...(exact ? { exact } : {}) };
}

// The lowest release a declared range admits — the version whose own manifest the transitive check
// reads. Undefined when the range admits no release.
function declaredFloor(range: DeclaredRange): Version | undefined {
  if (range.exact) return range.exact;
  return range.intervals.map(lowestRelease).filter((v): v is Version => v !== undefined).sort(compare)[0];
}

// ---- OSV affected ranges ----

function affectedIntervals(affected: readonly OsvAffectedPackage[] | undefined, name: string): { intervals: Interval[]; versions: Version[] } | { reason: string } {
  const intervals: Interval[] = [];
  const versions: Version[] = [];
  const own = (affected ?? []).filter((entry) => entry.package?.name === name && entry.package.ecosystem === "npm");
  if (own.length === 0) return { reason: "the advisory has no npm affected entry for this package" };
  for (const entry of own) {
    for (const raw of entry.versions ?? []) {
      const v = parseVersion(raw);
      if (!v) return { reason: `explicit affected version "${raw}" is not a semantic version` };
      versions.push(v);
    }
    for (const range of entry.ranges ?? []) {
      // npm's ECOSYSTEM ordering IS semver. Every npm registry version is a full x.y.z, so a partial
      // ECOSYSTEM bound ("13.0", MEASURED on GHSA-3h52-269p-cp9r) can only mean x.y.0.
      const ecosystem = range.type === "ECOSYSTEM";
      if (range.type !== "SEMVER" && !ecosystem) return { reason: `a ${range.type ?? "untyped"} range is not evaluable as semver` };
      const bound = (raw: string): Version | undefined => parseVersion(ecosystem && /^\d+(?:\.\d+)?$/.test(raw) ? `${raw}.0.0`.split(".").slice(0, 3).join(".") : raw);
      if ((range.events ?? []).some((event) => event.limit !== undefined)) return { reason: "a limit-bearing range is not evaluated" };
      let open: Interval | undefined;
      for (const event of range.events ?? []) {
        if (event.introduced !== undefined) {
          if (open) return { reason: "an affected range opens twice without closing" };
          const v = event.introduced === "0" ? undefined : bound(event.introduced);
          if (event.introduced !== "0" && !v) return { reason: `introduced bound "${event.introduced}" is not a semantic version` };
          open = v ? { lo: { version: v, inclusive: true } } : {};
          continue;
        }
        const close = event.fixed ?? event.last_affected;
        const v = close === undefined ? undefined : bound(close);
        if (!open || !v) return { reason: "an affected range has a closing bound with no opening bound or an unparseable version" };
        intervals.push({ ...open, hi: { version: v, inclusive: event.last_affected !== undefined } });
        open = undefined;
      }
      if (open) intervals.push(open);
    }
  }
  return { intervals, versions };
}

interface Match {
  allowed: Version;
  affected: string;
}

function matchDeclared(range: DeclaredRange, affected: { intervals: Interval[]; versions: Version[] }): Match | undefined {
  if (range.exact) {
    const hit = affected.intervals.find((interval) => inInterval(range.exact!, interval));
    if (hit) return { allowed: range.exact, affected: describeInterval(hit) };
    return affected.versions.some((v) => compare(v, range.exact!) === 0) ? { allowed: range.exact, affected: `the advisory's explicit version list` } : undefined;
  }
  let best: Match | undefined;
  for (const declared of range.intervals) {
    for (const interval of affected.intervals) {
      const allowed = lowestRelease(intersect(declared, interval));
      if (allowed && (!best || compare(allowed, best.allowed) < 0)) best = { allowed, affected: describeInterval(interval) };
    }
    for (const v of affected.versions) {
      if (v.pre.length === 0 && inInterval(v, declared) && (!best || compare(v, best.allowed) < 0)) best = { allowed: v, affected: `the advisory's explicit version list` };
    }
  }
  return best;
}

// ---- advisory sources ----

interface PackageDependencySpecs {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

export interface ManifestAdvisorySource {
  /** Where this run's advisory data came from, as the coverage row states it. */
  readonly provenance: string;
  /** What to say instead when every query to this source failed and it supplied no data: provenance
   *  claims the data was obtained, which a run that obtained none must not. */
  readonly attempted?: string;
  advisories(name: string): Promise<OsvVulnerability[]>;
  dependencySpecs(name: string, version: string): Promise<PackageDependencySpecs>;
}

interface ManifestOsvSnapshot {
  schema: 1;
  capturedAt: string;
  osv: Record<string, OsvVulnerability[]>;
  registry: Record<string, PackageDependencySpecs>;
}

/** A failure that must stop the run rather than become a disclosure row: a query the committed
 *  snapshot does not hold (the snapshot is stale for its target, and an artifact built from it would
 *  be degraded), or any failed query while capturing a snapshot. */
class ManifestAdvisoryAbort extends Error {}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function firstParagraph(details: string | undefined): string | undefined {
  return details?.split(/\n\s*\n/).map((p) => p.trim()).find((p) => p.length > 0 && !p.startsWith("#") && !p.startsWith("```"));
}

// Keep exactly the fields this producer reads, for the queried package only. Live responses pass
// through the same pruning as the snapshot, so a replay and a live run see identical records.
function pruneOsvVulnerability(raw: unknown, name: string): OsvVulnerability {
  if (!record(raw) || typeof raw.id !== "string" || !raw.id) throw new Error(`OSV returned an advisory with no id for npm/${name}`);
  const v = raw as OsvVulnerability & { withdrawn?: unknown };
  const details = firstParagraph(typeof v.details === "string" ? v.details : undefined);
  const severity = typeof v.database_specific?.severity === "string" ? v.database_specific.severity : undefined;
  const cwe = Array.isArray(v.database_specific?.cwe_ids) ? v.database_specific.cwe_ids.filter((c): c is string => typeof c === "string") : [];
  const references = (Array.isArray(v.references) ? v.references : []).filter((r) => record(r) && r.type === "ADVISORY" && typeof r.url === "string").slice(0, 3).map((r) => ({ type: "ADVISORY", url: r.url! }));
  const affected = (Array.isArray(v.affected) ? v.affected : []).filter((a) => record(a) && record(a.package) && a.package.name === name && a.package.ecosystem === "npm")
    .map((a) => {
      // GitLab #1449: function-level data survives pruning when the record carries it (none of the
      // committed snapshot's records do, so the snapshot stays in pruned form).
      const functions = (a as { ecosystem_specific?: unknown; database_specific?: unknown });
      const es = record(functions.ecosystem_specific) ? functions.ecosystem_specific : undefined;
      const ds = record(functions.database_specific) ? functions.database_specific : undefined;
      const kept = {
        ...(es && (Array.isArray(es.imports) || Array.isArray(es.affected_functions)) ? { ecosystem_specific: { ...(Array.isArray(es.imports) ? { imports: es.imports } : {}), ...(Array.isArray(es.affected_functions) ? { affected_functions: es.affected_functions } : {}) } } : {}),
        ...(ds && Array.isArray(ds.affected_functions) ? { database_specific: { affected_functions: ds.affected_functions } } : {}),
      };
      return { package: { name, ecosystem: "npm" }, ...(a.ranges ? { ranges: a.ranges } : {}), ...(a.versions ? { versions: a.versions } : {}), ...kept };
    });
  return {
    id: v.id!,
    ...(Array.isArray(v.aliases) && v.aliases.length ? { aliases: v.aliases.filter((a): a is string => typeof a === "string") } : {}),
    ...(typeof v.summary === "string" ? { summary: v.summary } : {}),
    ...(details ? { details } : {}),
    ...(typeof v.withdrawn === "string" ? { withdrawn: v.withdrawn } : {}),
    ...(severity || cwe.length ? { database_specific: { ...(severity ? { severity } : {}), ...(cwe.length ? { cwe_ids: cwe } : {}) } } : {}),
    ...(references.length ? { references } : {}),
    affected,
  } as OsvVulnerability;
}

const OSV_QUERY_URL = "https://api.osv.dev/v1/query";
const NPM_REGISTRY = "https://registry.npmjs.org";
const REQUEST_TIMEOUT_MS = 30_000;

async function fetchJson(fetchImpl: typeof fetch, url: string, init?: RequestInit): Promise<unknown> {
  const res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return res.json();
}

/** Query api.osv.dev and registry.npmjs.org at engagement time. */
export function liveManifestAdvisorySource(fetchImpl: typeof fetch = fetch): ManifestAdvisorySource {
  return {
    provenance: `queried live at engagement time (${OSV_QUERY_URL}; framework dependency specs from ${NPM_REGISTRY})`,
    attempted: `attempted live at engagement time (${OSV_QUERY_URL}; framework dependency specs from ${NPM_REGISTRY})`,
    async advisories(name) {
      recordEgress("osv-query", name);
      const vulns: OsvVulnerability[] = [];
      let pageToken: string | undefined;
      for (let page = 0; page < 50; page++) {
        const body = await fetchJson(fetchImpl, OSV_QUERY_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ package: { name, ecosystem: "npm" }, ...(pageToken ? { page_token: pageToken } : {}) }) });
        if (!record(body) || (body.vulns !== undefined && !Array.isArray(body.vulns))) throw new Error(`OSV query for npm/${name} returned a malformed body`);
        vulns.push(...((body.vulns as unknown[] | undefined) ?? []).map((raw) => pruneOsvVulnerability(raw, name)));
        pageToken = typeof body.next_page_token === "string" && body.next_page_token ? body.next_page_token : undefined;
        if (!pageToken) return vulns;
      }
      throw new Error(`OSV query for npm/${name} did not finish within 50 pages`);
    },
    async dependencySpecs(name, version) {
      recordEgress("npm-registry", `${name}@${version}`);
      const body = await fetchJson(fetchImpl, `${NPM_REGISTRY}/${name.replace("/", "%2F")}/${version}`);
      if (!record(body)) throw new Error(`npm registry returned a malformed manifest for ${name}@${version}`);
      const specs = (section: unknown): Record<string, string> | undefined => record(section) ? Object.fromEntries(Object.entries(section).filter((entry): entry is [string, string] => typeof entry[1] === "string")) : undefined;
      const dependencies = specs(body.dependencies);
      const optionalDependencies = specs(body.optionalDependencies);
      return { ...(dependencies ? { dependencies } : {}), ...(optionalDependencies ? { optionalDependencies } : {}) };
    },
  };
}

function snapshotManifestAdvisorySource(snapshot: ManifestOsvSnapshot, label: string): ManifestAdvisorySource {
  const recapture = `recapture it with tools/harvey-tsx src/cli/manifest-osv-snapshot.ts`;
  return {
    provenance: `replayed from the committed OSV snapshot ${label} (captured ${snapshot.capturedAt}); no live query was made`,
    async advisories(name) {
      if (!Object.hasOwn(snapshot.osv, name)) throw new ManifestAdvisoryAbort(`OSV snapshot ${label} has no query for npm/${name}; ${recapture}`);
      return snapshot.osv[name]!;
    },
    async dependencySpecs(name, version) {
      const key = `${name}@${version}`;
      if (!Object.hasOwn(snapshot.registry, key)) throw new ManifestAdvisoryAbort(`OSV snapshot ${label} has no npm registry manifest for ${key}; ${recapture}`);
      return snapshot.registry[key]!;
    },
  };
}

/** Wrap a live source so every answer it gives is kept as a snapshot, keyed by query. A failed query
 *  aborts the capture: a snapshot with a hole would replay as a degraded artifact. */
export function recordingManifestAdvisorySource(inner: ManifestAdvisorySource, capturedAt: string): { source: ManifestAdvisorySource; snapshot: () => ManifestOsvSnapshot } {
  // Client-declared package names key this, as they key `dependencies` in lockfileLessManifests: in an ordinary object
  // a key named __proto__ is silently not stored (GitLab#3927).
  const osv = Object.create(null) as Record<string, OsvVulnerability[]>;
  const registry: Record<string, PackageDependencySpecs> = {};
  const abort = (error: unknown): never => { throw new ManifestAdvisoryAbort(`snapshot capture failed: ${error instanceof Error ? error.message : String(error)}`); };
  return {
    source: {
      provenance: inner.provenance,
      ...(inner.attempted ? { attempted: inner.attempted } : {}),
      async advisories(name) {
        osv[name] = await inner.advisories(name).catch(abort);
        return osv[name];
      },
      async dependencySpecs(name, version) {
        registry[`${name}@${version}`] = await inner.dependencySpecs(name, version).catch(abort);
        return registry[`${name}@${version}`]!;
      },
    },
    snapshot: () => ({
      schema: 1,
      capturedAt,
      osv: Object.fromEntries(Object.entries(osv).sort(([a], [b]) => a.localeCompare(b))),
      registry: Object.fromEntries(Object.entries(registry).sort(([a], [b]) => a.localeCompare(b))),
    }),
  };
}

// The committed snapshot the calibration dry-run and validate-calibration replay (#1141: a live OSV
// read in a committed, contractually deterministic artifact drifts on upstream data, not code).
export const CALIBRATION_MANIFEST_OSV_SNAPSHOT = "src/scan/__fixtures__/manifest-osv/calibration-snapshot.json";

/** Load, validate and replay a repo-relative committed snapshot. */
export function committedManifestAdvisorySource(repoRelativePath: string): ManifestAdvisorySource {
  const absolute = fileURLToPath(new URL(`../../${repoRelativePath}`, import.meta.url));
  return snapshotManifestAdvisorySource(validateManifestOsvSnapshot(JSON.parse(readFileSync(absolute, "utf8")), repoRelativePath), repoRelativePath);
}

function validateManifestOsvSnapshot(value: unknown, label: string): ManifestOsvSnapshot {
  if (!record(value) || value.schema !== 1 || typeof value.capturedAt !== "string" || !record(value.osv) || !record(value.registry)) {
    throw new Error(`${label} is not a schema-1 manifest OSV snapshot`);
  }
  for (const [name, vulns] of Object.entries(value.osv)) {
    if (!Array.isArray(vulns)) throw new Error(`${label}: osv["${name}"] is not an advisory list`);
    for (const vuln of vulns) if (JSON.stringify(pruneOsvVulnerability(vuln, name)) !== JSON.stringify(vuln)) throw new Error(`${label}: osv["${name}"] holds an advisory that is not in pruned form`);
  }
  return value as unknown as ManifestOsvSnapshot;
}

// ---- the producer ----

export interface DeclaredManifest {
  /** GitLab #3374: the manifest has a committed lockfile, and `dependencies` holds only what its entry leaves out. */
  leftOut?: true;
  /** GitLab #3374: whether the lockfile's settings name a package, declared or pulled in, as removed or ignored. */
  namesAsRemoved?: (name: string) => boolean;
  path: string;
  dependencies: Readonly<Record<string, string>>;
  /** Names declared under devDependencies and under none of dependencies, optionalDependencies or peerDependencies. */
  devOnly?: readonly string[];
  /** Why the manifest's declarations could not be read; the manifest is then disclosed whole. */
  unreadable?: string;
}

// The manifests the OSV inventory could not resolve (`missing-input`: a package.json with external
// dependencies and no selected lockfile or workspace importer) and those a refused lockfile names
// (`lockfileNotRead`, GitLab#3367: nothing else checks them), read from the exact bytes the inventory hashed.
// GitLab #3374: `leftOut` adds, of a covered manifest, only the names its lockfile entry leaves out.
export function lockfileLessManifests(scanDir: string, inventory: OsvInputInventory, leftOut: ReadonlyMap<string, ReadonlySet<string>> = new Map()): { manifests: DeclaredManifest[]; units: { manifest: string; name: string }[] } {
  const manifests: DeclaredManifest[] = [];
  const units: { manifest: string; name: string }[] = [];
  const whole = (candidate: OsvInputInventory["inputs"][number]): boolean => candidate.disposition === "missing-input" || candidate.lockfileNotRead === true;
  for (const entry of inventory.inputs.filter((candidate) => whole(candidate) || leftOut.has(candidate.path))) {
    const only = whole(entry) ? undefined : leftOut.get(entry.path);
    const bytes = readFileSync(join(scanDir, entry.path));
    if (createHash("sha256").update(bytes).digest("hex") !== entry.sha256) throw new Error(`${entry.path} changed after the OSV input inventory`);
    const dependencies = Object.create(null) as Record<string, string>;
    const notDevOnly = new Set<string>();
    const dev = new Set<string>();
    let unreadable: string | undefined;
    try {
      const pkg = JSON.parse(bytes.toString("utf8")) as Record<string, unknown>;
      for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
        const entries = pkg[section];
        if (record(entries)) for (const [name, spec] of Object.entries(entries)) if (typeof spec === "string" && (only?.has(name) ?? true)) {
          // A name in both sections is the runtime one: the dev spec never replaces it in the query.
          if (section === "devDependencies" && Object.hasOwn(dependencies, name)) continue;
          dependencies[name] = spec;
          (section === "devDependencies" ? dev : notDevOnly).add(name);
        }
      }
      // A peer is not queried here, but one that is also a dev dependency (a library's usual layout) is not dev-only
      // (GitLab #3359).
      if (record(pkg.peerDependencies)) for (const name of Object.keys(pkg.peerDependencies)) notDevOnly.add(name);
    } catch {
      // The parser's message quotes the file (GitLab#3712).
      unreadable = "the manifest is not valid JSON";
    }
    const devOnly = [...dev].filter((name) => !notDevOnly.has(name));
    manifests.push({ path: entry.path, ...(only ? { leftOut: true as const } : {}), dependencies: unreadable ? {} : dependencies, ...(devOnly.length && !unreadable ? { devOnly } : {}), ...(unreadable ? { unreadable } : {}) });
    units.push(...(unreadable ? [{ manifest: entry.path, name: "(unreadable manifest)" }] : Object.keys(dependencies).map((name) => ({ manifest: entry.path, name }))));
  }
  return { manifests, units };
}

// Frameworks whose own dependency specs are checked for manifest-only targets (#1506). Next.js is
// the framework Harvey curates; its fixed releases declare transitive ranges (sharp) that can still
// admit a vulnerable version.
const TRANSITIVE_FRAMEWORKS = new Set(["next"]);

interface Unassessed {
  subject: string;
  reason: string;
}

const MAX_LISTED = 12;

async function settle<T>(names: readonly string[], query: (name: string) => Promise<T>): Promise<Map<string, T | Error>> {
  const out = new Map<string, T | Error>();
  const queue = [...names];
  await Promise.all(Array.from({ length: Math.min(8, queue.length) }, async () => {
    for (let name = queue.shift(); name !== undefined; name = queue.shift()) {
      try {
        out.set(name, await query(name));
      } catch (error) {
        if (error instanceof ManifestAdvisoryAbort) throw error;
        out.set(name, error instanceof Error ? error : new Error(String(error)));
      }
    }
  }));
  return out;
}

function rating(vuln: OsvVulnerability): { severity: Finding["severity"]; sentence: string } {
  const { severity, basis } = resolveOsvSeverity(vuln.database_specific?.severity, undefined, vuln.id);
  return {
    severity,
    sentence: basis
      ? ` Rated ${severity} from ${basis}.`
      : ` This advisory carried NO machine-readable severity, so ${severity} is Harvey's default, not the advisory's rating — treat the rating as unknown and check ${vuln.id} by hand.`,
  };
}

function links(vuln: OsvVulnerability): string {
  const urls = (vuln.references ?? []).filter((r) => r.type === "ADVISORY" && r.url).map((r) => r.url!);
  return urls.length ? ` Advisory: ${urls.join(", ")}.` : "";
}

const aliasText = (vuln: OsvVulnerability): string => (vuln.aliases?.length ? ` (aliases: ${vuln.aliases.join(", ")})` : "");

interface ManifestOsvInput {
  manifests: readonly DeclaredManifest[];
  /** The advisory source, or why there is none on this run (the whole population is then disclosed). */
  source: ManifestAdvisorySource | { unavailable: string };
  /** Rows the curated tables already emitted; an OSV match they represent is not delivered twice. */
  curatedFindings: readonly Finding[];
}

// GitLab #3260: the free report's rollup reads both properties from each row. This producer is the one that knows a
// manifest has no lockfile, so it states them on that manifest's curated rows, in the sentences its own rows carry. A
// curated row drawn for another version than the pin in force (a second section's) gets no pin sentence.
function stateManifestClaims(manifests: readonly DeclaredManifest[], curatedFindings: readonly Finding[]): void {
  const state = (row: Finding, sentence: string): void => {
    if (!row.evidence.includes(sentence)) row.evidence += ` ${sentence}`;
  };
  for (const manifest of manifests) {
    for (const [name, spec] of Object.entries(manifest.dependencies)) {
      const pinned = `Installed ${name}@${spec.trim().replace(/^v/, "")} falls in `;
      for (const row of curatedFindings.filter((f) => f.dependency === name && f.location === `${manifest.path} (${name})`)) {
        if (manifest.devOnly?.includes(name)) state(row, DEV_ONLY_DECLARED);
        if (manifest.namesAsRemoved?.(name)) state(row, SETTINGS_NAME_REMOVED);
        if (row.evidence.startsWith(pinned)) state(row, wordingFor(manifest.leftOut).pinUnchecked);
      }
    }
  }
}

export async function checkManifestOsvAdvisories(input: ManifestOsvInput): Promise<Finding[]> {
  stateManifestClaims(input.manifests, input.curatedFindings);
  const declared = input.manifests.flatMap((manifest) => Object.entries(manifest.dependencies).map(([name, raw]) => {
    // An npm alias ("npm:real-name@^1.2.3") installs the aliased package, so that is what is queried.
    // The target name is what the OSV query sends, so only a name with no scheme, path or space is read as one (GitLab #2700).
    const alias = /^npm:((?:@[^/@:\s]+\/)?[^/@:\s]+)@(.+)$/.exec(raw.trim());
    return { manifest: manifest.path, declaredAs: name, name: alias?.[1] ?? name, spec: alias?.[2] ?? raw, devOnly: manifest.devOnly?.includes(name) === true, leftOut: manifest.leftOut === true, namedAsRemoved: manifest.namesAsRemoved?.(name) === true };
  }));
  const unassessed: Unassessed[] = input.manifests.filter((m) => m.unreadable).map((m) => ({ subject: m.path, reason: m.unreadable! }));
  const represented: string[] = [];
  const findings: Finding[] = [];
  const parsed = declared.map((dep) => ({ ...dep, range: parseDeclaredRange(dep.spec) }));
  for (const dep of parsed) if ("reason" in dep.range) unassessed.push({ subject: `${dep.manifest}#${dep.declaredAs}`, reason: dep.range.reason });
  const assessable = parsed.filter((dep): dep is typeof dep & { range: DeclaredRange } => !("reason" in dep.range));

  const source = "unavailable" in input.source ? undefined : input.source;
  if (!source) {
    for (const dep of assessable) unassessed.push({ subject: `${dep.manifest}#${dep.declaredAs}`, reason: (input.source as { unavailable: string }).unavailable });
  }
  let assessedDeps = 0;
  let transitiveChecks = 0;
  let queries = 0;
  let failedQueries = 0;
  if (source) {
    const advisories = await settle([...new Set(assessable.map((dep) => dep.name))].sort(), (name) => source.advisories(name));
    queries += advisories.size;
    failedQueries += [...advisories.values()].filter((result) => result instanceof Error).length;
    const advisoryOf = new Map<Finding, string>();
    const emit = (dep: { manifest: string; name: string }, vuln: OsvVulnerability, build: (affected: { intervals: Interval[]; versions: Version[] }) => Finding | undefined, subject: string): void => {
      if (vuln.withdrawn) return;
      const affected = affectedIntervals(vuln.affected, dep.name);
      if ("reason" in affected) {
        unassessed.push({ subject: `${subject} ${vuln.id}`, reason: affected.reason });
        return;
      }
      const finding = build(affected);
      if (!finding) return;
      findings.push(finding);
      advisoryOf.set(finding, vuln.id!);
    };
    for (const dep of assessable) {
      const result = advisories.get(dep.name)!;
      if (result instanceof Error) {
        unassessed.push({ subject: `${dep.manifest}#${dep.declaredAs}`, reason: `OSV query failed: ${result.message}` });
        continue;
      }
      assessedDeps++;
      const location = `${dep.manifest} (${dep.declaredAs})`;
      const directRows = findings.length;
      for (const vuln of result) {
        emit(dep, vuln, (affected) => {
          const match = matchDeclared(dep.range, affected);
          if (!match) return undefined;
          const ids = new Set([vuln.id!, ...(vuln.aliases ?? [])]);
          const curated = input.curatedFindings.find((f) => f.location === location && f.dependency === dep.name && [...curatedAdvisoryIds(f.id)].some((id) => ids.has(id)));
          if (curated) {
            represented.push(`${vuln.id} on ${location} is delivered as ${curated.id}`);
            // #1520: a fully assessed run emits no DEP-OSVQ-00, so the curated row itself says OSV corroborates
            // it, as the osv-scanner fold does (dependencies.ts parseOsvFindings).
            const note = `OSV also matched ${vuln.id}${aliasText(vuln)} against the declared ${dep.name}@${dep.range.spec} from ${dep.manifest} (OSV data was ${source.provenance}). This advisory on this manifest dependency is represented by this ${curated.id} finding, so the duplicate OSV row is not delivered separately.`;
            if (!curated.evidence.includes(note)) curated.evidence += ` ${note}`;
            return undefined;
          }
          return declaredRow(dep, vuln, match, source.provenance);
        }, `${dep.manifest}#${dep.declaredAs}`);
      }
      relateMaliciousRecords(findings.slice(directRows).map((finding) => ({ finding, advisory: advisoryOf.get(finding)! })));
      if (!TRANSITIVE_FRAMEWORKS.has(dep.name)) continue;
      const floor = declaredFloor(dep.range);
      if (!floor) continue;
      let specs: PackageDependencySpecs;
      try {
        specs = await source.dependencySpecs(dep.name, show(floor));
      } catch (error) {
        if (error instanceof ManifestAdvisoryAbort) throw error;
        unassessed.push({ subject: `${dep.manifest}#${dep.declaredAs} (${dep.name}@${show(floor)}'s own dependencies)`, reason: `npm registry lookup failed: ${error instanceof Error ? error.message : String(error)}` });
        continue;
      }
      const children = Object.entries({ ...specs.dependencies, ...specs.optionalDependencies }).sort(([a], [b]) => a.localeCompare(b));
      const childAdvisories = await settle(children.map(([name]) => name), (name) => source.advisories(name));
      queries += childAdvisories.size;
      failedQueries += [...childAdvisories.values()].filter((result) => result instanceof Error).length;
      for (const [child, childSpec] of children) {
        const childRange = parseDeclaredRange(childSpec);
        const subject = `${dep.manifest}#${dep.declaredAs} > ${child}`;
        if ("reason" in childRange) {
          unassessed.push({ subject, reason: childRange.reason });
          continue;
        }
        const result = childAdvisories.get(child)!;
        if (result instanceof Error) {
          unassessed.push({ subject, reason: `OSV query failed: ${result.message}` });
          continue;
        }
        transitiveChecks++;
        const manifest = input.manifests.find((m) => m.path === dep.manifest);
        const direct = manifest?.dependencies[child];
        // The note on a transitive row is about the child, so the parent's being named does not draw it.
        const childNamed = manifest?.namesAsRemoved?.(child) === true;
        for (const vuln of result) {
          emit({ manifest: dep.manifest, name: child }, vuln, (affected) => {
            const match = matchDeclared(childRange, affected);
            return match ? transitiveRow({ ...dep, namedAsRemoved: childNamed }, show(floor), child, childSpec, direct, vuln, match, source.provenance) : undefined;
          }, subject);
        }
      }
    }
  }
  // Like DEP-OSV-00, the coverage row exists to say what was NOT examined; a fully assessed run is
  // recorded by the producer receipt and by each row naming its advisory source.
  if (unassessed.length === 0) return findings;
  findings.push(coverageRow({ manifests: input.manifests.length, leftOutManifests: input.manifests.filter((m) => m.leftOut).length, declared: declared.length, assessedDeps, transitiveChecks, unassessed, represented, provenance: source?.provenance, ...(source && queries > 0 && failedQueries === queries ? { allFailed: { queries, attempted: source.attempted ?? source.provenance } } : {}), ...(source && queries === 0 ? { noQuery: true } : {}) }));
  return findings;
}

// GitLab #3374: what a row says about the lockfile. `leftOut` is for a manifest with a committed lockfile whose entry
// does not record the declaration (operator-approved, 2026-12-24: a change needs a new approval).
const WORDING = {
  none: {
    titleNote: "no lockfile",
    declaredCaveat: "No lockfile resolves this dependency, so nothing records which version an install lands on; this is a claim about what the declaration permits, not a measured installed version.",
    // An exact pin admits one version, so "allows" is not the hedge it is for a range; what is still
    // unrecorded without a lockfile is the transitive tree beneath it.
    pinnedCaveat: "The pin admits exactly this version, so any install of this manifest resolves it; no lockfile records the transitive dependencies beneath it.",
    commit: "commit a lockfile",
    pinUnchecked: EXACT_PIN_UNCHECKED,
  },
  leftOut: {
    titleNote: "not recorded in the lockfile",
    declaredCaveat: "The lockfile records no version for this declaration, so nothing records which version an install lands on; this is a claim about what the declaration permits, not a measured installed version.",
    pinnedCaveat: "The pin admits exactly this version; the lockfile records no version for this declaration, nor the transitive dependencies beneath it.",
    commit: "commit the updated lockfile",
    pinUnchecked: EXACT_PIN_UNCHECKED_LEFT_OUT,
  },
} as const;
// Operator-approved, 2026-12-24.
const SETTINGS_NAME_REMOVED = "The lockfile's settings name this package as removed or ignored, so an install may leave it out; this advisory applies wherever it is installed.";
const wordingFor = (leftOut: boolean | undefined) => WORDING[leftOut ? "leftOut" : "none"];
// GitLab #1509: the version a transitive row names is allowed by the framework's own declared range,
// never resolved or pinned by the scanned manifest, so it is outside the high-tier rule.
const TRANSITIVE_TIER = " Review tier: the version is one the framework's own declared range allows, not one this manifest's lockfile resolves or this manifest pins.";

function fixBoundaries(name: string, allowed: Version, vuln: OsvVulnerability): string[] {
  return osvRemediation(name, show(allowed), vuln.id!, vuln.affected, "npm").fixedVersions;
}

function declaredRow(dep: { manifest: string; declaredAs: string; name: string; spec: string; range: DeclaredRange; devOnly: boolean; leftOut: boolean; namedAsRemoved: boolean }, vuln: OsvVulnerability, match: Match, provenance: string): Finding {
  const { severity, sentence } = rating(vuln);
  const words = wordingFor(dep.leftOut);
  // Each call writes its resolution out: `src/installed-lockfiles.test.ts` reads `"npm", <value>` as an install call.
  // The approved sentence for a lockfile is true of a left-out declaration: it asks for the release to be verified in it.
  const remediation = dep.leftOut
    ? osvRemediation(dep.name, show(match.allowed), vuln.id!, vuln.affected, "npm", "lockfile")
    : osvRemediation(dep.name, show(match.allowed), vuln.id!, vuln.affected, "npm", "no-lockfile");
  const fixed = remediation.fixedVersions;
  const pinned = dep.range.exact !== undefined;
  const tier = osvMatchTier(pinned ? { kind: "exact-pin", manifest: dep.manifest, leftOut: dep.leftOut } : { kind: "declared-range", manifest: dep.manifest, spec: dep.range.spec }, dep.name, show(match.allowed), vuln.id!, vuln.affected, "npm");
  const subjectText = pinned
    ? `${dep.manifest} pins ${dep.name}@${show(match.allowed)} exactly, a version ${vuln.id} lists as affected (affected range ${match.affected}).`
    : `${dep.manifest} declares ${dep.name}@${dep.range.spec}, which allows ${dep.name}@${show(match.allowed)}, a version ${vuln.id} lists as affected (affected range ${match.affected}).`;
  return mechanicalFinding({
    id: `DEP-OSVQ-${vuln.id}-${dep.declaredAs}#${dep.manifest}`,
    title: `${dep.name}@${pinned ? show(match.allowed) : dep.range.spec} (${pinned ? "pinned" : "declared range"}, ${words.titleNote}) allows ${vuln.id}: ${upstreamRefs(vuln.summary ?? vuln.id!, vuln)}${fixed.length ? ` (advisory fix boundaries: ${fixed.join(" / ")})` : ""}`,
    severity,
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency",
    location: `${dep.manifest} (${dep.declaredAs})`,
    dependency: dep.name,
    fixedBoundaries: fixed.map((version) => ({ package: dep.name, version })),
    ...(pinned && remediation.establishedSafe && remediation.affectedRange ? { affectedRange: remediation.affectedRange } : {}),
    vulnerableFunctions: osvVulnerableFunctions(vuln, dep.name),
    ...(vuln.database_specific?.cwe_ids?.length ? { cwe: vuln.database_specific.cwe_ids } : {}),
    evidence: `OSV query matched ${vuln.id}${aliasText(vuln)} against the declared ${dep.name}@${dep.range.spec}. ${subjectText} ${pinned ? words.pinnedCaveat : words.declaredCaveat}${dep.namedAsRemoved ? ` ${SETTINGS_NAME_REMOVED}` : ""}${dep.devOnly ? ` ${DEV_ONLY_DECLARED}` : ""}${sentence} OSV data was ${provenance}.${tier.sentence}${links(vuln)}`,
    impact: osvImpact(vuln),
    // An exact pin is one known version, so the advisory's own ranges decide which published fixes sit
    // outside every affected interval, and the row carries that sentence (GitLab #1559). "OSV fix
    // boundaries" lists every boundary, older lines and ones another interval still covers included,
    // so it is never read as an upgrade target.
    fix: (pinned && remediation.establishedSafe ? remediation.fix : undefined) ?? (fixed.length
      ? `Declare ${dep.name} at a version outside every affected range of ${vuln.id} (OSV fix boundaries: ${fixed.join(" / ")}), and ${words.commit} so the version that resolves is auditable.`
      : `${vuln.id} names no fixed version for ${dep.name}; replace or remove the dependency, and ${words.commit} so the version that resolves is auditable.`),
    precisionTier: tier.tier,
  });
}

function transitiveRow(dep: { manifest: string; declaredAs: string; name: string; spec: string; leftOut: boolean; namedAsRemoved: boolean }, floor: string, child: string, childSpec: string, direct: string | undefined, vuln: OsvVulnerability, match: Match, provenance: string): Finding {
  const { severity, sentence } = rating(vuln);
  const fixed = fixBoundaries(child, match.allowed, vuln);
  const words = wordingFor(dep.leftOut);
  return mechanicalFinding({
    id: `DEP-OSVQ-${vuln.id}-${dep.declaredAs}>${child}#${dep.manifest}`,
    title: `${dep.name}@${floor} declares ${child}@${childSpec}, which allows ${vuln.id}: ${upstreamRefs(vuln.summary ?? vuln.id!, vuln)}${fixed.length ? ` (advisory fix boundaries: ${fixed.join(" / ")})` : ""}`,
    severity,
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency",
    location: `${dep.manifest} (${dep.declaredAs} > ${child})`,
    dependency: child,
    fixedBoundaries: fixed.map((version) => ({ package: child, version })),
    vulnerableFunctions: osvVulnerableFunctions(vuln, child),
    ...(vuln.database_specific?.cwe_ids?.length ? { cwe: vuln.database_specific.cwe_ids } : {}),
    evidence: `OSV query matched ${vuln.id}${aliasText(vuln)} against a transitive dependency spec. ${dep.manifest} declares ${dep.name}@${dep.spec}; its floor ${dep.name}@${floor} itself declares ${child}@${childSpec} (${NPM_REGISTRY}/${dep.name}/${floor}), which allows ${child}@${show(match.allowed)}, a version ${vuln.id} lists as affected (affected range ${match.affected}). The framework version can be outside every ${dep.name} advisory and still admit a vulnerable ${child}.${direct ? ` ${dep.manifest} also declares ${child}@${direct} directly, which a package manager may dedupe to; only a lockfile records which ${child} resolves.` : ""} ${words.declaredCaveat}${dep.namedAsRemoved ? ` ${SETTINGS_NAME_REMOVED}` : ""}${sentence} OSV data was ${provenance}.${TRANSITIVE_TIER}${links(vuln)}`,
    impact: osvImpact(vuln),
    fix: fixed.length
      ? `Make the ${child} that ${dep.name} resolves sit outside every affected range of ${vuln.id} (OSV fix boundaries: ${fixed.join(" / ")}) — declare it directly at a fixed version or add a package-manager override — and ${words.commit} so the resolved ${child} is auditable.`
      : `${vuln.id} names no fixed version for ${child}; pin or override ${child} away from the affected range, and ${words.commit} so the resolved ${child} is auditable.`,
    precisionTier: "review",
  });
}

function coverageRow(input: { manifests: number; leftOutManifests: number; declared: number; assessedDeps: number; transitiveChecks: number; unassessed: readonly Unassessed[]; represented: readonly string[]; provenance?: string; allFailed?: { queries: number; attempted: string }; noQuery?: true }): Finding {
  const status = input.assessedDeps === 0 ? "not assessed" : "partial";
  const listed = input.unassessed.slice(0, MAX_LISTED).map((u) => `${u.subject}: ${u.reason}`);
  // Past the listed items, every remaining one is still counted, grouped by its reason.
  const rest = new Map<string, number>();
  for (const u of input.unassessed.slice(MAX_LISTED)) rest.set(u.reason, (rest.get(u.reason) ?? 0) + 1);
  const more = rest.size ? ` ${input.unassessed.length - MAX_LISTED} more not-assessed item(s), by reason: ${[...rest].map(([reason, count]) => `${count} × ${reason}`).join("; ")}.` : "";
  // GitLab #3374: the `leftOut` and mixed wordings here are operator-approved; the one for no lockfile is unchanged.
  const without = input.manifests - input.leftOutManifests;
  const scope = input.leftOutManifests === 0 ? {
    population: `${input.manifests} lockfile-less manifest(s)`, because: "these manifests ship no lockfile", commit: "Commit a lockfile",
  } : without === 0 ? {
    population: `${input.manifests} manifest(s) whose lockfile entry leaves out a declaration`, because: "the lockfile records no version for these declarations", commit: "Commit an updated lockfile",
  } : {
    population: `${without} lockfile-less manifest(s) and ${input.leftOutManifests} manifest(s) whose lockfile entry leaves out a declaration`, because: "these manifests ship no lockfile, or their lockfile records no version for these declarations", commit: "Commit a lockfile, or an updated one,",
  };
  const reason = `${input.assessedDeps} of ${input.declared} declared dependencies across ${scope.population} were checked against OSV at their declared range; ${input.transitiveChecks} framework-declared transitive spec(s) were checked the same way.`;
  return {
    id: "DEP-OSVQ-00",
    title: `Declared-range dependency assessment ${status} — ${input.unassessed.length} item(s) not checked against OSV; ${input.assessedDeps} of ${input.declared} declared dependencies checked`,
    severity: "Info",
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — declared range not assessed",
    // Emitted only when at least one declared dependency was not checked against OSV (GitLab#3043).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `${reason} Advisory data: ${input.noQuery ? "none obtained — no OSV query was made, because every declared dependency spec was unassessable (listed below)" : input.allFailed ? `none obtained — ${input.allFailed.attempted}, and every one of the ${input.allFailed.queries} OSV queries failed` : input.provenance ?? "none — no advisory source was available on this run"}.` +
      (listed.length ? ` Not assessed: ${listed.join("; ")}.${more}` : "") +
      (input.represented.length ? ` Already delivered by Harvey's curated rows, so not repeated: ${input.represented.join("; ")}.` : "") +
      " Falsifier: re-run with network access to api.osv.dev (or a snapshot holding every queried package) and a registry-range specifier for each named dependency; the not-assessed list must be empty.",
    impact: `${reason} A declared range is not an installed version: ${scope.because}, so each row states what a range ALLOWS. The named items were NOT checked; this is not a finding of zero vulnerable dependencies for them.`,
    fix: `${scope.commit} for each manifest so the resolved versions are auditable (osv-scanner then examines exact versions), and replace non-registry or dist-tag specifiers with semver ranges.`,
    value: 1,
    ease: 3,
    safety: 5,
  };
}

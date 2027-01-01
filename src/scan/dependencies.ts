// Framework/dependency CVEs: OSV-Scanner over the lockfile, the next EOL check, and a small curated
// table for advisories OSV is missing or deliberately rated differently (see CuratedKeptReason).
//
// OSV-Scanner is an external CLI binary, not an npm dependency. Install:
//   https://google.github.io/osv-scanner/installation/ (or `brew install osv-scanner`)
//
// Invocation (from the target repo root):
//   osv-scanner --format json --lockfile pnpm-lock.yaml    (or package-lock.json / yarn.lock)
//
// OSV findings are retained unless the registry supplies an actually emitted representative for
// the same source, package, version and advisory. A curated advisory name alone proves no such
// replacement: nested inputs and alternate lockfiles can resolve different package populations.
//
// Tier (GitLab #1509, operator ruling 2026-10-22): an OSV row is "high" when the version is
// lockfile-resolved (every osv-scanner row is) as the npm registry's artifact, or exactly pinned, AND
// the advisory's affected range is plain SEMVER containing that version; otherwise "review". Since
// GitLab #1544 "the registry's artifact" is decided by content: the lockfile's integrity hash must
// equal the registry's published dist.integrity. See osvMatchTier in osv-remediation.ts,
// src/scan/lockfile-artifact-source.ts and src/scan/registry-integrity.ts.
// Before the ruling every OSV row was review ("a version match isn't proof of exploitability") and
// 17 curated entries existed only to carry their advisories into the free report.
//
// `precisionTier` here ("high" vs "review") is about confidence in the VERSION MATCH itself, a
// different axis from exploitability. Every "Dependency CVE" finding below is a version match
// only, so none set Finding.exploitabilityVerified, and the whole category stays out of the free
// grade (src/quick-scan.ts NON_GRADING_CATEGORIES, #213/#260). If a check is ever added here that
// independently confirms exploitability in the scanned codebase (not just a version overlap), set
// exploitabilityVerified: true on that finding so it grades correctly.

import { entryAnswer, syncVerdict, lockfileImporters, namesPnpmfile, pnpmImporterKeys, type ImporterRecord, type LockfileImporters } from "./importer-declarations.js";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, posix } from "node:path";
import { readWorkspaceYaml, resolvePnpmLockfileMerges } from "../client-workspace-yaml.js";
import type { Finding, PrecisionTier, Severity } from "../findings.js";
import { aliasForReport, collectDependencies, declaredSpecForReport, isComparableVersion, parsePackageLock, parsePnpmLock, parseYarnLock, pnpmLockfileAsOneDocument, pnpmLockfileDocuments, pnpmRegistryKey, reportVersions } from "../sbom.js";
import { redactSecrets } from "../secret-redact.js";
import { readBytesInside, readFileInside, readRecursiveSafe, RefusedTargetFileError } from "../fs-walk.js";
import { inGeneratedOnlyTree } from "./build-output.js";
import { stripTrailingComment } from "../line-rest.js";
import { mechanicalFinding } from "./common.js";
import { osvMatchTier, osvRemediation, type OsvAffectedPackage } from "./osv-remediation.js";
import { lockfileArtifactSources, registryArtifactProvenance, type ArtifactEvidence, type ArtifactProvenance } from "./lockfile-artifact-source.js";
import type { RegistryIntegrityInput } from "./registry-integrity.js";
import { curatedSourceGaps, type CuratedSourceGap } from "./curated-source-gaps.js";
import { recordEgress } from "./egress.js";
import { parseJsonObject } from "../workspaces.js";

function parseVersion(v: string): [number, number, number] {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v);
  if (!m) return [0, 0, 0];
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

// Semver §9/§11 prerelease ordering: 5.0.0-beta.2 < 5.0.0-beta.10 < 5.0.0. Needed because a curated
// range can bound a prerelease line (next-auth's 5.0.0-beta.x, #271) — comparing on the numeric
// triple alone collapses every beta to 5.0.0, which would make such a range silently un-matchable.
function prerelease(v: string): string[] {
  const m = /^v?\d+\.\d+\.\d+(?:-([0-9A-Za-z.-]+))?/.exec(v);
  return m?.[1] ? m[1].split(".") : [];
}

function cmpPrerelease(a: string[], b: string[]): number {
  // A version with no prerelease outranks one that has it: 5.0.0 > 5.0.0-beta.30.
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i];
    const y = b[i];
    // A longer identifier list outranks its own prefix: beta.1 > beta.
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const xNum = /^\d+$/.test(x);
    const yNum = /^\d+$/.test(y);
    // Numeric identifiers compare numerically and always rank below alphanumeric ones.
    if (xNum !== yNum) return xNum ? -1 : 1;
    const d = xNum ? Number(x) - Number(y) : x < y ? -1 : x > y ? 1 : 0;
    if (d !== 0) return d;
  }
  return 0;
}

function cmp(a: string, b: string): number {
  const [a1, a2, a3] = parseVersion(a);
  const [b1, b2, b3] = parseVersion(b);
  return a1 - b1 || a2 - b2 || a3 - b3 || cmpPrerelease(prerelease(a), prerelease(b));
}

const lt = (a: string, b: string): boolean => cmp(a, b) < 0;
const gte = (a: string, b: string): boolean => cmp(a, b) >= 0;

// Every curated range below was provenance-checked against OSV (api.osv.dev) on 2026-07-14 (#212):
// the advisory id resolves to a real record and the affected range matches OSV's, exactly.
// Re-verify before adding an entry — a hallucinated CVE id in a client report is credibility-fatal.
//
// GitLab #1506 — a curated range carries EVERY bound its primary record states, not only the fix:
// `introduced` (inclusive unless `introducedExclusive`; "0" = from the first release), the
// advisory's inclusive `lastAffected` where it names one, and the first `fixed` release.
// src/cli/osv-staleness.ts compares each bound against the primary record, so an upstream correction
// to any one of them fails the check instead of surviving behind a matching fix version. Before
// #1506 only `fixed` was compared: an introduced bound mutated to 11.0.0 still exited 0.
export interface CuratedAffectedRange {
  introduced: string;
  introducedExclusive?: true;
  lastAffected?: string;
  fixed: string;
}

// GitLab #1503 — why a curated entry still exists once OSV is queried at engagement time for every
// target (osv-scanner for lockfiles, src/scan/manifest-osv.ts for lockfile-less manifests). Each
// kind is re-tested by osv-staleness, so a reason that decays fails the check instead of lingering:
//   osv-missing          OSV has no record of the advisory yet. The 404 is re-tested; once OSV
//                        ingests the record the check fails until the entry goes or takes another
//                        recorded reason.
//   severity-divergence  Harvey deliberately rates the advisory away from OSV (#255 "diverge, but
//                        disclose"); OSV's current rating must still equal `osvSeverity`.
// GitLab #1509 deleted the third kind, `free-tier`: 17 entries whose only reason was that every
// OSV-sourced row used to be review tier. Under the operator's 2026-10-22 ruling a lockfile-resolved
// or exactly pinned version matched against a plain SEMVER range is high tier from OSV itself
// (osvMatchTier), so those advisories reach the free report without a hand-kept copy; the advisories
// they covered are now waived as `osv-delivered-free-tier` in src/scan/advisory-waivers.ts, which
// osv-staleness re-checks for exactly that SEMVER property.
export type CuratedKeptReason = "osv-missing" | "severity-divergence";

function curatedRangeContains(range: CuratedAffectedRange, version: string): boolean {
  const opened = range.introduced === "0" || (range.introducedExclusive ? cmp(version, range.introduced) > 0 : gte(version, range.introduced));
  // GitLab #3261: `fixed` is the first release that patches the advisory, so every release from `introduced` up to it
  // is unpatched, including one the vendor's inclusive `lastAffected` bound leaves out (axios 0.35.0 and 1.21.1 were
  // published after the advisory's last listed release and before its fix). `lastAffected` stays the recorded vendor
  // bound that osv-staleness compares and the wording names.
  return opened && lt(version, range.fixed);
}

// A release above the vendor's stated `lastAffected` but below `fixed` is matched on purpose; the row says so rather
// than call it inside a range that, as written, ends lower.
function describeCuratedHit(range: CuratedAffectedRange, version: string): string {
  const base = describeCuratedRange(range);
  return range.lastAffected !== undefined && cmp(version, range.lastAffected) > 0
    ? `${base}; the vendor's advisory lists up to ${range.lastAffected}, but ${version} is published before the fix, is not patched and still carries the affected code`
    : base;
}

function describeCuratedRange(range: CuratedAffectedRange): string {
  const floor = range.introduced === "0" ? "" : `${range.introducedExclusive ? ">" : ">="} ${range.introduced} `;
  return range.lastAffected === undefined ? `${floor}< ${range.fixed}` : `${floor}<= ${range.lastAffected}, fixed in ${range.fixed}`;
}

// EOL threshold: Next major lines below this no longer receive security patches. Flagged as
// "review" (not "high") since exact EOL cutoffs shift — confirm against Next's support policy
// before reporting as a hard fact.
const EOL_BELOW_MAJOR = 14;

// #1471 — WHERE the version number came from, because "Installed next@14.2.5" was printed for a
// number nothing had installed. Three provenances, three different claims:
//   resolved   a lockfile records the version that actually resolves — the only one that earns
//              the word "installed", and the only one an exact-CVE match is HIGH-confidence about.
//   pinned     the manifest declares a bare version with no range, so any install lands there.
//   range      the manifest declares a range and no lockfile resolves it. The number is the
//              range's FLOOR, an install can land on either side of the fix, and the finding is
//              a conditional claim about the declared range — review tier, not high.
type VersionProvenance =
  | { kind: "resolved"; source: string }
  | { kind: "pinned" }
  | { kind: "range"; declared: string }
  // GitLab #3268: the lockfile that covers the manifest records no install of this declaration for it.
  | { kind: "declared"; declared: string; manifest: string; lockfile: string };

interface VersionClaim {
  version: string;
  provenance: VersionProvenance;
}

// A resolved dependency tree, keyed by package name. `source` is the lockfile it was parsed from,
// which the finding cites so a client can check the provenance rather than take "installed" on
// faith. Built by resolvedTree() below; undefined when the target ships no parseable lockfile.
export interface ResolvedTree {
  versions: ReadonlyMap<string, string>;
  source: string;
  /**
   * Every distinct version the lockfile records per name (`versions` keeps only the first found).
   * Required: the curated checks judge each installed version, and a tree built without it would
   * silently fall back to the first one (GitLab #2664), so every builder must supply it.
   */
  candidates: ReadonlyMap<string, readonly string[]>;
  /** The root importer's own installation, where the lockfile records it by path (package-lock `node_modules/<name>`). */
  rootVersions?: ReadonlyMap<string, string>;
}

const EXACT_VERSION = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

// Caret and tilde only — the two operators whose floor is unambiguous AND whose upper bound stays
// inside one major, which the EOL row below relies on. A specifier outside those two shapes
// (`latest`, `*`, `>=14 <15`, a git URL, `workspace:`) yields no claim at all: the same silence as
// before, since parseVersion read those as 0.0.0 and matched no range.
function declaredFloor(declared: string): string | undefined {
  const stripped = declared.trim().replace(/^[\^~]/, "").trim();
  return EXACT_VERSION.test(stripped) ? stripped.replace(/^v/, "") : undefined;
}

// GitLab #2664: one claim per version the lockfile records for the package, so a vulnerable copy
// behind a safe first one is judged. The declared or pinned claim is only for a package the
// lockfile does not list at all. `installed` is how many versions the lockfile records.
function versionClaims(declared: string | undefined, resolved: ResolvedTree | undefined, name: string, unrecorded?: UnrecordedDeclaration): { claims: VersionClaim[]; installed: number } {
  const fromLock = resolved?.candidates.get(name) ?? [];
  if (fromLock.length > 0) return { claims: fromLock.map((version) => ({ version, provenance: { kind: "resolved", source: resolved!.source } })), installed: fromLock.length };
  if (declared === undefined) return { claims: [], installed: 0 };
  if (unrecorded) {
    const floor = declaredFloor(declared);
    return { claims: floor ? [{ version: floor, provenance: { kind: "declared", declared: declared.trim(), manifest: unrecorded.manifest, lockfile: unrecorded.lockfile } }] : [], installed: 0 };
  }
  if (EXACT_VERSION.test(declared.trim())) return { claims: [{ version: declared.trim().replace(/^v/, ""), provenance: { kind: "pinned" } }], installed: 0 };
  const floor = declaredFloor(declared);
  return { claims: floor ? [{ version: floor, provenance: { kind: "range", declared: declared.trim() } }] : [], installed: 0 };
}

// The subject of every evidence sentence below. The BODY ("is below the fixed version …") is
// identical across provenances; only the subject and the tier change, so a wording drift never
// makes one branch quietly assert more than another.
function subject(claim: VersionClaim, pkg: string): string {
  switch (claim.provenance.kind) {
    case "resolved":
      return `Installed ${pkg}@${claim.version} (resolved from ${claim.provenance.source})`;
    case "pinned":
      return `Installed ${pkg}@${claim.version}`;
    case "range":
      return `package.json declares ${pkg}@${claim.provenance.declared}, whose range floor ${claim.version}`;
    case "declared":
      return `${claim.provenance.manifest} declares ${pkg}@${claim.provenance.declared}, which ${claim.provenance.lockfile} does not record for this manifest; ${EXACT_VERSION.test(claim.provenance.declared) ? "the declared" : "its range floor"} ${claim.version}`;
  }
}

const UNRESOLVED_CAVEAT =
  " No lockfile in this repo resolves it, so an install can land on either side of the fix — this is a claim about the DECLARED RANGE, not a measured installed version.";
const UNRESOLVED_FIX = " Commit a lockfile as well, so the version that actually resolves is auditable.";
const UNRECORDED_CAVEAT = " An install can land on either side of the fix, so this is a claim about the DECLARED RANGE, not a measured installed version.";
const UNRECORDED_FIX = " Update the lockfile as well, so it records the version this manifest installs.";

function unresolved(claim: VersionClaim): boolean {
  return claim.provenance.kind === "range" || (claim.provenance.kind === "declared" && !EXACT_VERSION.test(claim.provenance.declared));
}

function evidenceFor(claim: VersionClaim, pkg: string, body: string): string {
  return `${subject(claim, pkg)} ${body}${unresolved(claim) ? claim.provenance.kind === "declared" ? UNRECORDED_CAVEAT : UNRESOLVED_CAVEAT : ""}`;
}

// A vulnerable range FLOOR is not a version match, and `precisionTier` on this whole family is
// documented (file header) as confidence in the VERSION MATCH itself. Severity is left alone:
// it states the weakness's impact if present, which the provenance does not change.
function tierFor(claim: VersionClaim, matchedTier: PrecisionTier): PrecisionTier {
  return unresolved(claim) ? "review" : matchedTier;
}

function titleFor(claim: VersionClaim, pkg: string, rest: string): string {
  return unresolved(claim)
    ? `${pkg}@${(claim.provenance as { declared: string }).declared} (declared range, ${claim.provenance.kind === "declared" ? "not in the lockfile" : "unresolved"}) may be vulnerable to ${rest}`
    : `${pkg}@${claim.version} vulnerable to ${rest}`;
}

// Parses the target's lockfile into a name → resolved-version map. Returns undefined when there is
// no lockfile: collectDependencies falls back to the MANIFEST in that case, whose "versions" are
// declared ranges, and treating those as resolved is the exact defect #1471 reports.
export function resolvedTree(dir: string, only?: string): ResolvedTree | undefined {
  const deps = collectDependencies(dir, only);
  if (deps.source === "package.json") return undefined;
  const versions = new Map<string, string>();
  const candidates = new Map<string, string[]>();
  for (const c of deps.components) {
    if (!c.version) continue;
    if (!versions.has(c.name)) versions.set(c.name, c.version);
    const seen = candidates.get(c.name) ?? [];
    if (!seen.includes(c.version)) candidates.set(c.name, [...seen, c.version]);
  }
  const rootVersions = new Map<string, string>();
  for (const i of deps.installations) if (i.name && i.version && i.path === `node_modules/${i.name}`) rootVersions.set(i.name, i.version);
  return { versions, source: deps.source, candidates, rootVersions };
}

// `manifestPath` is the manifest's path relative to the scanned root ("package.json" for the
// root manifest, "fixtures/<app>/package.json" for a secondary manifest), so a finding's
// location identifies WHICH manifest it came from — needed once more than one manifest is
// scanned (e.g. the calibration corpus's EOL/supported app fixtures).
//
// `declared` is the RAW manifest specifier ("^14.2.5"), not a pre-stripped floor: stripping it at
// the call site is what threw the provenance away (#1471).
//
// GitLab #1509: this emitted seven curated Next.js advisory rows as well (CVE-2025-29927,
// CVE-2025-55182, CVE-2026-44578, CVE-2026-27978, CVE-2026-96889, GHSA-673q-mjm6-r5xr,
// GHSA-p3m5-59mp-jv5r). OSV carries every one with plain SEMVER ranges, so the OSV pass now delivers
// them at the same tier; only the end-of-life row, which OSV has no record kind for, remains here.
// GitLab #1542: a curated row from a dependency root other than the scanned root's carries that root's
// manifest in its id, the way an OSV row carries its lockfile, so two roots matching the same advisory
// stay two findings instead of colliding on one id.
export function rootIdSuffix(manifestPath: string): string {
  return manifestPath === "package.json" ? "" : `#${manifestPath}`;
}

/** A declaration judged as written, because `lockfile` records no install of it for `manifest` (GitLab #3268). */
export interface UnrecordedDeclaration {
  manifest: string;
  lockfile: string;
  /** Appended to the row id where the same manifest also draws rows for the lockfile's installed copies. */
  idSuffix?: string;
}

export function checkNextVersionCVEs(declared: string, manifestPath = "package.json", resolved?: ResolvedTree, unrecorded?: UnrecordedDeclaration): Finding[] {
  const { claims, installed } = versionClaims(declared, resolved, "next", unrecorded);
  const findings: Finding[] = [];
  const nextLocation = `${manifestPath} (next)`;

  // GitLab #2664: every installed next is judged, so an end-of-life copy behind a current first one is not missed.
  for (const claim of claims) {
    const installedVersion = claim.version;
    const [major] = parseVersion(installedVersion);
    if (major > 0 && major < EOL_BELOW_MAJOR) {
      findings.push(
        mechanicalFinding({
          id: `DEP-NEXT-EOL${rootIdSuffix(manifestPath)}${installed > 1 ? `#next@${installedVersion}` : ""}${unrecorded?.idSuffix ?? ""}`,
          title: `next@${unresolved(claim) ? (claim.provenance as { declared: string }).declared : installedVersion} is on an end-of-life major version line`,
          severity: "Medium",
          category: "Dependency CVE",
          taxonomy: "EOL framework version",
          location: nextLocation,
          dependency: "next",
          // No unresolved-range caveat here, unlike the curated CVE rows below: a caret/tilde range stays
          // inside one major, so the major this row concludes from holds whichever version resolves.
          evidence: `${subject(claim, "next")} is on major ${major}, below the ${EOL_BELOW_MAJOR}.x line still receiving security patches.`,
          impact: "No security patches for newly-discovered CVEs on this line; confirm current EOL status before treating as a hard commitment.",
          fix: `Upgrade to a supported next major (>= ${EOL_BELOW_MAJOR}).`,
          precisionTier: "review",
        }),
      );
    }
  }

  return findings;
}

// Curated exact-range checks for the dependency advisories OSV is missing or that Harvey rates away
// from OSV (CuratedKeptReason). They read the DECLARED range from the manifest, so they fire
// without a resolved lockfile and without OSV's DB, and they carry a hand-written exploitability
// narrative. `tier` is "high" only when the affected range is crisp (no backported-patch
// exceptions); an approximate range stays "review" per the free-count doctrine.
//
// GitLab #1503 removed the one review-tier entry, react-dom CVE-2018-6341: its curated span
// (>= 16.0.0 < 16.4.2) was knowingly approximate, while OSV's GHSA-mvjj-gqq2-p4hw record models each
// backported fix as its own range (MEASURED 2026-10-22), and an entry that was never free-tier had
// no reason left to exist once the declared-range OSV query (src/scan/manifest-osv.ts) covers
// lockfile-less targets. GitLab #1509 removed the ten `free-tier` entries (minimist, next-auth x2,
// follow-redirects, axios, undici x2, cookie, ws, sharp) for the reason given at CuratedKeptReason.
export interface CuratedDepCve {
  name: string;
  // Every affected range OSV lists for this package, transcribed exactly. An advisory often has
  // more than one (a maintained line and an old line each get their own fix), and the ranges are
  // disjoint, so at most one matches a given version. Modelling only the newest line under-flags
  // the others; flattening them into one span over-flags the patched versions between them (#271).
  ranges: CuratedAffectedRange[];
  id: string;
  severity: Severity;
  tier: "high" | "review";
  kept: CuratedKeptReason;
  summary: string;
  fix: string;
  // OSV advisory URL the id and range were verified against (#212). Carried into the finding's
  // evidence so a client can check our provenance rather than take the CVE id on faith.
  source: string;
  // Set ONLY when `severity` diverges from the advisory's own database_specific severity at
  // `source` (verified against api.osv.dev, not recalled — #255). Both fields are required
  // together: assertDisclosedDivergence below throws at import time if a divergent osvSeverity
  // has no reason, or if osvSeverity is set but equal to `severity` (not a divergence — remove
  // it). The operator ruling on #255 is "diverge, but disclose": a curated severity MAY differ
  // from OSV's when we have a reasoned basis, but the finding text must say so, never silently
  // re-rate. Prompted by CVE-2022-23540 shipping High against OSV's MODERATE with no disclosure.
  osvSeverity?: Severity;
  divergenceReason?: string;
  // The vendor's GitHub repository advisory, for an entry transcribed before OSV carried the record
  // (kept: "osv-missing"); osv-staleness verifies the claim there while OSV returns 404.
  repoAdvisory?: string;
}

// #255: throws at import time if any curated entry's divergence from OSV is unrecorded or
// mis-recorded, so a silent (or self-contradictory) re-rating can never ship. GitLab #1503 adds the
// kept reason to the same guard: a reason the entry itself contradicts is refused here, and the
// reasons that depend on OSV's current state are re-tested by osv-staleness.
export function assertDisclosedDivergence(cve: CuratedDepCve): void {
  if (cve.kept === "severity-divergence" && cve.osvSeverity === undefined) throw new Error(`${cve.id}: kept for a severity divergence that records no osvSeverity`);
  if (cve.osvSeverity === undefined) return;
  if (cve.osvSeverity === cve.severity) {
    throw new Error(`${cve.id}: osvSeverity equals severity (${cve.severity}) — not a divergence, remove osvSeverity/divergenceReason`);
  }
  if (!cve.divergenceReason?.trim()) {
    throw new Error(`${cve.id}: severity (${cve.severity}) diverges from OSV's ${cve.osvSeverity} with no divergenceReason — #255 requires disclosure`);
  }
}

const CURATED_DEP_CVES: CuratedDepCve[] = [
  // Batch B10 (#71); the one B10 entry kept after GitLab #1509, for its #255 severity divergence.
  {
    name: "jsonwebtoken",
    ranges: [{ introduced: "0", fixed: "9.0.0" }],
    id: "CVE-2022-23540",
    severity: "High",
    tier: "high",
    kept: "severity-divergence",
    summary: "jwt.verify() with no `algorithms` option defaults to accepting `none` / a caller-controlled algorithm, allowing signature-verification bypass (GHSA-qwph-4952-7xr6). All versions below 9.0.0 are affected; 9.0.0 makes `algorithms` mandatory.",
    fix: "Upgrade jsonwebtoken to >= 9.0.0 and pass an explicit `algorithms` allowlist to jwt.verify().",
    source: "https://osv.dev/vulnerability/GHSA-qwph-4952-7xr6",
    // #255 (originally raised as #212 follow-up): OSV's database_specific severity for this
    // advisory is MODERATE, re-verified against api.osv.dev on 2026-07-17. We keep High: an
    // undetected signature-verification bypass on the auth token itself is full account
    // takeover in Harvey's multi-tenant-auth context, worse than the advisory's general-purpose
    // rating assumes.
    osvSeverity: "Medium",
    divergenceReason: "a signature-verification bypass on the auth token is full account takeover in a multi-tenant-auth context, higher-impact than the advisory's general-purpose rating assumes",
  },
  // GitLab #1776: undici GHSA-mqg3-3v4r-cm32 (CVE-2026-116592), published by nodejs/undici on
  // 2026-11-05. Ranges are the repository advisory's own `vulnerable_version_range`, verbatim
  // (MEASURED 2026-11-07, api.github.com/repos/nodejs/undici/security-advisories/GHSA-mqg3-3v4r-cm32):
  // ">= 7.30.1, < 7.30.2" and ">= 8.12.2, < 8.12.4", patched 7.30.2 and 8.12.4; high, CVSS 3.1 7.4.
  // Kept `osv-missing` although OSV now has a record under the CVE id: api.osv.dev/v1/vulns/CVE-2026-116592
  // lists no `package` (one GIT range), so a package query for undici@8.12.2 returns nothing (MEASURED
  // 2026-11-07) and no target's OSV pass reports it. Retire once OSV serves it under the npm package.
  {
    name: "undici",
    ranges: [{ introduced: "7.30.1", fixed: "7.30.2" }, { introduced: "8.12.2", fixed: "8.12.4" }],
    id: "CVE-2026-116592",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Cache poisoning and cross-user disclosure (GHSA-mqg3-3v4r-cm32, CVSS 7.4): with an originless `Agent` composing `compose(redirect(), cache())` over a shared cache, undici judges storability from the final redirect hop only, bypassing the CVE-2026-109829 fix, so a redirect bouncing through an untrusted origin is cached under the trusted key and an intermediate hop's `Vary` or `no-cache` is ignored.",
    fix: "Upgrade undici to >= 7.30.2 (or >= 8.12.4 on the 8.x line).",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-mqg3-3v4r-cm32",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-mqg3-3v4r-cm32",
  },
  // GitLab #2248: three axios advisories published by axios/axios on 2026-11-24, no CVE id yet. Ranges are
  // each repository advisory's own `vulnerable_version_range`, verbatim (MEASURED 2026-11-27,
  // api.github.com/repos/axios/axios/security-advisories/<GHSA>); all three rate high, CVSS 4.0 8.3.
  // Kept `osv-missing`: api.osv.dev/v1/vulns/<GHSA> answered 404 for all three on 2026-11-27 and a waiver
  // (which must name an advisory OSV delivers) would hide a High advisory from every client. Retire each
  // once OSV serves it; osv-staleness fails the entry the day it does.
  {
    name: "axios",
    ranges: [{ introduced: "0.31.0", fixed: "0.35.0" }],
    id: "GHSA-37m8-qm4g-gxcg",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Proxy bypass ignored for npm-style variables (GHSA-37m8-qm4g-gxcg, CVSS 4.0 8.3): axios 0.31.0 through 0.34.0 picks a proxy from `npm_config_http_proxy` but its bypass check reads only `no_proxy` and `NO_PROXY`, so an `npm_config_no_proxy` entry does not exempt loopback-equivalent names such as `localhost.` and the request is sent to the proxy.",
    fix: "Upgrade axios to >= 0.35.0. Until then configure the proxy and its bypass list with the ordinary `HTTP_PROXY` and `NO_PROXY` variables, which both axios's matching helper and the proxy dependency in use read, not the npm_config_ spelling; or, for a request that must go direct, set `proxy: false` with an agent known not to apply Node's native environment proxying.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-37m8-qm4g-gxcg",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-37m8-qm4g-gxcg",
  },
  {
    name: "axios",
    ranges: [{ introduced: "0.19.0", fixed: "0.35.0" }, { introduced: "1.0.0", fixed: "1.21.0" }],
    id: "GHSA-g987-ghpm-49w8",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "NO_PROXY entries do not match equivalent host forms (GHSA-g987-ghpm-49w8, CVSS 4.0 8.3): the Node HTTP adapter can route a request through an environment-configured proxy even though NO_PROXY lists the destination, when the destination is written as a Unicode IDN or an expanded IPv6 form. Affects axios 0.19.0 through 0.34.0 and 1.0.0 through 1.20.0.",
    fix: "Upgrade axios to >= 1.21.0 (or >= 0.35.0 on the 0.x line). Until then write IDN NO_PROXY entries as ASCII/Punycode and IPv6 entries in the URL parser's compressed form, and test the actual route; for a request that must go direct, use `proxy: false` with an agent that does not apply Node's native environment proxying.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-g987-ghpm-49w8",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-g987-ghpm-49w8",
  },
  {
    name: "axios",
    ranges: [{ introduced: "0.17.0", fixed: "0.35.0" }, { introduced: "1.0.0", fixed: "1.21.0" }],
    id: "GHSA-wwgw-vggh-5g74",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "`proxy: false` bypassed by Node's native proxy agent (GHSA-wwgw-vggh-5g74, CVSS 4.0 8.3): with Node's native proxy-agent support enabled (Node 22.21.0+ and 24.5.0+) the Node HTTP adapter can ignore `proxy: false`, so a proxy configured in the environment receives requests the application meant to send directly. Affects axios 0.17.0 through 0.34.0 and 1.0.0 through 1.20.0.",
    fix: "Upgrade axios to >= 1.21.0 (or >= 0.35.0 on the 0.x line). Until then do not enable Node's native proxy-agent support on a process that depends on `proxy: false`.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-wwgw-vggh-5g74",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-wwgw-vggh-5g74",
  },
  // GitLab #2387: five more axios advisories published by axios/axios on 2026-11-28, no CVE id yet (GHSA-6746-99mh-37fc
// was retired under GitLab #3418, once OSV carried it). Ranges are
  // each repository advisory's own `vulnerable_version_range`, verbatim (MEASURED 2026-11-29,
  // api.github.com/repos/axios/axios/security-advisories); all five rate high, CVSS 4.0 8.2. Kept `osv-missing`:
  // api.osv.dev/v1/vulns/<GHSA> answered 404 for all five on 2026-11-29. Each is exploitable only under the
  // conditions its summary states; the declared range is what Harvey can read, so the summary says what else
  // must hold. Retire each once OSV serves it; osv-staleness fails the entry the day it does.
  {
    name: "axios",
    ranges: [{ introduced: "0.25.0", fixed: "0.35.0" }, { introduced: "1.0.0", fixed: "1.21.0" }],
    id: "GHSA-96x6-9jq2-jqcp",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Credentials forwarded to attacker-controlled subdomains (GHSA-96x6-9jq2-jqcp, CVSS 4.0 8.2): the Node HTTP adapter delegates redirects to follow-redirects, which treats a subdomain as credential-safe, so a caller-supplied `Authorization` or `Cookie` header is sent on to a strict subdomain when a trusted host redirects there. Exploitable when the app follows redirects, supplies those headers by hand, and an attacker can induce a redirect to a subdomain they control or observe. Affects axios 0.25.0 through 0.34.0 and 1.0.0 through 1.20.0.",
    fix: "Upgrade axios to >= 1.21.0 (or >= 0.35.0 on the 0.x line). Until then do not send a hand-set `Authorization` or `Cookie` header on a request that follows redirects.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-96x6-9jq2-jqcp",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-96x6-9jq2-jqcp",
  },
  {
    name: "axios",
    ranges: [{ introduced: "0.28.0", fixed: "0.35.0" }, { introduced: "1.0.0", fixed: "1.21.0" }],
    id: "GHSA-2m9r-3c99-8x45",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Large FormData array indices cause denial of service during JSON conversion (GHSA-2m9r-3c99-8x45, CVSS 4.0 8.2): converting an iterable `FormData` or HTML form to JSON turns a field name such as `a[1000000]` into a sparse array of that length that is then serialized synchronously with `JSON.stringify()`, blocking the event loop and exhausting CPU and memory. Exploitable when an attacker influences a field name and the effective `Content-Type` contains `application/json`. Affects axios 0.28.0 through 0.34.0 and 1.0.0 through 1.20.0.",
    fix: "Upgrade axios to >= 1.21.0 (or >= 0.35.0 on the 0.x line). Until then reject untrusted FormData field names with large numeric path components.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-2m9r-3c99-8x45",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-2m9r-3c99-8x45",
  },
  {
    name: "axios",
    ranges: [{ introduced: "0.27.0", fixed: "0.35.0" }, { introduced: "1.0.0", fixed: "1.21.0" }],
    id: "GHSA-hxh7-q3v4-r388",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Multipart serializer exhausts memory for unbounded array-like objects (GHSA-hxh7-q3v4-r388, CVSS 4.0 8.2): a top-level object key ending in `[]` is treated as array-like and axios trusts its numeric `length`, so a small attacker-controlled object makes the default `toFormData` visitor allocate a huge array before the request is dispatched, which no timeout or response-size limit prevents. Exploitable when an application forwards attacker-influenced object structure into an axios serializer. Affects axios 0.27.0 through 0.34.0 and 1.0.0 through 1.20.0.",
    fix: "Upgrade axios to >= 1.21.0 (or >= 0.35.0 on the 0.x line). Until then validate the structure of any untrusted object before passing it to axios as request data.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-hxh7-q3v4-r388",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-hxh7-q3v4-r388",
  },
  {
    name: "axios",
    ranges: [{ introduced: "1.0.0", fixed: "1.21.0" }],
    id: "GHSA-r7r7-378m-mqq3",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Rate limiting can starve the event loop below 2 bytes per second (GHSA-r7r7-378m-mqq3, CVSS 4.0 8.2): with the Node HTTP adapter and a positive `maxRate` component below 2, a chunk of 101 bytes or more is rescheduled through `process.nextTick()` without being consumed, so a malicious server (downloads) or attacker-influenced upload data stops the process serving timers and requests until it is restarted. Affects axios 1.0.0 through 1.20.0.",
    fix: "Upgrade axios to >= 1.21.0. Until then give every nonzero `maxRate` component at least 2 bytes per second; 0 disables throttling and is not affected.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-r7r7-378m-mqq3",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-r7r7-378m-mqq3",
  },
  // GitLab #2646: eight High undici advisories published by nodejs/undici on 2026-12-04. Ranges are each repository
  // advisory's own `vulnerable_version_range`, verbatim (MEASURED 2026-12-07, api.github.com/repos/nodejs/undici/
  // security-advisories/<GHSA>); all eight rate high, CVSS 3.1 7.4 or 7.5. Kept `osv-missing`: api.osv.dev/v1/vulns/<GHSA>
  // answered no record for all eight on 2026-12-07, so a waiver (which must name an advisory OSV delivers) would hide a High
  // advisory from every client. Retire each once OSV serves it under the npm package; osv-staleness fails the entry the day
  // it does.
  {
    name: "undici",
    ranges: [{ introduced: "8.12.0", fixed: "8.14.1" }],
    id: "CVE-2026-138000",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Uncaught exception on tuple-array request headers (GHSA-4232-7jh5-4qqf, CVSS 3.1 7.5): when the `retry` interceptor is composed outside one that normalizes headers (`dns`, `cache` or `deduplicate`) and request headers are passed as an array of pairs, an origin that sends part of a resumable body and closes the connection makes `buildResumeHeaders` call `toLowerCase()` on a tuple, throwing a `TypeError` inside the retry timer that terminates the Node.js process. The 7.x line is not affected.",
    fix: "Upgrade undici to >= 8.14.1. Until then pass request headers as an object or a flat key/value array, not an array of pairs.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-4232-7jh5-4qqf",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-4232-7jh5-4qqf",
  },
  {
    name: "undici",
    ranges: [{ introduced: "6.14.0", fixed: "6.29.2" }, { introduced: "7.0.0", fixed: "7.30.4" }, { introduced: "8.0.0", fixed: "8.14.1" }],
    id: "CVE-2026-139849",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Improper certificate validation through `EnvHttpProxyAgent` (GHSA-5p8q-mfqp-v63m, CVSS 3.1 7.4): the agent applies the application's target TLS options (`ca`, `checkServerIdentity`, `servername`, client certificate, `rejectUnauthorized`) on only one of the direct and proxied routes, so `requestTls` is dropped on a direct request and `connect` on a tunnelled one, and a private CA or certificate pinning silently falls back to Node.js defaults. All releases since 6.14.0 are affected.",
    fix: "Upgrade undici to >= 6.29.2, >= 7.30.4 or >= 8.14.1. Until then pass the same target TLS options as both `requestTls` and `connect`, or use `Agent` (direct routes) or `ProxyAgent` (proxied routes) explicitly instead of `EnvHttpProxyAgent`.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-5p8q-mfqp-v63m",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-5p8q-mfqp-v63m",
  },
  {
    name: "undici",
    ranges: [{ introduced: "7.0.0", fixed: "7.30.4" }, { introduced: "8.0.0", fixed: "8.14.1" }],
    id: "CVE-2026-137980",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Unbounded cache memory from tiny response chunks (GHSA-8gc2-q8ww-ghwg, CVSS 3.1 7.5): `MemoryCacheStore` and `SqliteCacheStore` hold every delivered body chunk as a separate `Buffer`, so a cacheable response sent as a very large number of one-byte chunks exhausts process memory and a malicious or compromised origin can crash the client.",
    fix: "Upgrade undici to >= 7.30.4 or >= 8.14.1. Until then do not compose the `cache` interceptor with requests to untrusted origins.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-8gc2-q8ww-ghwg",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-8gc2-q8ww-ghwg",
  },
  {
    name: "undici",
    ranges: [{ introduced: "6.8.0", fixed: "6.29.2" }, { introduced: "7.0.0", fixed: "7.30.4" }, { introduced: "8.0.0", fixed: "8.14.1" }],
    id: "CVE-2026-141996",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "TLS certificate validation bypass on cross-origin redirects (GHSA-fgj4-8x8v-fqhm, CVSS 3.1 7.4): the redirect interceptor keeps the first request's TLS `servername`, so the redirect target's certificate is checked against the first host's name and a party holding a valid certificate for the first host can impersonate the target. Affects redirects followed with `interceptors.redirect()`; `fetch()` is not affected.",
    fix: "Upgrade undici to >= 6.29.2, >= 7.30.4 or >= 8.14.1. Until then compose the dns interceptor inside the redirect interceptor and do not pass a `servername` on requests that follow redirects.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-fgj4-8x8v-fqhm",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-fgj4-8x8v-fqhm",
  },
  {
    name: "undici",
    ranges: [{ introduced: "6.26.0", fixed: "6.29.2" }, { introduced: "7.26.0", fixed: "7.30.4" }, { introduced: "8.3.0", fixed: "8.4.1" }],
    id: "CVE-2026-141997",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Reachable assertion in the HTTP/1.1 response parser (GHSA-h5rf-4xrf-76mc, CVSS 3.1 7.5): a server that fills the 64 KiB body buffer while the application applies backpressure and then closes or resets the connection triggers an `AssertionError` in a socket event listener, an uncaught exception that terminates the Node.js process, through `request()` and the global `fetch()` alike.",
    fix: "Upgrade undici to >= 6.29.2, >= 7.30.4 or >= 8.4.1. There is no workaround.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-h5rf-4xrf-76mc",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-h5rf-4xrf-76mc",
  },
  {
    name: "undici",
    ranges: [{ introduced: "7.0.0", fixed: "7.30.4" }, { introduced: "8.0.0", fixed: "8.14.1" }],
    id: "CVE-2026-139829",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Uncaught exception in `stream()` on request-body errors (GHSA-mf4q-95qj-5v8f, CVSS 3.1 7.5): with a Node.js `Readable` request body over HTTP/2, a server that starts a response and destroys the session while the upload is pending reaches `StreamHandler.onResponseError` twice, which throws an uncaught `TypeError` and terminates the process; a request body that errors after the response has started does the same without an attacker.",
    fix: "Upgrade undici to >= 7.30.4 or >= 8.14.1. Until then use `request()` instead of `stream()` for streaming uploads to untrusted HTTP/2 servers, or send fully buffered bodies.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-mf4q-95qj-5v8f",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-mf4q-95qj-5v8f",
  },
  {
    name: "undici",
    ranges: [{ introduced: "7.30.1", fixed: "7.30.4" }, { introduced: "8.12.2", fixed: "8.14.1" }],
    id: "CVE-2026-133890",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Cache poisoning and cross-user disclosure through a protocol-relative redirect path (GHSA-v75p-g438-v7rr, CVSS 3.1 7.4): the CVE-2026-109829 and CVE-2026-116592 fixes record each redirect hop with `new URL(path, origin)`, which reads a path beginning with `//` as another origin, so a response from an attacker's origin can be cached under a trusted URL when a shared `MemoryCacheStore` or `SqliteCacheStore` and `compose(redirect(), cache())` are used and the trusted origin redirects to a URL the attacker controls.",
    fix: "Upgrade undici to >= 7.30.4 or >= 8.14.1. Until then use per-origin dispatchers and cache stores, or disable shared caching on redirect-capable requests.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-v75p-g438-v7rr",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-v75p-g438-v7rr",
  },
  {
    name: "undici",
    ranges: [{ introduced: "7.17.0", fixed: "7.30.4" }, { introduced: "8.0.0", fixed: "8.14.1" }],
    id: "CVE-2026-137987",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Unbounded HTTP/2 reconnection of held requests (GHSA-w33r-f3gw-3gch, CVSS 3.1 7.5): a malicious HTTP/2 origin can hold a request open without opening a stream (zero `SETTINGS_MAX_CONCURRENT_STREAMS`, or an extended CONNECT waiting for SETTINGS) and repeatedly close the connection, so undici reconnects and replays the request without charging the GOAWAY replay budget and client CPU stays pinned.",
    fix: "Upgrade undici to >= 7.30.4 or >= 8.14.1. Until then configure the dispatcher with `allowH2: false`.",
    source: "https://github.com/nodejs/undici/security/advisories/GHSA-w33r-f3gw-3gch",
    repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-w33r-f3gw-3gch",
  },
  // GitLab #2856: two ws advisories published by websockets/ws on 2026-12-09, no CVE id yet. Ranges are each
  // repository advisory's own `vulnerable_version_range`, verbatim (MEASURED 2026-12-12,
  // api.github.com/repos/websockets/ws/security-advisories): GHSA-rx28-c24h-x234 "< 5.2.9, >= 6.0.0 < 6.2.8,
  // >= 7.0.0 < 7.5.15, >= 8.0.0 < 8.23.2" and GHSA-w7p6-25gg-jppr ">= 5.0.0 < 5.2.9, >= 6.0.0 < 6.2.8,
  // >= 7.0.0 < 7.5.15, >= 8.0.0 < 8.23.2"; both patched 5.2.9, 6.2.8, 7.5.15 and 8.23.2; both high, CVSS 3.1 7.5
  // (network, no privileges, availability high). Kept `osv-missing`: neither was in OSV on 2026-12-12 and a
  // waiver (which must name an advisory OSV delivers) would hide two High advisories from every client.
  // Retire each once OSV serves it; osv-staleness fails the entry the day it does.
  {
    name: "ws",
    ranges: [{ introduced: "0", fixed: "5.2.9" }, { introduced: "6.0.0", fixed: "6.2.8" }, { introduced: "7.0.0", fixed: "7.5.15" }, { introduced: "8.0.0", fixed: "8.23.2" }],
    id: "GHSA-rx28-c24h-x234",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Memory exhaustion denial of service via retained backing buffers (GHSA-rx28-c24h-x234, CVSS 7.5): a peer sends an incomplete message in fragments, each a small view into a much larger backing buffer of which only a few bytes count toward `maxPayload`, so the receiver keeps every one of those buffers alive until the message completes or memory is exhausted. Affects ws below 5.2.9, 6.x below 6.2.8, 7.x below 7.5.15 and 8.x below 8.23.2.",
    fix: "Upgrade ws to >= 8.23.2 (or >= 7.5.15 on the 7.x line, >= 6.2.8 on 6.x, >= 5.2.9 on 5.x). Until then, only where the `maxFragments` option exists (ws 5.2.5, 6.2.4, 7.5.11 and 8.21.0 and later) set it to a limit, never to 0, which removes the limit; older versions ignore the option, so there is no interim mitigation and the upgrade is the fix.",
    source: "https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234",
    repoAdvisory: "https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234",
  },
  {
    name: "ws",
    ranges: [{ introduced: "5.0.0", fixed: "5.2.9" }, { introduced: "6.0.0", fixed: "6.2.8" }, { introduced: "7.0.0", fixed: "7.5.15" }, { introduced: "8.0.0", fixed: "8.23.2" }],
    id: "GHSA-w7p6-25gg-jppr",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Denial of service via an uncaught TypeError when parsing WebSocket frames (GHSA-w7p6-25gg-jppr, CVSS 7.5): a peer can crash the other peer's process by sending properly timed frames, for example a compressed text frame followed by one with invalid UTF-8, that trigger a bug resulting in an uncaught `TypeError`. Affects ws 5.x below 5.2.9 (from 5.0.0), 6.x below 6.2.8, 7.x below 7.5.15 and 8.x below 8.23.2.",
    fix: "Upgrade ws to >= 8.23.2 (or >= 7.5.15 on the 7.x line, >= 6.2.8 on 6.x, >= 5.2.9 on 5.x). Until then, outside ws 8.17.0 to 8.23.1, disable the `permessage-deflate` extension, which a server leaves off by default; on 8.17.0 to 8.23.1 disabling it does not prevent the crash, so there is no interim mitigation and the upgrade is the fix.",
    source: "https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr",
    repoAdvisory: "https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr",
  },
  // GitLab #3255: seven High advisories published by the vendors on 2026-12-15 (next) and 2026-12-18 (ws) that OSV
  // did not carry. Ranges are each repository advisory's own `vulnerable_version_range` and patched versions,
  // transcribed (MEASURED 2026-12-20, api.github.com/repos/{vercel/next.js,websockets/ws}/security-advisories). The
  // next advisories state an inclusive upper bound (`<= 15.5.29`, `<= 16.5.1`), kept as `lastAffected` beside the
  // patched version (15.5.30 was never published, MEASURED 2026-12-20, `npm view next versions`). Kept `osv-missing`: a waiver must name an advisory OSV delivers, and these were not in OSV
  // on 2026-12-20. Retire each once OSV serves it; osv-staleness fails the entry the day it does.
  {
    name: "next",
    ranges: [{ introduced: "13.0.0", lastAffected: "15.5.29", fixed: "15.5.31" }, { introduced: "16.0.0", lastAffected: "16.5.1", fixed: "16.5.2" }],
    id: "CVE-2026-154798",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Platform credential disclosure via Server Action redirect chains in the App Router (GHSA-4f2j-f7g9-g3gf): a Vercel-hosted application whose Server Action redirects to a route of the same application, which in turn redirects to an attacker-controlled origin, can send platform credential headers (cache credentials and an OpenID Connect token) to that origin, enabling credential theft, cache poisoning and blind server-side request forgery. Applications without such a redirect chain are not affected. Affects next 13.0.0 to 15.5.29 and 16.0.0 to 16.5.1.",
    fix: "Upgrade next to >= 15.5.31 on the 15.x line or >= 16.5.2 on 16.x. There is no workaround.",
    source: "https://github.com/vercel/next.js/security/advisories/GHSA-4f2j-f7g9-g3gf",
    repoAdvisory: "https://github.com/vercel/next.js/security/advisories/GHSA-4f2j-f7g9-g3gf",
  },
  {
    name: "next",
    ranges: [{ introduced: "15.5.0", lastAffected: "15.5.29", fixed: "15.5.31" }, { introduced: "16.0.0", lastAffected: "16.5.1", fixed: "16.5.2" }],
    id: "CVE-2026-154799",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Denial of service in self-hosted image optimization (GHSA-7v27-pfr2-q832): when `images.remotePatterns` allows a host the attacker controls, a single unauthenticated request to `/_next/image` for a PNG with a dimension above 65,535 pixels exhausts the server's memory and kills the process until it is restarted. Affects next 15.5.0 to 15.5.29 and 16.0.0 to 16.5.1.",
    fix: "Upgrade next to >= 15.5.31 on the 15.x line or >= 16.5.2 on 16.x. There is no workaround; the vendor lists none.",
    source: "https://github.com/vercel/next.js/security/advisories/GHSA-7v27-pfr2-q832",
    repoAdvisory: "https://github.com/vercel/next.js/security/advisories/GHSA-7v27-pfr2-q832",
  },
  {
    name: "next",
    ranges: [{ introduced: "15.5.0", lastAffected: "15.5.29", fixed: "15.5.31" }, { introduced: "16.0.0", lastAffected: "16.5.1", fixed: "16.5.2" }],
    id: "CVE-2026-154800",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Denial of service in image optimization through a crafted TIFF image (GHSA-8887-pcm3-cj28): an unauthenticated attacker can terminate a self-hosted server with one small request to `/_next/image` when the application serves attacker-controlled bytes from a same-origin route such as an avatar or upload endpoint; the operating system's out-of-memory killer ends the process. Affects next 15.5.0 to 15.5.29 and 16.0.0 to 16.5.1.",
    fix: "Upgrade next to >= 15.5.31 on the 15.x line or >= 16.5.2 on 16.x. There is no workaround; the vendor lists none.",
    source: "https://github.com/vercel/next.js/security/advisories/GHSA-8887-pcm3-cj28",
    repoAdvisory: "https://github.com/vercel/next.js/security/advisories/GHSA-8887-pcm3-cj28",
  },
  {
    name: "next",
    ranges: [{ introduced: "15.5.0", lastAffected: "15.5.29", fixed: "15.5.31" }, { introduced: "16.0.0", lastAffected: "16.5.1", fixed: "16.5.2" }],
    id: "CVE-2026-154801",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Unauthenticated denial of service in automatic HEAD handling of streaming Route Handlers (GHSA-88fg-wmqf-r2vf): for an App Router Route Handler that exports GET but not HEAD and streams a response (such as Server-Sent Events) from a producer that keeps generating data, unauthenticated HEAD requests make the server process accumulate memory until it is terminated. Route Handlers that export their own HEAD handler are not affected. Affects next 15.5.0 to 15.5.29 and 16.0.0 to 16.5.1.",
    fix: "Upgrade next to >= 15.5.31 on the 15.x line or >= 16.5.2 on 16.x. Until then export a `HEAD` handler that returns a response without a body from every streaming Route Handler.",
    source: "https://github.com/vercel/next.js/security/advisories/GHSA-88fg-wmqf-r2vf",
    repoAdvisory: "https://github.com/vercel/next.js/security/advisories/GHSA-88fg-wmqf-r2vf",
  },
  {
    name: "next",
    ranges: [{ introduced: "15.0.0", lastAffected: "15.5.29", fixed: "15.5.31" }, { introduced: "16.0.0", lastAffected: "16.5.1", fixed: "16.5.2" }],
    id: "CVE-2026-154808",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Unsafe `distDir` exposes private build artifacts and the Server Action encryption key (GHSA-rq6j-fh97-5944): a self-hosted application whose custom build output directory overlaps a publicly served static root such as `public/` serves its build artifacts without authentication, so an unauthenticated attacker can decrypt captured bound Server Action values and recover secrets closed over by inline Server Actions (recovering them also needs the encrypted bound-action value). The default `.next` directory is not affected. Affects next 15.0.0 to 15.5.29 and 16.0.0 to 16.5.1.",
    fix: "Upgrade next to >= 15.5.31 on the 15.x line or >= 16.5.2 on 16.x. Until then do not set `distDir` to a location inside `public/` or inside any other statically served directory.",
    source: "https://github.com/vercel/next.js/security/advisories/GHSA-rq6j-fh97-5944",
    repoAdvisory: "https://github.com/vercel/next.js/security/advisories/GHSA-rq6j-fh97-5944",
  },
  {
    name: "ws",
    ranges: [{ introduced: "2.0.0", fixed: "5.2.10" }, { introduced: "6.0.0", fixed: "6.2.9" }, { introduced: "7.0.0", fixed: "7.5.16" }, { introduced: "8.0.0", fixed: "8.23.4" }],
    id: "GHSA-25qv-j4h4-x525",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Denial of service by blocking the event loop when parsing WebSocket frames (GHSA-25qv-j4h4-x525, CVSS 3.1 7.5): a peer that delivers a large number of tiny buffered chunks, which TLS makes easy because each record surfaces as its own chunk, drives quadratic work in the receiver and blocks its event loop for seconds to tens of seconds; it can also be triggered over plain TCP, where it is impractical. Affects ws 2.0.0 up to 5.2.10 (exclusive), 6.x below 6.2.9, 7.x below 7.5.16 and 8.x below 8.23.4.",
    fix: "Upgrade ws to >= 8.23.4 (or >= 7.5.16 on the 7.x line, >= 6.2.9 on 6.x, >= 5.2.10 on 5.x). Until then, only where the `maxBufferedChunks` option exists (ws 5.2.5, 6.2.4, 7.5.11 and 8.21.0 and later, checked in each release's lib/receiver.js) lower it; older versions ignore the option, so there is no interim mitigation and the upgrade is the fix.",
    source: "https://github.com/websockets/ws/security/advisories/GHSA-25qv-j4h4-x525",
    repoAdvisory: "https://github.com/websockets/ws/security/advisories/GHSA-25qv-j4h4-x525",
  },
  {
    name: "ws",
    ranges: [{ introduced: "2.0.0", fixed: "5.2.10" }, { introduced: "6.0.0", fixed: "6.2.9" }, { introduced: "7.0.0", fixed: "7.5.16" }, { introduced: "8.0.0", fixed: "8.23.4" }],
    id: "GHSA-8862-65x6-997w",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Denial of service through decompression that continues after the payload limit is exceeded (GHSA-8862-65x6-997w, CVSS 3.1 7.5): with `permessage-deflate` enabled, a peer sends compact frames (under 5% of the maximum message size in wire bytes) whose zlib inflation keeps running after `maxPayload` is exceeded, costing gigabytes of work per frame, holding shared concurrency slots and starving other connections and the process. Affects ws 2.0.0 up to 5.2.10 (exclusive), 6.x below 6.2.9, 7.x below 7.5.16 and 8.x below 8.23.4.",
    fix: "Upgrade ws to >= 8.23.4 (or >= 7.5.16 on the 7.x line, >= 6.2.9 on 6.x, >= 5.2.10 on 5.x). Until then disable the `permessage-deflate` extension, which a server leaves off by default.",
    source: "https://github.com/websockets/ws/security/advisories/GHSA-8862-65x6-997w",
    repoAdvisory: "https://github.com/websockets/ws/security/advisories/GHSA-8862-65x6-997w",
  },
  // GitLab #3261: one High axios advisory published by axios/axios on 2026-12-21 that OSV did not carry (api.osv.dev
  // answered 404 for GHSA-vwp8-gcp6-rrjw on 2026-12-21). Ranges are the repository advisory's own
  // `vulnerable_version_range` and patched versions (MEASURED 2026-12-21, api.github.com/repos/axios/axios/
  // security-advisories/GHSA-vwp8-gcp6-rrjw); the inclusive upper bounds (`<= 0.34.0`, `<= 1.21.0`) are kept as
  // `lastAffected` beside the patched version; a release between the two (axios 0.35.0 and 1.21.1, MEASURED 2026-12-21, `npm view axios versions` and a diff of the tarballs: the plain `process.env` reader goes only in 0.36.0 and 1.22.0) is unpatched and matches. Retire it once OSV serves it; osv-staleness fails the entry that day.
  {
    name: "axios",
    ranges: [{ introduced: "0.14.0", lastAffected: "0.34.0", fixed: "0.36.0" }, { introduced: "1.0.0", lastAffected: "1.21.0", fixed: "1.22.0" }],
    id: "CVE-2026-144328",
    severity: "High",
    tier: "high",
    kept: "osv-missing",
    summary: "Proxy environment variables read from a polluted Object.prototype (GHSA-vwp8-gcp6-rrjw): the Node HTTP adapter falls back to `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and `NO_PROXY`) read with plain lookups on `process.env`, so a value planted on `Object.prototype` by a separate prototype-pollution bug in the same process is taken as a real proxy setting and the application's outbound requests, with their `Authorization` and `Cookie` headers and bodies, go to the attacker's proxy. Exploitable only when another bug can already pollute `Object.prototype` and the request sets no `proxy` option; browser and fetch adapters are not affected. The vendor lists axios 0.14.0 through 0.34.0 and 1.0.0 through 1.21.0; the releases published between that bound and the fix, 0.35.0 and 1.21.1, carry the same code and are affected too. The fix first ships in 0.36.0 and 1.22.0.",
    fix: "Upgrade axios to >= 1.22.0 (or >= 0.36.0 on the 0.x line). Until then set `proxy: false` (for example `axios.defaults.proxy = false`) on requests that need no environment proxy, or define every proxy variable spelling (`HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY`, `all_proxy`, `NO_PROXY`, `no_proxy`) as an own value of `process.env` at startup, and fix the prototype-pollution bug.",
    source: "https://github.com/axios/axios/security/advisories/GHSA-vwp8-gcp6-rrjw",
    repoAdvisory: "https://github.com/axios/axios/security/advisories/GHSA-vwp8-gcp6-rrjw",
  },
  // GitLab #1553 retired the five High undici advisories GitLab #1503 added here as `osv-missing`
  // (CVE-2026-109383, -109829, -109855, -87018, -109869; fixed in 6.29.1, 7.30.1 and 8.12.2). OSV
  // ingested every one on 2026-10-23/27 with the same SEMVER ranges and a HIGH rating (MEASURED
  // 2026-10-30 at api.osv.dev/v1/vulns/<GHSA>), so the recorded reason was false and the live OSV pass
  // now delivers them, at high tier on a lockfile-resolved or exactly pinned version. Their free-report
  // promise moved to `osv-delivered-free-tier` waivers in src/scan/advisory-waivers.ts.
];

for (const cve of CURATED_DEP_CVES) assertDisclosedDivergence(cve);

// Both source shapes end in the advisory id: osv.dev/vulnerability/<GHSA> and a repository
// advisory's .../security/advisories/<GHSA>.
const ghsaOf = (cve: CuratedDepCve): string => /^GHSA-/.test(cve.id) ? cve.id : /(GHSA-[\w-]+)$/.exec(cve.source)?.[1] ?? cve.id;

// Every hardcoded advisory claim in this file, as data an automated check can re-verify against
// its primary record (#247): one claim per affected range, so a multi-range advisory has each line
// checked independently (#271, #292). The curated tables above stay the source of truth for
// scanning; this list restates them so src/cli/osv-staleness.ts can assert each advisory still
// exists, still names every bound we hardcode (#1506), and still justifies the entry's kept reason
// (#1503). #212 is why: the fabricated "14.2 fixed in 14.2.35" row asserted a fix version the
// advisory had never listed, and #1506 is why the other bounds count too.
export interface CuratedClaim extends CuratedAffectedRange {
  id?: string; // the curated finding's id, before its DEP- prefix
  advisory: string; // OSV id to query (GHSA preferred — the record CVE ids alias to)
  pkg: string;
  note: string;
  kept: CuratedKeptReason;
  osvSeverity?: Severity; // the rating a severity-divergence entry diverges from
  // GitHub repository advisory URL the claim was transcribed from when OSV did not yet carry the
  // advisory (#1499). osv-staleness falls back to it ONLY on an OSV 404.
  repoAdvisory?: string;
}

export const CURATED_CLAIMS: CuratedClaim[] = CURATED_DEP_CVES.flatMap((c) =>
  c.ranges.map((r) => ({
    ...r,
    id: c.id,
    advisory: ghsaOf(c),
    pkg: c.name,
    note: `${c.id} — ${c.name} (${describeCuratedRange(r)})`,
    kept: c.kept,
    ...(c.osvSeverity ? { osvSeverity: c.osvSeverity } : {}),
    ...(c.repoAdvisory ? { repoAdvisory: c.repoAdvisory } : {}),
  })),
);

// Every advisory id a curated finding is known by: its finding-id suffix plus the GHSA record OSV
// keys it under. OSV does not always alias the CVE (MEASURED 2026-10-22: GHSA-2464-fhr4-w9xw carries
// no CVE-2026-96889 alias), so matching on the finding id alone let an OSV row duplicate the curated
// row it should have been represented by.
const CURATED_FINDING_ADVISORIES: ReadonlyMap<string, ReadonlySet<string>> = new Map(
  CURATED_DEP_CVES.map((c) => [`DEP-${c.id}`, new Set([c.id, ghsaOf(c)])] as const),
);

export function curatedAdvisoryIds(findingId: string): ReadonlySet<string> {
  const base = stripTrailingComment(findingId, "#");
  return CURATED_FINDING_ADVISORIES.get(base) ?? new Set([base.replace(/^DEP-/, "")]);
}

// #1471 — same provenance discipline as checkNextVersionCVEs: a lockfile-resolved version wins
// over the declared specifier (the caller used to prefer the DECLARED range, so a manifest
// declaring ^1.7.2 against a lockfile resolving a patched 1.8.2 drew a High "vulnerable" row for a
// version nothing installs), and a range floor with no lockfile drops to review tier.
export function checkKnownDependencyCVEs(deps: Record<string, string>, manifestPath = "package.json", resolved?: ResolvedTree, unrecorded?: UnrecordedDeclaration): Finding[] {
  const findings: Finding[] = [];
  for (const cve of CURATED_DEP_CVES) {
    // GitLab #2664: a lockfile may record one package at several versions, and the first found is
    // not necessarily the vulnerable one. Judge every installed version; the declared or pinned
    // claim is only the fallback for a name the tree does not list.
    const { claims, installed } = versionClaims(deps[cve.name], resolved, cve.name, unrecorded);
    for (const claim of claims) {
      const version = claim.version;
      // A lockfile can record a git, file or URL source in the version slot (package-lock v1), or Yarn
      // Berry's 0.0.0-use.local for a local package; that is not a registry release, and read as 0.0.0 it
      // would match every "introduced 0" range. curatedSourceDisclosure names each such copy instead.
      if (claim.provenance.kind === "resolved" && !isComparableVersion(version)) continue;
      // The ranges are disjoint, so at most one matches — the matching one names the fix to cite.
      const hit = cve.ranges.find((r) => curatedRangeContains(r, version));
      if (!hit) continue;
      // #255: a curated severity that diverges from the advisory's own rating must say so in the
      // finding text, never silently — assertDisclosedDivergence (run over CURATED_DEP_CVES above)
      // already guarantees divergenceReason is set whenever osvSeverity differs from severity.
      const disclosure = cve.osvSeverity !== undefined ? ` Harvey rates this ${cve.severity}; OSV rates ${cve.osvSeverity} because ${cve.divergenceReason}.` : "";
      const row = mechanicalFinding({
          // Each installed version draws its own row, so when the package is listed more than once the
          // id names the version the way an OSV row does (`name@version`); a single version keeps its id.
          id: `DEP-${cve.id}${rootIdSuffix(manifestPath)}${installed > 1 ? `#${cve.name}@${version}` : ""}${unrecorded?.idSuffix ?? ""}`,
          title: titleFor(claim, cve.name, cve.id),
          severity: cve.severity,
          category: "Dependency CVE",
          taxonomy: "Known-vulnerable dependency",
          location: `${manifestPath} (${cve.name})`,
          dependency: cve.name,
          fixedBoundaries: cve.ranges.map((range) => ({ package: cve.name, version: range.fixed })),
          evidence: evidenceFor(claim, cve.name, `falls in the ${cve.id} affected range (${describeCuratedHit(hit, version)}), per ${cve.source}.${disclosure}`),
          impact: cve.summary,
          fix: `${cve.fix}${claim.provenance.kind === "declared" ? UNRECORDED_FIX : unresolved(claim) ? UNRESOLVED_FIX : ""}`,
          precisionTier: tierFor(claim, cve.tier),
        });
      if (claim.provenance.kind === "resolved") CURATED_ROW_VERSIONS.set(row, version);
      findings.push(row);
    }
  }
  return findings;
}

// The installed version each resolved curated row was drawn for, stored when the row is emitted (the
// way the registry stores each row's tree) rather than parsed back out of the id, which a version
// containing `#` would defeat (GitLab #2664). A row with no entry was not drawn from a lockfile.
const CURATED_ROW_VERSIONS = new WeakMap<Finding, string>();

export function curatedRowVersion(finding: Finding): string | undefined {
  return CURATED_ROW_VERSIONS.get(finding);
}

// GitLab #2672: an installed copy the lockfile records without a comparable version (a git, file or URL
// source, no version, a local link) draws no curated row, so each one is disclosed as not assessed.
// Both disclosures share DEP-OSV-00's family (the taxonomy ending "— coverage not assessed"): one row
// per check, naming every such copy with its lockfile, source and reason, and no `dependency`, because
// it is a statement about coverage and not an advisory against a package.
const CURATED_PACKAGES: ReadonlySet<string> = new Set(CURATED_DEP_CVES.map((cve) => cve.name));

type DeclaringSections = Partial<Record<(typeof NEXT_SECTIONS)[number], Readonly<Record<string, string>>>>;

/**
 * GitLab #3259: one manifest's declarations of curated packages, peers included as the end-of-life check includes them.
 * Each manifest is its own claim set: merged into one map, the last manifest won for every name.
 */
export function curatedDeclarations(manifest: DeclaringSections): Record<string, string> {
  const merged = { ...manifest.peerDependencies, ...manifest.dependencies, ...manifest.devDependencies, ...manifest.optionalDependencies };
  return Object.fromEntries(Object.entries(merged).filter(([name, specifier]) => CURATED_PACKAGES.has(name) && typeof specifier === "string"));
}

/** Whether an installed `version` is one the exact, caret or tilde `specifier` admits. */
function admits(specifier: string, version: string): boolean {
  const floor = declaredFloor(specifier);
  if (floor === undefined || !isComparableVersion(version)) return false;
  if (EXACT_VERSION.test(specifier.trim())) return cmp(version, floor) === 0;
  const [major, minor] = parseVersion(floor);
  const [vMajor, vMinor] = parseVersion(version);
  return vMajor === major && (specifier.trim().startsWith("~") || major === 0 ? vMinor === minor : true) && gte(version, floor);
}

/** The per-importer records of the lockfile at `lockfile`, a path from `dir`. */
export function readLockfileImporters(dir: string, lockfile: string): LockfileImporters {
  let text: string | undefined;
  try {
    text = readFileInside(dir, join(dir, lockfile));
  } catch {
    text = undefined;
  }
  return lockfileImporters(lockfile, text);
}

interface UnjudgedDeclaration {
  manifest: string;
  lockfile: string;
  name: string;
  specifier: string;
  why: string;
  /** The change that makes the lockfile answer this declaration, which differs by why it does not. */
  remedy: string;
}

/**
 * GitLab #3268: one manifest's curated declarations, sorted by what the lockfile covering it records for that
 * manifest (no record asked for a peer-only one). `judge` is judged as before (against the lockfile's copies, or as declared where it records none),
 * `declared` is judged as written because the lockfile records no install of it for this manifest, and `unjudged`
 * is neither, so it is named. A name the lockfile records for this manifest is left to the copies' own rows.
 */
export function sortByImporter(declarations: Readonly<Record<string, string>>, resolved: ResolvedTree | undefined, manifest: string, recordOf: (name: string) => ImporterRecord | undefined, copiesDrawnHere = false): { judge: Record<string, string>; declared: Record<string, string>; unjudged: UnjudgedDeclaration[] } {
  const verdicts = Object.entries(declarations).map((entry) => {
    const [name, specifier] = entry;
    const copies = resolved?.candidates.get(name);
    // A peer installs nothing of its own, so no lockfile record is asked for: it is judged as it was before.
    const record = resolved ? recordOf(name) : undefined;
    const comparable = declaredFloor(specifier) !== undefined;
    const unjudged = (why: string, remedy: string) => ({ entry, into: "unjudged", why, remedy });
    const sorted = (into: string) => ({ entry, into, why: "", remedy: "" });
    // Where this manifest already draws the copies' own rows and one of them answers the declaration, a second row would repeat it.
    const answered = copies?.some((copy) => admits(specifier, copy)) === true;
    if (record?.state === "unrecorded" && !(copiesDrawnHere && answered)) return comparable ? sorted("declared") : unjudged("does not record this declaration for this manifest", "update the lockfile so it records the declaration");
    if (copies === undefined) return sorted("judge");
    if (record?.state === "uncertain" && record.unlisted) return unjudged("does not record this declaration for this manifest, and whether an override accounts for that was not established", "update the lockfile so it records the declaration, or remove the declaration if an override removes the package");
    if (record?.state === "uncertain") return unjudged("records a different specifier for it, and whether an override accounts for that was not established", "change the declaration to the specifier the lockfile records for this manifest");
    if (record?.state === "unknown" && comparable && !answered) return unjudged("holds no record of that declaration that Harvey reads, and no version it records falls in the declared range", "align the declaration with the resolution or override that replaces it, or update the lockfile so it records the declaration");
    return sorted("covered");
  });
  const those = (into: string): [string, string][] => verdicts.filter((item) => item.into === into).map((item) => item.entry);
  return {
    judge: Object.fromEntries(those("judge")),
    declared: Object.fromEntries(those("declared")),
    unjudged: verdicts.filter((item) => item.into === "unjudged").map(({ entry: [name, specifier], why, remedy }) => ({ manifest, lockfile: resolved!.source, name, specifier, why, remedy })),
  };
}

/** The curated declarations no row could be drawn for, named with the reason (GitLab #3268). */
export function curatedDeclarationDisclosure(unjudged: readonly UnjudgedDeclaration[]): Finding[] {
  if (unjudged.length === 0) return [];
  const items = unjudged.map((gap) => `${gap.manifest} declares ${gap.name} as "${declaredSpecForReport(gap.specifier)}", and ${gap.lockfile} ${gap.why} (to settle it, ${gap.remedy})`);
  const many = items.length === 1 ? "" : "s";
  const fix = "Apply the change stated beside each named declaration.";
  return [{
    id: "DEP-CURATED-01",
    title: `curated dependency-advisory check did not assess ${items.length} declaration${many}: the installed version could not be determined`,
    severity: "Info",
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — coverage not assessed",
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Not assessed: the curated dependency-advisory check could not tell which version ${items.length} declaration${many} install${items.length === 1 ? "s" : ""}. ${items.join("; ")}. MEASURED by reading each named package.json and its lockfile when this scan ran. Falsifier: apply the change stated beside each named declaration and re-run this scan; this row disappears when the lockfile answers every named declaration.`,
    impact: "A declaration listed here was not compared with any curated advisory as written, so the absence of an advisory row for it is not a finding that it is unaffected.",
    fix,
    value: 1,
    ease: 3,
    safety: 5,
  }];
}

/**
 * The copies of a curated package, and of next, that these lockfiles record without a comparable version, and
 * the lockfiles that were read to find them. `readText` is the scan context's `readAdmittedText`: it answers
 * nothing for a path the context did not admit and for a link out of the target or a FIFO, which M1-ALIAS-00
 * names, so such a lockfile is neither read nor counted as read.
 */
export function readCuratedSourceGaps(readText: (path: string) => string | undefined, lockfiles: readonly string[]): { gaps: CuratedSourceGap[]; read: string[] } {
  const names = new Set([...CURATED_PACKAGES, "next"]);
  const gaps: CuratedSourceGap[] = [];
  const read: string[] = [];
  for (const lockfile of new Set(lockfiles)) {
    const text = readText(lockfile);
    if (text === undefined) continue;
    gaps.push(...curatedSourceGaps(lockfile, text, names));
    read.push(lockfile);
  }
  return { gaps, read };
}

function sourceDisclosure(args: { id: string; check: string; scope: string; gaps: readonly CuratedSourceGap[]; falsifier: string; impact: string; fix: string }): Finding[] {
  if (args.gaps.length === 0) return [];
  const packages = [...new Set(args.gaps.map((gap) => gap.name))].sort();
  const lockfiles = [...new Set(args.gaps.map((gap) => gap.lockfile))].sort();
  const copies = args.gaps.map((gap) => `${gap.name} in ${gap.lockfile}, installed from ${gap.source}: ${gap.why}`);
  const reason = `Not assessed: the ${args.check} judges each installed version of ${args.scope}, and the lockfile records no comparable version for ${copies.length} cop${copies.length === 1 ? "y" : "ies"}. ${copies.join("; ")}.`;
  return [{
    id: args.id,
    title: `${args.check} did not assess ${copies.length} installed cop${copies.length === 1 ? "y" : "ies"} of ${packages.join(", ")}: the lockfile records no comparable version`,
    severity: "Info",
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — coverage not assessed",
    // Emitted only for installed copies the lockfile gives no comparable version, a population not assessed (GitLab#3043).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `${reason} MEASURED by reading ${lockfiles.join(", ")} when this scan ran. Falsifier: ${args.falsifier}`,
    impact: args.impact,
    fix: args.fix,
    value: 1,
    ease: 3,
    safety: 5,
  }];
}

export function curatedSourceDisclosure(gaps: readonly CuratedSourceGap[]): Finding[] {
  return sourceDisclosure({
    id: "DEP-CURATED-00",
    check: "curated dependency-advisory check",
    scope: [...CURATED_PACKAGES].sort().join(", "),
    gaps: gaps.filter((gap) => CURATED_PACKAGES.has(gap.name)),
    falsifier: "install each named package from the npm registry, so the lockfile records a release version for it, and re-run this scan; this row disappears when every copy of a curated package in the lockfile has a comparable version.",
    impact: "A copy installed from a git, file or URL source can be any build of the package, so it was not compared with any curated advisory; the absence of a curated advisory row for it is not a finding that it is unaffected.",
    fix: "Install a registry release of each named package so the lockfile records its version, or review the named source by hand against the advisories published for the package.",
  });
}

export function nextEolSourceDisclosure(gaps: readonly CuratedSourceGap[]): Finding[] {
  return sourceDisclosure({
    id: "DEP-NEXT-EOL-00",
    check: "Next.js end-of-life check",
    scope: "next",
    gaps: gaps.filter((gap) => gap.name === "next"),
    falsifier: "install next from the npm registry, so the lockfile records a release version for it, and re-run this scan; this row disappears when every copy of next in the lockfile has a comparable version.",
    impact: `The end-of-life check compares each installed next major with the ${EOL_BELOW_MAJOR}.x line still receiving security patches; a copy whose version is unknown was not compared, so the absence of an end-of-life row for it is not a finding that it is supported.`,
    fix: `Install a registry release of next so the lockfile records its version, or confirm by hand that the named source is on major ${EOL_BELOW_MAJOR} or later.`,
  });
}

/**
 * GitLab #2689: a workspace member (or a library root) that declares next in a section the root's own check does not read.
 * GitLab #2771: also a nested lockfile-less manifest, whose `section` is not known (the manifest read merges its sections)
 * and which `unlocked` marks: no lockfile applies to it, so the scanned root's copies are not attributed to it.
 */
export interface WorkspaceNextDeclaration {
  manifest: string;
  specifier: string;
  section?: "dependencies" | "devDependencies" | "optionalDependencies" | "peerDependencies";
  unlocked?: true;
  /** GitLab #3268: what the lockfile covering this manifest records for this declaration. */
  importer?: ImporterRecord;
  /** The lockfile covering this manifest, where it is not the one the call was given (a nested lockfile root). */
  lock?: { tree: ResolvedTree; rootJudgedCopies: boolean };
  idSuffix?: string;
}

const NEXT_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;

export function workspaceNextDeclarations(manifests: readonly { label: string; dependencies?: Record<string, string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; peerDependencies?: Record<string, string> }[]): WorkspaceNextDeclaration[] {
  // The scanned root's next in dependencies or devDependencies is judged by the root's own row; one only in
  // optionalDependencies or peerDependencies (a library root) is not, so it is a declaration here.
  const rootJudged = (manifest: { label: string; dependencies?: Record<string, string>; devDependencies?: Record<string, string> }): boolean => manifest.label === "package.json" && (manifest.dependencies?.next ?? manifest.devDependencies?.next) !== undefined;
  return manifests.filter((manifest) => !rootJudged(manifest)).flatMap((manifest) => {
    const section = NEXT_SECTIONS.find((name) => typeof manifest[name]?.next === "string");
    return section ? [{ manifest: manifest.label, specifier: manifest[section]!.next!, section }] : [];
  });
}

// The lockfile copies of next a member's own specifier can resolve to. A caret, tilde or exact specifier
// stays inside one major, so a copy of that major is the member's; any other shape (a tag, `*`, a range
// across majors, a git URL, `workspace:`) names no major, so only a lockfile recording a single copy
// attributes one to it.
function memberCopies(specifier: string, copies: readonly string[]): string[] {
  const floor = declaredFloor(specifier);
  if (floor === undefined) return copies.length === 1 ? [...copies] : [];
  return copies.filter((copy) => parseVersion(copy)[0] === parseVersion(floor)[0]);
}

/**
 * GitLab #2689: the end-of-life check for next declared by a workspace member rather than the scanned root.
 * A row is located at the member's manifest; a member whose version no row can be drawn for (its specifier
 * names no version, and the lockfile has no copy attributable to it) is named in one disclosure row instead,
 * never dropped. `rootJudgedCopies` is true when the root's own declaration already judged every lockfile copy.
 */
export function checkWorkspaceNextEol(members: readonly WorkspaceNextDeclaration[], resolved: ResolvedTree | undefined, rootJudgedCopies: boolean): Finding[] {
  const findings: Finding[] = [];
  const unassessed: string[] = [];
  const unsettled: string[] = [];
  const stale: string[] = [];
  const read = new Set<string>();
  // Per lockfile: the copies some manifest's declaration accounts for.
  const locks = new Map<string, { tree: ResolvedTree; rootJudged: boolean; claimed: Set<string> }>();
  for (const member of members) {
    const tree = member.unlocked ? undefined : member.lock?.tree ?? resolved;
    const rootJudged = member.lock?.rootJudgedCopies ?? rootJudgedCopies;
    const copies = tree?.candidates.get("next") ?? [];
    const lock = tree ? locks.get(tree.source) ?? { tree, rootJudged, claimed: new Set<string>() } : undefined;
    if (lock) locks.set(tree!.source, lock);
    if (tree) read.add(tree.source);
    const floor = declaredFloor(member.specifier);
    const major = floor === undefined ? undefined : parseVersion(floor)[0];
    const endOfLife = major !== undefined && major > 0 && major < EOL_BELOW_MAJOR;
    const declares = `${member.manifest} declares next${member.section ? ` in ${member.section}` : ""} as "${declaredSpecForReport(member.specifier)}"`;
    const records = (): string => copies.map((copy) => isComparableVersion(copy) ? copy : "(a source that is not a release version)").join(", ");
    const noneOfMajor = (): string => copies.some((copy) => isComparableVersion(copy) && parseVersion(copy)[0] === major) ? "" : ` and no ${major}.x`;

    // `idSuffix` marks a lockfile root's own declaration, whose manifest already draws the copies' rows.
    if (tree && member.importer?.state === "unrecorded" && member.idSuffix && copies.some((copy) => admits(member.specifier, copy))) continue;

    if (tree && member.importer?.state === "unrecorded") {
      if (floor === undefined) {
        unassessed.push(`${declares}, which names no version, and ${tree.source} does not record this declaration for this manifest`);
      } else if (endOfLife) {
        findings.push(...checkNextVersionCVEs(member.specifier, member.manifest, undefined, { manifest: member.manifest, lockfile: tree.source, ...(member.idSuffix ? { idSuffix: member.idSuffix } : {}) }).map((row) => ({
          ...row,
          title: `${member.manifest} declares next@${declaredSpecForReport(member.specifier)}, on an end-of-life major version line`,
          evidence: `${member.manifest} declares next@${declaredSpecForReport(member.specifier)}, on major ${major}, below the ${EOL_BELOW_MAJOR}.x line still receiving security patches. ${tree.source} does not record this declaration for this manifest${copies.length > 0 ? `; it records next ${records()}${noneOfMajor()}` : ""}, so this is the declared version and not a measured installed one.`,
        })));
      }
      continue;
    }

    // The importer's own resolution settles which copy is its, whatever major its declaration names.
    // The copy is taken from the tree's own list, so nothing is printed that the tree does not already hold.
    const own = member.importer?.state === "recorded" ? member.importer.copy : undefined;
    if (own !== undefined && isComparableVersion(own)) {
      lock!.claimed.add(own);
      if (parseVersion(own)[0] < EOL_BELOW_MAJOR) {
        if (!rootJudged) findings.push(...checkNextVersionCVEs(member.specifier, member.manifest, { ...tree!, candidates: new Map([["next", [own]]]) }));
      } else if (endOfLife) {
        stale.push(`${declares}, and ${tree!.source} resolves next ${own} for this manifest`);
      }
      continue;
    }

    const mine = memberCopies(member.specifier, copies);
    for (const copy of mine) lock!.claimed.add(copy);
    if (mine.length > 0) {
      if (rootJudged) continue;
      findings.push(...checkNextVersionCVEs(member.specifier, member.manifest, { ...tree!, candidates: new Map([["next", mine]]) }));
    } else if (floor !== undefined && copies.length === 0) {
      findings.push(...checkNextVersionCVEs(member.specifier, member.manifest));
    } else {
      if (floor === undefined) {
        unassessed.push(`${declares}, which names no version${copies.length > 0 ? `, and the lockfile records ${copies.length} copies of next that cannot be attributed to it` : " and no lockfile records a copy"}`);
        continue;
      }
      // 219-R2-1: no recorded copy has this major, so none is credited to the member: an override and a lockfile
      // behind its manifest look alike here. A version slot can hold a source (package-lock v1); this row names versions, and
      // DEP-NEXT-EOL-00 names sources.
      // A pin is the version the manifest asks for, so an end-of-life one keeps its row, worded as declared; that row
      // assesses the manifest, so it is not also listed as unsettled (219-R3-1).
      if (endOfLife && EXACT_VERSION.test(member.specifier.trim())) {
        findings.push(...checkNextVersionCVEs(member.specifier, member.manifest).map((row) => ({
          ...row,
          title: `${member.manifest} declares next@${floor}, on an end-of-life major version line`,
          evidence: `${member.manifest} declares next@${floor}, on major ${major}, below the ${EOL_BELOW_MAJOR}.x line still receiving security patches. ${tree!.source} records next ${records()} and no ${major}.x, so this is the declared version and not a measured installed one; an override or resolution can replace it.`,
        })));
        continue;
      }
      // 219-R3-1: with the declared major and every recorded copy supported, no possible install is end-of-life.
      const supported = (version: string): boolean => isComparableVersion(version) && parseVersion(version)[0] >= EOL_BELOW_MAJOR;
      if (supported(floor) && copies.every(supported)) continue;
      unsettled.push(`${declares}, and the lockfile records next ${records()}, none of that major, so which copy it installs could not be determined${endOfLife ? `; ${major}.x is itself below the ${EOL_BELOW_MAJOR}.x line, so the range is end-of-life if that major is what gets installed` : ""}`);
    }
  }
  // A recorded copy no member's declaration accounts for, and the root did not judge, is installed all the same: its row
  // is located at the lockfile, never at a member.
  for (const { tree, rootJudged, claimed } of locks.values()) {
    const orphans = rootJudged ? [] : (tree.candidates.get("next") ?? []).filter((copy) => !claimed.has(copy));
    if (orphans.length > 0) findings.push(...checkNextVersionCVEs("", tree.source, { ...tree, candidates: new Map([["next", orphans]]) }));
  }
  // Two rows, so that one title and one falsifier are each true of its own population (219-R3-1). Both hold manifests whose
  // installed next is unknown and could be end-of-life: a population not assessed (GitLab#3043).
  const compares = `the Next.js end-of-life check compares each installed next major with the ${EOL_BELOW_MAJOR}.x line still receiving security patches`;
  if (unassessed.length > 0) findings.push({
    id: "DEP-NEXT-EOL-01",
    title: `Next.js end-of-life check did not assess ${unassessed.length} manifest${unassessed.length === 1 ? "" : "s"} declaring next: no version can be determined`,
    severity: "Info",
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — coverage not assessed",
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Not assessed: ${compares}, and ${unassessed.join("; ")}. MEASURED by reading each named package.json when this scan ran. Falsifier: declare a caret, tilde or exact next version in each named manifest, or commit a lockfile that records one copy per manifest, and re-run this scan; this row disappears when every named manifest's next version can be determined.`,
    impact: "A manifest whose next version is unknown was not compared with the end-of-life line, so the absence of an end-of-life row for it is not a finding that it is supported.",
    fix: `Declare an exact or caret next version in each named manifest, or confirm by hand that each is on major ${EOL_BELOW_MAJOR} or later.`,
    value: 1,
    ease: 3,
    safety: 5,
  });
  if (unsettled.length > 0) findings.push({
    id: "DEP-NEXT-EOL-02",
    title: `Next.js end-of-life check could not match the installed copy to the next declaration of ${unsettled.length} manifest${unsettled.length === 1 ? "" : "s"}`,
    severity: "Info",
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — coverage not assessed",
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Not assessed: ${compares}, and ${unsettled.join("; ")}. MEASURED by reading each named package.json and ${[...read].sort().join(", ")} when this scan ran. Falsifier: update the lockfile so it records a copy of next of each named manifest's declared major, or align the declaration with the override or resolution that replaces it, and re-run this scan; this row disappears when every named declaration matches a recorded copy.`,
    impact: "A manifest whose installed next could not be determined was not settled against the end-of-life line, so the absence of an end-of-life row for it is not a finding that it is supported.",
    fix: "Update the lockfile so it records a copy of next of each named manifest's declared major, or align the declaration with the override or resolution that replaces it.",
    value: 1,
    ease: 3,
    safety: 5,
  });
  // The installed next was compared and is supported, so this is a finding about the declaration and no coverage notice.
  if (stale.length > 0) findings.push({
    id: "DEP-NEXT-EOL-03",
    title: `${stale.length} manifest${stale.length === 1 ? " declares" : "s declare"} an end-of-life next that the lockfile resolves to a supported version`,
    severity: "Info",
    precisionTier: "high",
    confidence: "Confirmed",
    category: "Dependency CVE",
    taxonomy: "EOL framework version",
    location: "(repo-wide)",
    status: "Open",
    evidence: `${stale.join("; ")}. The installed version is on a line still receiving security patches; the declaration names a line below ${EOL_BELOW_MAJOR}.x. MEASURED by reading each named package.json and ${[...read].sort().join(", ")} when this scan ran. Falsifier: change each named declaration to next ${EOL_BELOW_MAJOR} or later and re-run this scan; this row disappears when every named declaration is on a supported line.`,
    impact: "The installed next is supported. The declaration still names an end-of-life line, so it no longer describes what the project runs.",
    fix: `Change each named declaration to a next >= ${EOL_BELOW_MAJOR} and update the lockfile.`,
    value: 1,
    ease: 3,
    safety: 5,
  });
  return findings;
}

// OSV-Scanner --format json shape (subset used here). Verified against a captured
// osv-scanner 2.3.8 report — src/scan/__fixtures__/osv/, see its PROVENANCE.md. #1079: `affected`,
// `database_specific.cwe_ids`, `references` and `details` were all present in the tool's output and
// all discarded — MEASURED 2026-07-26 with osv-scanner 2.3.8 (osv-scalibr 0.4.5) against
// targets/calibration. The affected range's `fixed` event is the version number the remediation has
// to name; `cwe_ids` is the CWE every other detector carries and no DEP-OSV row did; `details` is
// the advisory's full narrative (3.8k chars on the brace-expansion advisory) where `summary` is one
// line that was being printed twice, as both title and impact.
export interface OsvScanResult {
  inputReports?: { path: string; metadata: Record<string, unknown> }[];
  results?: {
    source?: { path?: string };
    packages?: {
      package?: { name?: string; version?: string; ecosystem?: string };
      // osv-scanner clusters aliased advisories and pre-computes each cluster's numeric CVSS
      // base score. This is the ONLY numeric severity anywhere in the report — but it is a
      // group MAXIMUM, so it over-rates the lesser advisories in a multi-id group.
      groups?: { ids?: string[]; max_severity?: string }[];
      vulnerabilities?: OsvVulnerability[];
    }[];
  }[];
}

const OSV_LOCKFILES = ["pnpm-lock.yaml", "package-lock.json", "yarn.lock"];
const OSV_RESOLVED_VERSION = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const OSV_INPUT_NAME = /^(?:package\.json|.*\.lock|bun\.lockb|pnpm-(?:lock|workspace)\.yaml|package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt|go\.mod|pom\.xml|composer\.json|Gemfile|pyproject\.toml|Cargo\.toml|pubspec\.yaml)$/;

export interface OsvInputInventory {
  schema: 1;
  inputs: {
    path: string;
    sha256: string;
    kind: "manifest" | "lockfile";
    disposition: "selected" | "covered" | "unselected" | "unsupported" | "missing-input" | "not-applicable";
    reason: string;
    selectedBy?: string;
    /** GitLab #3322: covered only by an importer the line pattern does not read. */
    inlineImporter?: true;
    /** GitLab #3374: what an inline importer's entry does not list and no override is shown to remove, still queried by declared range. */
    unlisted?: string[];
    /** GitLab#3367: the lockfile covering this manifest was refused, so its declared versions are still queried. */
    lockfileNotRead?: true;
    /** GitLab#4127: why this lockfile is not handed to osv-scanner. */
    providerRefusal?: string;
    /** GitLab #3322: a pnpm lockfile's: a pnpmfile hook may apply with nothing in the lockfile to say so. */
    hookMayApply?: true;
    resolvedPackages?: string[];
    unresolvedPackages?: string[];
    workspacePackages?: string[];
    providerNormalization?: {
      kind: "pnpm-v6-scoped-peer-metadata" | "pnpm-two-documents" | "pnpm-merge-keys";
      normalizedEntries: number;
      normalizedSha256: string;
    };
  }[];
  sha256: string;
}

export interface OsvAssessment {
  schema: 1;
  inventory: OsvInputInventory;
  status: "assessed" | "partial" | "not-assessed" | "not-applicable";
  invocations: { path: string; sha256: string; status: "assessed" | "partial" | "not-assessed"; examinedPackages: string[]; unassessedPackages: string[]; ambiguousPackages: string[]; unversionedPackages: string[]; notApplicablePackages: string[]; reason?: string }[];
  reason: string;
  provenance: string;
  falsifier: string;
}

export interface OsvExecutionReceipt {
  inventorySha256: string;
  inputs: { path: string; sha256: string; status: "completed" | "input-not-assessed" | "failed"; inputGap?: { code: "unresolved-versions" | "incomplete-parse" | "no-resolved-packages" | "provider-metadata-conflict"; unresolved: number; unmatched: number; sourceComponents?: number; resolved: number }; reason?: string }[];
}

interface OsvScanRun {
  execution: OsvExecutionReceipt;
  result: OsvScanResult;
  assessment: OsvAssessment;
  failure?: string;
}

const inputHash = (value: string | Uint8Array): string => createHash("sha256").update(value).digest("hex");
const packageIdentity = (name: string, version: string): string => `npm:${name}@${version}`;
const osvFalsifier = "Re-run osv-scanner with --all-packages for every selected lockfile and reconcile its source paths and package identities with this inventory; assess each disclosed input before claiming full coverage.";

interface NormalizedPnpmInput {
  kind: NonNullable<OsvInputInventory["inputs"][number]["providerNormalization"]>["kind"];
  text: string;
  normalizedEntries: number;
  normalizedSha256: string;
  /** GitLab#4127: an entry this pass will not rewrite, so the file is not handed to osv-scanner. Thrown, it ended the scan. */
  refusal?: string;
}

// GitLab#3367: osv-scanner 2.3.8 reads the first YAML document of a pnpm lockfile and says nothing of a second (MEASURED
// 2026-12-23), which in pnpm 11's two-document file is pnpm's own packages. It is handed the packages of both as one.
function normalizePnpmForOsv(text: string): NormalizedPnpmInput {
  const single = pnpmLockfileAsOneDocument(text);
  if (single) return { kind: "pnpm-two-documents", text: single[0], normalizedEntries: single[1], normalizedSha256: inputHash(single[0]) };
  // GitLab#3986: the v6 pass below reads line by line, so it is given the lockfile with its merge keys resolved.
  const resolved = resolvePnpmLockfileMerges(text);
  if (!resolved || resolved === text) return normalizePnpmV6ForOsv(text);
  const keyed = normalizePnpmV6ForOsv(resolved);
  return keyed.normalizedEntries || keyed.refusal ? keyed : { kind: "pnpm-merge-keys", text: resolved, normalizedEntries: 1, normalizedSha256: keyed.normalizedSha256 };
}

// osv-scanner 2.3.8 embeds scalibr's pre-v9 pnpm parser at 9293bfa4f86f. That parser splits a
// package key on every slash before it removes peer context. A v6 key such as
// `/plain@1.0.0(@types/react@18.0.0)` therefore mistakes `react@18.0.0)` for the package version
// and drops the package. The parser already gives explicit entry metadata precedence, so add only
// the exact name/version the lock key itself encodes to a disposable provider copy. Package keys,
// peer contexts, dev/optional flags, and the client input bytes remain unchanged.
function normalizePnpmV6ForOsv(text: string): NormalizedPnpmInput {
  const version = /^lockfileVersion:\s*['"]?([\d.]+)['"]?\s*$/m.exec(text)?.[1];
  if (!version || Number(version) < 6 || Number(version) >= 9) {
    return { kind: "pnpm-v6-scoped-peer-metadata", text, normalizedEntries: 0, normalizedSha256: inputHash(text) };
  }
  const lines = text.split("\n");
  let inPackages = false;
  let normalizedEntries = 0;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index]!;
    if (line === "packages:") { inPackages = true; continue; }
    if (inPackages && /^\S/.test(line)) { inPackages = false; continue; }
    if (!inPackages || !/^\s{2}\S.*:\s*$/.test(line)) continue;
    // GitLab #2712: a tarball key (`'@host/v1/2024/pkg.tgz?token=…(@types/ms@2.1.0)'`) is not a registry key; pnpm states
    // its name and version under it, and the old pattern put its path and query into this error's message.
    const key = pnpmRegistryKey(line, Number(version));
    const peerContext = line.slice(line.indexOf("(") + 1);
    if (!key || !line.includes("(") || !peerContext.includes("/")) continue;
    let end = index + 1;
    while (end < lines.length && !/^\s{0,2}\S/.test(lines[end]!)) end++;
    const block = lines.slice(index + 1, end);
    // GitLab#4127: the values are compared, not their quoting, which a merge-key rewrite changes. An entry may state
    // either one alone, so only what it leaves out is added.
    const missing: string[] = [];
    for (const [field, value] of [["name", key.name], ["version", key.version]] as const) {
      const entry = block.find((candidate) => new RegExp(`^\\s{4}${field}:\\s*`).test(candidate));
      if (entry === undefined) { missing.push(`    ${field}: ${JSON.stringify(value)}`); continue; }
      const read = readWorkspaceYaml(entry.trim(), [field]);
      if (read.refused !== undefined || read.entries?.[field] !== value) {
        // The key is lockfile text and this reaches the report: the strip cuts a version that is not a release, and the
        // shared patterns hide a credential written as a name.
        const refusal = `Not assessed: pnpm v6 peer-context entry ${redactSecrets(aliasForReport(`npm:${key.name}@${key.version}`))} carries conflicting explicit provider metadata, so this lockfile was not handed to osv-scanner. Make that entry's name and version lines state what its key states, then re-run.`;
        return { kind: "pnpm-v6-scoped-peer-metadata", text, normalizedEntries: 0, normalizedSha256: inputHash(text), refusal };
      }
    }
    if (missing.length === 0) continue;
    lines.splice(index + 1, 0, ...missing);
    normalizedEntries++;
    index += missing.length;
  }
  const normalized = lines.join("\n");
  return { kind: "pnpm-v6-scoped-peer-metadata", text: normalized, normalizedEntries, normalizedSha256: inputHash(normalized) };
}

/**
 * Each value `.npmrc` assigns to legacy-peer-deps, in order, comment cut, quotes stripped, lower-cased; a bare key reads as "".
 * Read one line at a time, as npm's ini parser does. The regex this replaces (`^\s*legacy-peer-deps\s*(?:=\s*(.*?))?\s*$` with
 * `\s+[#;].*$` for the comment) backtracked quadratically on a long blank run in client text (GitLab #2179).
 */
function legacyPeerDepsAssignments(text: string): string[] {
  const values: string[] = [];
  const head = /^\s*legacy-peer-deps/i;
  for (const line of text.split(/\r\n|[\n\r\u2028\u2029]/)) {
    const match = head.exec(line);
    if (!match) continue;
    const rest = line.slice(match[0].length).trim();
    if (rest !== "" && !rest.startsWith("=")) continue;
    let value = rest.slice(1).trim();
    const comment = /\s[#;]/.exec(value);
    if (comment) value = value.slice(0, comment.index).trimEnd();
    values.push(value.replace(/^(["'])(.*)\1$/, "$2").trim().toLowerCase());
  }
  return values;
}

/** Inventory the already prepared target. Selection preserves OSV's precedence per directory. */
export function inventoryOsvInputs(dir: string, paths: readonly string[] = readRecursiveSafe(dir), unread: readonly string[] = []): OsvInputInventory {
  const listed = paths.filter((path) => OSV_INPUT_NAME.test(basename(path)) && !inGeneratedOnlyTree(path)).sort();
  // GitLab #2174: a lockfile that is a link out of the target or a FIFO is not read (the scan context names it in
  // M1-ALIAS-00); before, the link's outside file was inventoried and a FIFO hung the scan.
  const bytesByPath = new Map(listed.flatMap((path): [string, Buffer][] => {
    try {
      return [[path, readBytesInside(dir, join(dir, path))]];
    } catch (error) {
      if (error instanceof RefusedTargetFileError) return [];
      throw error;
    }
  }));
  const candidates = listed.filter((path) => bytesByPath.has(path));
  const textByPath = new Map([...bytesByPath].map(([path, bytes]) => [path, bytes.toString("utf8")]));
  const selected = new Map<string, string>();
  for (const path of candidates) {
    if (!OSV_LOCKFILES.includes(basename(path))) continue;
    const prior = selected.get(dirname(path));
    if (!prior || OSV_LOCKFILES.indexOf(basename(path)) < OSV_LOCKFILES.indexOf(basename(prior))) selected.set(dirname(path), path);
  }
  const workspaceSources = new Map<string, string>();
  // A refused lockfile claims a manifest only when no lockfile that was read names it, in either order (GitLab#3399).
  const refusedSources = new Map<string, string>();
  for (const path of selected.values()) {
    const text = textByPath.get(path)!;
    if (basename(path) === "pnpm-lock.yaml") {
      const [project, env] = pnpmLockfileDocuments(text);
      // A refused file still names its importers, in any document and between conflict markers: such a manifest has a
      // lockfile, which the invocation reports as not read (GitLab#3367).
      const refused = project === "" && env === undefined;
      const importers = refused ? [...text.matchAll(/^importers:\s*\n([\s\S]*?)(?=^[^\s<=>|]|$(?![\s\S]))/gm)].map((section) => section[1]).join("")
        : /^importers:\s*\n([\s\S]*?)(?=^\S|$(?![\s\S]))/m.exec(project)?.[1] ?? "";
      // Nothing is compared against a refused file, so there an importer written inline (`apps/a: {}`) counts as well.
      for (const match of importers.matchAll(refused ? /^ {2}['"]?([^'"\n]+?)['"]?:(?:\s.*)?$/gm : /^ {2}['"]?([^'"\n]+?)['"]?:\s*$/gm)) (refused ? refusedSources : workspaceSources).set(join(dirname(path), match[1]!, "package.json"), path);
    } else if (basename(path) === "package-lock.json") {
      try {
        const raw = JSON.parse(text) as { packages?: Record<string, unknown> };
        for (const owner of Object.keys(raw.packages ?? {})) if (owner && !owner.includes("node_modules")) workspaceSources.set(join(dirname(path), owner, "package.json"), path);
      } catch { /* The invocation reports an unreadable selected lockfile below. */ }
    }
  }
  // The line pattern above reads a key only where its line ends at the colon. The document is parsed for the rest only
  // when a manifest is otherwise unaccounted for, once for each pnpm lockfile.
  let writtenInline: Map<string, string> | undefined;
  const inlineImporter = (manifest: string): string | undefined => {
    writtenInline ??= new Map([...selected.values()].filter((lock) => basename(lock) === "pnpm-lock.yaml")
      .flatMap((lock) => pnpmImporterKeys(textByPath.get(lock)!).flatMap((key): [string, string][] => {
        const path = join(dirname(lock), key, "package.json");
        // recordFor finds an entry by the member's directory from the lockfile, or `./` and that, and no other spelling.
        const at = posix.relative(posix.dirname(lock), posix.dirname(path)) || ".";
        return key === at || key === `./${at}` ? [[path, lock]] : [];
      })));
    return writtenInline.get(manifest);
  };
  const inputs: OsvInputInventory["inputs"] = candidates.map((path) => {
    const text = textByPath.get(path)!;
    const own = selected.get(dirname(path));
    const base = { path, sha256: inputHash(bytesByPath.get(path)!), kind: ["package.json", "pnpm-workspace.yaml"].includes(basename(path)) ? "manifest" as const : "lockfile" as const };
    if (OSV_LOCKFILES.includes(basename(path))) {
      if (path !== own) return { ...base, disposition: "unselected", selectedBy: own!, reason: `Not assessed: ${own} takes precedence for this dependency root; equivalence of this alternate resolved tree was not established.` };
      let resolvedPackages: string[] = [];
      let unresolvedPackages: string[] = [];
      const workspacePackages: string[] = [];
      try {
        const parsed = basename(path) === "pnpm-lock.yaml" ? parsePnpmLock(text) : basename(path) === "yarn.lock" ? parseYarnLock(text) : parsePackageLock(text);
        resolvedPackages = parsed.components.filter((component) => OSV_RESOLVED_VERSION.test(component.version)).map((component) => packageIdentity(component.name, component.version)).sort();
        unresolvedPackages = parsed.components.filter((component) => !OSV_RESOLVED_VERSION.test(component.version)).map((component) => packageIdentity(component.name, component.version));
        if (basename(path) === "package-lock.json") {
          const raw: unknown = JSON.parse(text);
          if (record(raw) && record(raw.packages)) {
            resolvedPackages = [];
            unresolvedPackages = [];
            // The slot can hold a credentialed source, and this list is printed in DEP-OSV-00 and SUP-SCOPE-00 (GitLab #2688);
            // reportVersions keeps two sources that print alike apart (509-R1-1).
            const sourceSlots: { name: string; raw: string; where: string }[] = [];
            for (const [installPath, meta] of Object.entries(raw.packages)) {
              if (!record(meta) || !installPath) continue;
              if (!installPath.includes("node_modules/")) {
                const version = typeof meta.version === "string" && meta.version ? meta.version : undefined;
                if (typeof meta.name === "string" || version) workspacePackages.push(packageIdentity(npmMemberName(installPath, meta), version ?? "unresolved"));
                continue;
              }
              const name = typeof meta.name === "string" ? meta.name : installPath.replace(/^(?:.*\/)?node_modules\//, "");
              if (meta.link) { workspacePackages.push(packageIdentity(name, "unresolved")); continue; }
              if (typeof meta.version === "string" && OSV_RESOLVED_VERSION.test(meta.version)) resolvedPackages.push(packageIdentity(name, meta.version));
              else if (typeof meta.version === "string") sourceSlots.push({ name, raw: meta.version, where: installPath });
              else unresolvedPackages.push(packageIdentity(name, "unresolved"));
            }
            const printed = reportVersions(sourceSlots);
            unresolvedPackages.push(...sourceSlots.map((slot) => packageIdentity(slot.name, printed(slot.name, slot.raw))));
          }
        }
        if (basename(path) === "yarn.lock") {
          // GitLab #1544 (found adding the B30 Berry fixture): a Yarn Berry lockfile records every
          // workspace, the root included, as `<name>@workspace:<path>` with a `0.0.0-use.local`
          // version. That is first-party code, which no registry advisory covers, so counting it as a
          // resolved package made every Berry lockfile read as partial OSV coverage. osv-scanner does send it (postedWorkspaceIdentities).
          workspacePackages.push(...berryWorkspaceIdentities(text));
          resolvedPackages = resolvedPackages.filter((identity) => !workspacePackages.includes(identity));
        }
        resolvedPackages = [...new Set(resolvedPackages)].sort();
      } catch { /* The selected input retains its failed invocation and reason. */ }
      const normalization = basename(path) === "pnpm-lock.yaml" ? normalizePnpmForOsv(text) : undefined;
      const providerNormalization = normalization?.normalizedEntries
        ? { kind: normalization.kind, normalizedEntries: normalization.normalizedEntries, normalizedSha256: normalization.normalizedSha256 }
        : undefined;
      return { ...base, disposition: "selected", resolvedPackages, unresolvedPackages: [...new Set(unresolvedPackages)].sort(), workspacePackages: [...new Set(workspacePackages)].sort(), ...(providerNormalization ? { providerNormalization } : {}), ...(normalization?.refusal ? { providerRefusal: normalization.refusal } : {}), reason: "Selected supported lockfile for this dependency root." };
    }
    if (basename(path) === "pnpm-workspace.yaml") return { ...base, disposition: own ? "covered" : "not-applicable", ...(own ? { selectedBy: own } : {}), reason: `Supporting pnpm workspace metadata; not passed to OSV --lockfile and contributes zero resolved examined units. ${own ? `Resolved packages and workspace importers are assessed through ${own}.` : "No selected supported lockfile belongs to this metadata root."}` };
    if (basename(path) !== "package.json") return { ...base, disposition: "unsupported", reason: "Not assessed: this input format is outside Harvey's pnpm/package-lock/yarn OSV invocation policy." };
    const source = own ?? workspaceSources.get(path);
    if (source) return { ...base, disposition: "covered", selectedBy: source, reason: `Resolved package assessment uses ${source}; declared ranges are not counted as resolved packages.` };
    const notRead = (what: string): OsvInputInventory["inputs"][number] => ({ ...base, disposition: "missing-input", reason: `Not assessed: this manifest ${what}, so its dependency declarations could not be read and no dependency was checked against advisories. Fix the manifest and re-run.` });
    let pkg: unknown;
    // The parser's message quotes the file, so it is never carried into the row (GitLab#3712).
    try { pkg = JSON.parse(text); } catch { return notRead("is not valid JSON"); }
    if (!record(pkg)) return notRead(`is valid JSON but not an object (${Array.isArray(pkg) ? "an array" : pkg === null ? "null" : `a ${typeof pkg}`})`);
    const sections = ["dependencies", "devDependencies", "optionalDependencies"];
    const malformed = sections.filter((section) => pkg[section] !== undefined && !record(pkg[section]));
    if (malformed.length) return notRead(`declares dependency sections that are not objects (${malformed.join(", ")})`);
    if (sections.every((section) => !pkg[section] || Object.keys(pkg[section] as object).length === 0)) {
      return { ...base, disposition: "not-applicable", reason: "No external dependency declarations or selected lockfile in this manifest root." };
    }
    const refusedBy = refusedSources.get(path);
    if (refusedBy && !inlineImporter(path)) return { ...base, disposition: "covered", selectedBy: refusedBy, lockfileNotRead: true, reason: `Resolved package assessment uses ${refusedBy}; declared ranges are not counted as resolved packages.` };
    return { ...base, disposition: "missing-input", reason: NO_LOCKFILE_REASON };
  });
  for (const input of inputs) {
    if (input.disposition === "selected" && basename(input.path) === "pnpm-lock.yaml" && pnpmHookMayApply(dir, paths, unread, input.path)) input.hookMayApply = true;
  }
  countInlineImporters(inputs, textByPath, inlineImporter);
  return { schema: 1, inputs, sha256: inputHash(JSON.stringify(inputs)) };
}

const NO_LOCKFILE_REASON = "Not assessed: this manifest has no selected supported lockfile or recorded workspace importer; manifest ranges are not resolved versions.";

/**
 * GitLab #3322: counts a manifest's inline importer (`apps/a: {}`) where `syncVerdict` draws a row for what its entry
 * lacks (GitLab #3374: a drift row or the left-out disclosure). Where it draws none, the manifest keeps its
 * missing-lockfile row.
 */
function countInlineImporters(inputs: OsvInputInventory["inputs"], textByPath: ReadonlyMap<string, string>, inlineImporter: (manifest: string) => string | undefined): void {
  const candidates = inputs.flatMap((input, index) => {
    const lockfile = input.disposition === "missing-input" && input.reason === NO_LOCKFILE_REASON ? inlineImporter(input.path) : undefined;
    return lockfile ? [{ index, path: input.path, lockfile, before: input }] : [];
  });
  if (candidates.length === 0) return;
  for (const { index, lockfile, before } of candidates) {
    inputs[index] = { ...before, disposition: "covered", selectedBy: lockfile, inlineImporter: true, reason: `Resolved package assessment uses ${lockfile}; declared ranges are not counted as resolved packages.` };
  }
  const manifestOf = (path: string): Record<string, unknown> | undefined => {
    try {
      const raw: unknown = JSON.parse(textByPath.get(path) ?? "");
      return record(raw) ? raw : undefined;
    } catch { return undefined; }
  };
  const siblings = new Set(inputs.flatMap((input) => {
    const name = input.kind === "manifest" && posix.basename(input.path) === "package.json" ? manifestOf(input.path)?.name : undefined;
    return typeof name === "string" ? [name] : [];
  }));
  const read = new Map<string, { records: LockfileImporters; names: ReadonlySet<string>; hooked: boolean }>();
  for (const { index, path, lockfile, before } of candidates) {
    let known = read.get(lockfile);
    if (!known) {
      const lock = inputs.find((input) => input.path === lockfile)!;
      read.set(lockfile, known = { records: lockfileImporters(lockfile, textByPath.get(lockfile)), names: recordedNames(lock), hooked: lock.hookMayApply === true });
    }
    const { records, names, hooked } = known;
    const pkg = manifestOf(path);
    if (!pkg) { inputs[index] = before; continue; }
    const at = posix.relative(posix.dirname(lockfile), posix.dirname(path));
    const answer = (name: string, specifiers: readonly string[]) => entryAnswer(records, { dir: at, name, specifiers, optional: record(pkg.optionalDependencies) && Object.hasOwn(pkg.optionalDependencies, name), ...(typeof pkg.name === "string" ? { importerName: pkg.name } : {}) });
    // Each declaration as the lockfile-sync check would judge it: no drift is drawn for a local or source range or a
    // workspace sibling.
    const declared = ["dependencies", "devDependencies", "optionalDependencies"].flatMap((section) => Object.entries(record(pkg[section]) ? pkg[section] : {}))
      .filter((entry): entry is [string, string] => typeof entry[1] === "string");
    const judged = declared.map(([name, range]) => {
      const said = answer(name, declared.filter(([other]) => other === name).map(([, specifier]) => specifier));
      const compared = !LOCAL_OR_SOURCE_SPEC.test(range.trim()) && !siblings.has(name);
      const unaccounted = !said.linked && !(said.listed && (!compared || said.packaged || recordsName(names, name, range)));
      const verdict = syncVerdict(said, { hooked, compared, recorded: recordsName(names, name, range), quiet: true });
      // An override of `-` keyed past the declared range: that declaration alone leaves the importer uncounted, as before.
      return { name, unlisted: !said.listed, unaccounted, drawn: verdict !== undefined && !said.inert };
    });
    if (judged.some((each) => each.unaccounted) && !judged.some((each) => each.drawn)) inputs[index] = before;
    else inputs[index] = { ...inputs[index]!, unlisted: [...new Set(judged.filter((each) => each.unlisted).map((each) => each.name))] };
  }
}

// Whether a pnpmfile hook may apply at `lockfile` with nothing in the lockfile to say so (pnpm 8 and older record no
// checksum): a `.pnpmfile*` beside it or at the root, or a setting there that names one. A settings file that is
// present and left unread counts as naming one.
function pnpmHookMayApply(dir: string, paths: readonly string[], unread: readonly string[], lockfile: string): boolean {
  const folders = new Set([posix.dirname(lockfile), "."]);
  const beside = (path: string): boolean => folders.has(posix.dirname(path));
  const settings = (path: string): boolean => beside(path) && [".npmrc", "pnpm-workspace.yaml"].includes(posix.basename(path));
  if ([...paths, ...unread].some((path) => beside(path) && posix.basename(path).startsWith(".pnpmfile")) || unread.some(settings)) return true;
  return paths.filter(settings).some((path) => {
    try { return namesPnpmfile(readFileInside(dir, join(dir, path))); } catch { return true; }
  });
}

// The names a lockfile's packages, unresolved entries and workspace packages are recorded under.
function recordedNames(input: OsvInputInventory["inputs"][number]): Set<string> {
  return new Set([...(input.resolvedPackages ?? []), ...(input.unresolvedPackages ?? []), ...(input.workspacePackages ?? [])].map((identity) => /^npm:((?:@[^/@]+\/)?[^@]+)@/.exec(identity)?.[1]).filter((name): name is string => name !== undefined));
}

// Whether `names` holds a declaration under its own name, its `npm:` alias target or its `jsr:` npm-compatible name.
function recordsName(names: ReadonlySet<string>, name: string, range: string): boolean {
  const real = /^npm:((?:@[^/@]+\/)?[^@]+)(?:@|$)/.exec(range.trim())?.[1];
  // pnpm and Yarn record a `jsr:` dependency under its npm-compatible name @jsr/<scope>__<name>.
  const jsrSpec = /^jsr:(.*)$/.exec(range.trim())?.[1];
  const jsrName = jsrSpec === undefined ? undefined : /^(@[^/@]+\/[^@/]+)(?:@|$)/.exec(jsrSpec)?.[1] ?? name;
  const jsrMapped = jsrName && /^@[^/]+\/[^/]+$/.test(jsrName) ? `@jsr/${jsrName.slice(1).replace("/", "__")}` : undefined;
  return names.has(name) || (real !== undefined && names.has(real)) || (jsrMapped !== undefined && names.has(jsrMapped));
}

// The head of the reason notRead() writes, so DEP-OSV-00's title can name the defect without the parser's message.
const UNREADABLE_MANIFEST_REASON = /^Not assessed: this manifest (is not valid JSON|is valid JSON but not an object|declares dependency sections that are not objects)\b/;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** One direct dependency a manifest declares, as the lockfile that covers it is asked about it. */
export interface LockfileSyncUnit {
  manifest: string;
  lockfile: string;
  name: string;
  section: "dependencies" | "devDependencies" | "optionalDependencies" | "peerDependencies";
  range: string;
  /** False when the lockfile records neither the declared name nor, for an `npm:` alias, the real one. */
  recorded: boolean;
  /**
   * GitLab #3322: set for a lockfile that records no package and for an importer counted from its document. No drift
   * is then drawn for an unrecorded name a package stands for.
   */
  quietWhenExplained?: true;
  /**
   * GitLab #3374: a local or source range, or a workspace sibling, under a pnpm lockfile. Absence is not drift for it,
   * so it draws a row only as a declaration the lockfile leaves out.
   */
  uncompared?: true;
  /** The declaring package's name, set beside `quietWhenExplained`. */
  importerName?: string;
}

// A specifier the registry does not resolve by name: a lockfile records these under a source, not the
// declared name, or (workspace, link, file) not at all, so absence there says nothing about sync.
const LOCAL_OR_SOURCE_SPEC = /^(workspace|link|portal|file|git|github|gitlab|bitbucket|https?|ssh):|^git[+@]|^[\w.-]+\/[\w.-]+(#.*)?$/i;

/**
 * GitLab #1719: every direct dependency of a manifest that a selected lockfile covers, with whether
 * that lockfile records the package at all. A manifest/lockfile pair is out of sync when a declared
 * dependency has no lockfile entry: `npm ci` refuses to install from it, and a plain install resolves
 * whatever the registry serves that day. Sections follow what the package manager installs: the three
 * install sections always, and peerDependencies only for an npm lockfile v2+ without
 * `legacy-peer-deps` in an .npmrc (npm 7+ installs non-optional peers). pnpm and Yarn peers are NOT
 * checked: pnpm records an auto-installed peer or none, Yarn records none. Workspace siblings are never
 * flagged, since a lockfile records them as links or not at all.
 */
export function lockfileSyncUnits(dir: string, inventory: OsvInputInventory): LockfileSyncUnit[] {
  const lockfiles = new Map(inventory.inputs.flatMap((input) => input.disposition === "selected" ? [[input.path, input] as const] : []));
  const recorded = new Map<string, Set<string>>();
  for (const [path, input] of lockfiles) {
    recorded.set(path, recordedNames(input));
  }
  const manifests = inventory.inputs.filter((input) => input.kind === "manifest" && basename(input.path) === "package.json");
  const read = (path: string): Record<string, unknown> | undefined => {
    try {
      const raw: unknown = JSON.parse(readFileInside(dir, join(dir, path)));
      return record(raw) ? raw : undefined;
    } catch { return undefined; }
  };
  const parsed = new Map(manifests.map((input) => [input.path, read(input.path)] as const));
  const siblings = new Set([...parsed.values()].flatMap((manifest) => typeof manifest?.name === "string" ? [manifest.name] : []));
  // GitLab #3322: a pnpm lockfile can parse and record no package at all (every importer `{}`), and a dependency
  // declared beside it is still drift. npm's is left alone: an npm lockfile holding only its root's declarations is a
  // shape the calibration target keeps as a negative.
  const readPnpm = new Map<string, boolean>();
  const pnpmWasRead = (path: string): boolean => {
    const known = readPnpm.get(path) ?? (() => {
      try {
        return basename(path) === "pnpm-lock.yaml" && pnpmImporterKeys(readFileInside(dir, join(dir, path))).length > 0;
      } catch { return false; }
    })();
    readPnpm.set(path, known);
    return known;
  };
  const units: LockfileSyncUnit[] = [];
  for (const input of manifests) {
    const lockfile = input.disposition === "covered" ? input.selectedBy : undefined;
    const names = lockfile ? recorded.get(lockfile) : undefined;
    const manifest = parsed.get(input.path);
    // A lockfile that did not parse is disclosed by the OSV invocation, and nothing is compared against it.
    if (!lockfile || !names || !manifest || (names.size === 0 && !pnpmWasRead(lockfile))) continue;
    const npmLockVersion = basename(lockfile) === "package-lock.json" || basename(lockfile) === "npm-shrinkwrap.json" ? (() => {
      const raw = read(lockfile);
      return typeof raw?.lockfileVersion === "number" ? raw.lockfileVersion : 0;
    })() : 0;
    const optionalPeers = record(manifest.peerDependenciesMeta) ? manifest.peerDependenciesMeta : {};
    // npm does not install, so does not record, peers under legacy-peer-deps (npm 7+ lockfiles v2/v3).
    const legacyPeers = [dirname(input.path), dirname(lockfile), "."].some((where) => {
      // npm reads a boolean config as true unless it is false, null or 0 (quotes stripped); the last assignment wins.
      try {
        const assigned = legacyPeerDepsAssignments(readFileInside(dir, join(dir, where, ".npmrc")));
        return assigned.length > 0 && !["false", "null", "0"].includes(assigned.at(-1)!);
      } catch { return false; }
    });
    const sections = ["dependencies", "devDependencies", "optionalDependencies", ...(npmLockVersion >= 2 && !legacyPeers ? ["peerDependencies" as const] : [])] as const;
    for (const section of sections) {
      const declared = manifest[section];
      if (!record(declared)) continue;
      for (const [name, range] of Object.entries(declared)) {
        if (typeof range !== "string") continue;
        const uncompared = LOCAL_OR_SOURCE_SPEC.test(range.trim()) || siblings.has(name);
        if (uncompared && basename(lockfile) !== "pnpm-lock.yaml") continue;
        if (section === "peerDependencies" && record(optionalPeers[name]) && optionalPeers[name].optional === true) continue;
        units.push({ manifest: input.path, lockfile, name, section, range, ...(input.inlineImporter || names.size === 0 ? { quietWhenExplained: true as const, ...(typeof manifest.name === "string" ? { importerName: manifest.name } : {}) } : {}), ...(uncompared ? { uncompared: true as const } : {}), recorded: uncompared || recordsName(names, name, range) });
      }
    }
  }
  return units;
}

/** The identities a Yarn Berry lockfile resolves to a workspace (`resolution: "<name>@workspace:…"`). */
function berryWorkspaceIdentities(text: string): string[] {
  if (!/^__metadata:\s*$/m.test(text)) return [];
  return text.split(/\n(?=\S)/).flatMap((block) => {
    const name = /^ {2}resolution: "?(@?[^@"\s][^@"]*)@workspace:/m.exec(block)?.[1];
    const version = /^ {2}version:\s+"?([^"\s]+)"?\s*$/m.exec(block)?.[1];
    return name && version ? [packageIdentity(name, version)] : [];
  });
}

// The name of an npm lockfile entry outside node_modules. npm writes no `name` where it equals the folder's, a scope
// folder included (GitLab #3477), and osv-scanner 2.3.8 names such an entry by that folder. The links pointing at it do
// not name it: each may be an alias (`"my-beta": "file:packages/beta"`).
function npmMemberName(path: string, meta: Record<string, unknown>): string {
  if (typeof meta.name === "string") return meta.name;
  const scope = posix.basename(posix.dirname(path));
  return scope.startsWith("@") ? `${scope}/${posix.basename(path)}` : posix.basename(path);
}

// GitLab #2898: the first-party entries osv-scanner asks osv.dev about beside the registry packages, for the account of
// what left the machine. MEASURED 2026-12-24 with osv-scanner 2.3.8 against a loopback listener: from a
// package-lock.json, each entry outside node_modules that states a version, the root excluded (named by npmMemberName);
// from a Yarn Berry lockfile, each
// workspace but the root one (`@workspace:.`).
function postedWorkspaceIdentities(lockfile: string, text: string): string[] {
  if (basename(lockfile) === "yarn.lock") return berryWorkspaceIdentities(text.split(/\n(?=\S)/).filter((block) => !/@workspace:\."?\s*$/m.test(block)).join("\n"));
  if (basename(lockfile) !== "package-lock.json") return [];
  const raw = parseJsonObject(text);
  if (!raw || !record(raw.packages)) return [];
  const entries = Object.entries(raw.packages);
  return entries.flatMap(([path, meta]) => !path || path.includes("node_modules/") || !record(meta) || typeof meta.version !== "string" || !meta.version
    ? []
    : [packageIdentity(npmMemberName(path, meta), meta.version)]);
}

/** Validate the provider envelope before a permissive parser can turn malformed data into zero. */
function validateOsvResult(value: unknown): asserts value is OsvScanResult {
  if (!record(value) || (value.results !== undefined && !Array.isArray(value.results))) throw new Error("invalid OSV report object/results");
  for (const source of (value.results ?? []) as unknown[]) {
    if (!record(source) || !record(source.source) || typeof source.source.path !== "string" || !Array.isArray(source.packages)) throw new Error("invalid OSV source/package population");
    for (const row of source.packages) {
      if (!record(row) || !record(row.package) || typeof row.package.name !== "string" || !row.package.name || typeof row.package.version !== "string" || row.package.ecosystem !== "npm") throw new Error("invalid OSV package identity/ecosystem");
      if (row.package.version && !OSV_RESOLVED_VERSION.test(row.package.version)) throw new Error(`OSV package ${row.package.name} has a non-concrete resolved version`);
      for (const field of ["groups", "vulnerabilities"] as const) if (row[field] !== undefined && !Array.isArray(row[field])) throw new Error(`invalid OSV ${field}`);
      for (const group of (row.groups ?? []) as unknown[]) if (!record(group) || (group.ids !== undefined && (!Array.isArray(group.ids) || group.ids.some((id) => typeof id !== "string"))) || (group.max_severity !== undefined && typeof group.max_severity !== "string")) throw new Error("invalid OSV advisory group");
      for (const vuln of (row.vulnerabilities ?? []) as unknown[]) {
        if (!record(vuln) || typeof vuln.id !== "string" || !vuln.id) throw new Error("invalid OSV advisory identity");
        for (const field of ["aliases", "affected", "references", "severity"] as const) if (vuln[field] !== undefined && !Array.isArray(vuln[field])) throw new Error(`invalid OSV advisory ${field}`);
        for (const field of ["summary", "details"] as const) if (vuln[field] !== undefined && typeof vuln[field] !== "string") throw new Error(`invalid OSV advisory ${field}`);
        if ((vuln.aliases as unknown[] | undefined)?.some((alias) => typeof alias !== "string")) throw new Error("invalid OSV advisory aliases");
        for (const reference of (vuln.references ?? []) as unknown[]) if (!record(reference) || (reference.type !== undefined && typeof reference.type !== "string") || (reference.url !== undefined && typeof reference.url !== "string")) throw new Error("invalid OSV advisory reference");
        if (vuln.database_specific !== undefined && (!record(vuln.database_specific) || (vuln.database_specific.severity !== undefined && typeof vuln.database_specific.severity !== "string") || (vuln.database_specific.cwe_ids !== undefined && (!Array.isArray(vuln.database_specific.cwe_ids) || vuln.database_specific.cwe_ids.some((cwe) => typeof cwe !== "string"))))) throw new Error("invalid OSV advisory database metadata");
        for (const affected of (vuln.affected ?? []) as unknown[]) {
          if (!record(affected) || (affected.package !== undefined && !record(affected.package)) || (affected.ranges !== undefined && !Array.isArray(affected.ranges))) throw new Error("invalid OSV affected package/ranges");
          for (const range of (affected.ranges ?? []) as unknown[]) {
            if (!record(range) || (range.events !== undefined && !Array.isArray(range.events))) throw new Error("invalid OSV range events");
            for (const event of (range.events ?? []) as unknown[]) if (!record(event) || (event.fixed !== undefined && typeof event.fixed !== "string")) throw new Error("invalid OSV fixed event");
          }
        }
      }
    }
  }
}

function examinedPackages(result: OsvScanResult, path: string, workspacePackages: readonly string[] = []): string[] {
  return [...new Set((result.results ?? []).filter((row) => row.source?.path === path).flatMap((row) => (row.packages ?? []).filter((pkg) => pkg.package?.version && !workspacePackages.includes(packageIdentity(pkg.package.name!, pkg.package.version))).map((pkg) => packageIdentity(pkg.package!.name!, pkg.package!.version!))))].sort();
}

function assessmentFor(inventory: OsvInputInventory, result: OsvScanResult, failures: Map<string, string>): OsvAssessment {
  const invocations: OsvAssessment["invocations"] = inventory.inputs.filter((input) => input.disposition === "selected").map((input) => {
    const packages = failures.has(input.path) ? [] : examinedPackages(result, input.path, input.workspacePackages);
    const unassessedPackages = (input.resolvedPackages ?? []).filter((identity) => !packages.includes(identity));
    const ambiguousPackages = unassessedPackages.filter((identity) => input.workspacePackages?.includes(identity) && examinedPackages(result, input.path).includes(identity));
    const omittedPackages = unassessedPackages.filter((identity) => !ambiguousPackages.includes(identity));
    const unversionedPackages = [...new Set((result.results ?? []).filter((row) => row.source?.path === input.path).flatMap((row) => (row.packages ?? []).filter((pkg) => !pkg.package?.version).map((pkg) => pkg.package!.name!)))].sort();
    const gap = failures.get(input.path) ?? (packages.length === 0 ? "The provider returned no resolved packages for this input; no package examination is claimed."
      : omittedPackages.length > 0 ? `Not assessed: osv-scanner --all-packages omitted ${omittedPackages.length} package identities resolved from this selected lockfile: ${omittedPackages.join(", ")}.` : undefined);
    const notApplicablePackages = [...new Set((result.results ?? []).filter((row) => row.source?.path === input.path).flatMap((row) => (row.packages ?? []).map((pkg) => packageIdentity(pkg.package!.name!, pkg.package!.version || "unresolved")).filter((identity) => input.workspacePackages?.includes(identity) && !ambiguousPackages.includes(identity))))].sort();
    const reason = [gap, ...ambiguousPackages.map((identity) => `${identity}: shared by a first-party workspace and a third-party resolution; the provider coordinate does not distinguish their origins, so third-party coverage is not assessed.`), ...notApplicablePackages.filter((identity) => !ambiguousPackages.includes(identity)).map((identity) => `${identity}: first-party workspace package/link; not applicable to third-party registry dependency assessment and excluded from resolved examination.`), ...unversionedPackages.filter((name) => !(input.workspacePackages ?? []).includes(packageIdentity(name, "unresolved"))).map((name) => `${name}: provider returned no version; not assessed and excluded from resolved examination.`)].filter(Boolean).join(" ");
    const hasUnknownVersion = unversionedPackages.some((name) => !(input.workspacePackages ?? []).includes(packageIdentity(name, "unresolved")));
    return { path: input.path, sha256: input.sha256, status: packages.length === 0 ? "not-assessed" : unassessedPackages.length || hasUnknownVersion ? "partial" : "assessed", examinedPackages: packages, unassessedPackages, ambiguousPackages, unversionedPackages, notApplicablePackages, ...(reason ? { reason } : {}) };
  });
  const assessed = invocations.filter((input) => input.status !== "not-assessed");
  const excluded = inventory.inputs.filter((input) => ["unsupported", "unselected", "missing-input"].includes(input.disposition));
  const status = assessed.length > 0 ? (excluded.length > 0 || invocations.some((input) => input.status !== "assessed") ? "partial" : "assessed")
    : inventory.inputs.some((input) => input.disposition !== "not-applicable") ? "not-assessed" : "not-applicable";
  const scopedPeerEntries = inventory.inputs.reduce((sum, input) => sum + (input.providerNormalization?.kind === "pnpm-v6-scoped-peer-metadata" ? input.providerNormalization.normalizedEntries : 0), 0);
  const details = [...invocations.filter((input) => input.reason).map((input) => `${input.path}: ${input.reason}`), ...excluded.map((input) => `${input.path}: ${input.reason}`)];
  return {
    schema: 1, inventory, status, invocations,
    reason: `${assessed.length} of ${invocations.length} selected lockfile(s) assessed; ${assessed.reduce((sum, input) => sum + input.examinedPackages.length, 0)} exact third-party source/package identities returned by osv-scanner --all-packages.` +
      (details.length ? ` ${details.join(" ")}` : invocations.length === 0 ? " No applicable Node lockfile population was discovered; osv-scanner was not invoked." : ""),
    provenance: `MEASURED prepared-target input inventory SHA-256 ${inventory.sha256}; provider --all-packages output bound to each selected source and input digest.` +
      (scopedPeerEntries > 0
        ? ` Disposable pnpm v6 provider normalization supplied explicit key-derived name/version metadata for ${scopedPeerEntries} scoped-peer entr${scopedPeerEntries === 1 ? "y" : "ies"}; original lock bytes and identities were preserved.`
        : ""),
    falsifier: osvFalsifier,
  };
}

/** Reconcile a saved receipt with both its raw provider output and the current prepared inputs. */
export function validateOsvAssessment(assessment: OsvAssessment, result: OsvScanResult, expectedInventory?: OsvInputInventory): void {
  validateOsvResult(result);
  if (!assessment || assessment.schema !== 1 || assessment.inventory?.schema !== 1 || !Array.isArray(assessment.inventory.inputs) || !Array.isArray(assessment.invocations)) throw new Error("OSV input assessment provenance is missing or malformed");
  const inventory = assessment.inventory;
  const paths = inventory.inputs.map((input) => input.path);
  if (new Set(paths).size !== paths.length || inventory.inputs.some((input) => typeof input.path !== "string" || isAbsolute(input.path) || input.path.split("/").some((segment) => ["", ".", ".."].includes(segment)) || !/^[a-f0-9]{64}$/.test(input.sha256))) throw new Error("invalid OSV input inventory paths/digests");
  if (inputHash(JSON.stringify(inventory.inputs)) !== inventory.sha256 || (expectedInventory && JSON.stringify(inventory) !== JSON.stringify(expectedInventory))) throw new Error("OSV input inventory differs from the complete prepared-target population");
  const selected = new Set(inventory.inputs.filter((input) => input.disposition === "selected").map((input) => input.path));
  if ((result.results ?? []).some((row) => !selected.has(row.source!.path!))) throw new Error("OSV report contains an unselected source");
  for (const input of inventory.inputs.filter((input) => input.disposition === "selected")) {
    const unexpected = examinedPackages(result, input.path, input.workspacePackages).filter((identity) => !input.resolvedPackages?.includes(identity));
    if (unexpected.length) throw new Error(`OSV report contains package identities absent from selected input ${input.path}: ${unexpected.join(", ")}`);
  }
  const failures = new Map(assessment.invocations.filter((input) => input.status === "not-assessed").map((input) => [input.path, input.reason ?? ""]));
  if (assessment.invocations.some((input) => input.status === "not-assessed" && (!input.reason || examinedPackages(result, input.path, inventory.inputs.find((source) => source.path === input.path)?.workspacePackages).length))) throw new Error("unassessed OSV source has packages or lacks a reason");
  if (JSON.stringify(assessmentFor(inventory, result, failures)) !== JSON.stringify(assessment)) throw new Error("OSV assessment does not reconcile selected sources and exact provider package identities");
}

// Exit 1 is the sole benign nonzero status. Signals, output caps and malformed reports never
// become a clean zero. Each supported root is attempted independently so one failure preserves
// successful observations and leaves its own explicit non-assessment receipt.
// Recorded from the lockfile, so a run that fails still states what it was handed.
function recordOsvRun(input: OsvInputInventory["inputs"][number], text: string): void {
  recordEgress("osv-scanner-run", input.path);
  recordEgress("osv-lockfile", ...(input.resolvedPackages ?? []), ...postedWorkspaceIdentities(input.path, text));
}

export function runOsvScanner(dir: string, inventory = inventoryOsvInputs(dir)): OsvScanRun {
  const result: OsvScanResult = { results: [] };
  const failures = new Map<string, string>();
  const execution: OsvExecutionReceipt = { inventorySha256: inventory.sha256, inputs: [] };
  for (const input of inventory.inputs.filter((entry) => entry.disposition === "selected")) {
    const receipt: OsvExecutionReceipt["inputs"][number] = { path: input.path, sha256: input.sha256, status: "failed" };
    execution.inputs.push(receipt);
    try {
      const bytes = readBytesInside(dir, join(dir, input.path));
      if (inputHash(bytes) !== input.sha256) throw new Error("selected lockfile changed after input inventory");
      const text = bytes.toString("utf8");
      let parsed: ReturnType<typeof parsePackageLock>;
      try {
        parsed = basename(input.path) === "pnpm-lock.yaml" ? parsePnpmLock(text) : basename(input.path) === "yarn.lock" ? parseYarnLock(text) : parsePackageLock(text);
      } catch (error) {
        // Only Harvey's own refusals are plain Errors; a parser's quotes the lockfile (GitLab#3712).
        if ((error as Error).constructor === Error) throw error;
        throw new Error("could not be parsed");
      }
      const inputGap = input.providerRefusal ?? (input.unresolvedPackages?.length
        ? `selected lockfile contains unresolved package versions: ${input.unresolvedPackages.join(", ")}`
        : parsed.unmatched > 0 || parsed.sourceComponents > 0 || parsed.components.length === 0
          // A pnpm entry installed from a source that records its version is a package the curated checks read, so it is
          // not an unresolved entry; osv-scanner is still not run on a lockfile that holds one (GitLab #2672).
          ? `selected lockfile has ${parsed.unmatched} unresolved entries and ${parsed.components.length - parsed.sourceComponents} resolved packages${parsed.sourceComponents > 0 ? `, and ${parsed.sourceComponents} installed from a git, tarball or file source that osv-scanner is not run on` : ""}; input completeness is not established`
          : undefined);
      if (inputGap) {
        receipt.status = "input-not-assessed";
        receipt.inputGap = { code: input.providerRefusal ? "provider-metadata-conflict" : input.unresolvedPackages?.length ? "unresolved-versions" : parsed.unmatched > 0 || parsed.sourceComponents > 0 ? "incomplete-parse" : "no-resolved-packages", unresolved: input.unresolvedPackages?.length ?? 0, unmatched: parsed.unmatched, ...(parsed.sourceComponents > 0 ? { sourceComponents: parsed.sourceComponents } : {}), resolved: parsed.components.length };
        receipt.reason = inputGap;
        failures.set(input.path, inputGap);
        continue;
      }
      let out: string;
      let providerInput = join(dir, input.path);
      let providerRoot: string | undefined;
      if (input.providerNormalization) {
        const normalized = normalizePnpmForOsv(text);
        if (normalized.normalizedEntries !== input.providerNormalization.normalizedEntries || normalized.normalizedSha256 !== input.providerNormalization.normalizedSha256) throw new Error("pnpm provider normalization differs from the inventoried receipt");
        providerRoot = mkdtempSync(join(tmpdir(), "harvey-osv-pnpm-"));
        providerInput = join(providerRoot, "pnpm-lock.yaml");
        writeFileSync(providerInput, normalized.text);
      }
      try {
        try {
          out = execFileSync("osv-scanner", ["--format", "json", "--all-packages", "--lockfile", providerInput], { encoding: "utf8", maxBuffer: 1024 * 1024 * 64 });
        } catch (err) {
          const e = err as { stdout?: string; code?: string; status?: number | null; signal?: string | null };
          if (e.code === "ENOENT") throw new Error("osv-scanner not found on PATH");
          // A status or a signal means it ran, so the lockfile's packages may have been asked of osv.dev.
          if (typeof e.status === "number" || e.signal) recordOsvRun(input, text);
          if (e.signal || e.status !== 1) {
            const how = e.code === "ENOBUFS" ? `report exceeded the 64 MiB stdout cap, killed by signal ${e.signal ?? "unknown"}` : e.signal ? `killed by signal ${e.signal}` : `exited with code ${e.status ?? "unknown"}`;
            throw new Error(`osv-scanner run did not complete (${how})`);
          }
          if (typeof e.stdout !== "string" || !e.stdout.trim()) throw new Error("osv-scanner exited 1 (vulnerabilities found) but printed no report");
          out = e.stdout;
        }
      } finally {
        if (providerRoot) rmSync(providerRoot, { recursive: true, force: true });
      }
      recordOsvRun(input, text);
      let raw: unknown;
      try { raw = JSON.parse(out); } catch { throw new Error("osv-scanner printed something other than its JSON report — treated as an incomplete run, never as a clean scan"); }
      validateOsvResult(raw);
      // The scanner's own package list is what it asked about, where the run finished; an entry with no version is not sent.
      recordEgress("osv-lockfile", ...(raw.results ?? []).flatMap((row) => (row.packages ?? []).flatMap((entry) => entry.package?.name && entry.package.version ? [packageIdentity(entry.package.name, entry.package.version)] : [])));
      const normalized: OsvScanResult = { ...raw, results: raw.results?.map((row) => {
        const sourcePath = row.source!.path!;
        const rebound = input.providerNormalization && (sourcePath === providerInput || sourcePath === basename(providerInput))
          ? input.path
          : isAbsolute(sourcePath) ? relative(dir, sourcePath) : sourcePath;
        return { ...row, source: { ...row.source, path: rebound } };
      }) };
      if ((normalized.results ?? []).some((row) => row.source?.path !== input.path)) throw new Error("OSV returned a source other than the selected input");
      const actual = new Set(examinedPackages(normalized, input.path, input.workspacePackages));
      const unexpected = [...actual].filter((identity) => !input.resolvedPackages?.includes(identity));
      if (unexpected.length) throw new Error(`OSV report contains package identities absent from selected input: ${unexpected.join(", ")}`);
      if (actual.size === 0) throw new Error("OSV --all-packages receipt returned no selected-lock package identities");
      result.results!.push(...normalized.results!);
      (result.inputReports ??= []).push({ path: input.path, metadata: Object.fromEntries(Object.entries(raw).filter(([key]) => key !== "results")) });
      receipt.status = "completed";
    } catch (error) {
      receipt.reason = error instanceof Error ? error.message : String(error);
      failures.set(input.path, receipt.reason);
    }
  }
  const assessment = assessmentFor(inventory, result, failures);
  validateOsvAssessment(assessment, result, inventory);
  return { result, assessment, execution, ...(failures.size ? { failure: [...failures].map(([path, reason]) => `${path}: ${reason}`).join("; ") } : {}) };
}


/** Publishing current artifacts requires completed live calls, not merely a nonzero finding count.
 * Static input gaps have a different cause from failed required calls. */
export function assertOsvExecution(assessment: OsvAssessment, execution?: OsvExecutionReceipt): void {
  if (!execution || execution.inventorySha256 !== assessment.inventory.sha256) throw new Error("OSV live execution receipt is missing or belongs to another input inventory");
  const selected = assessment.inventory.inputs.filter((input) => input.disposition === "selected");
  if (execution.inputs.length !== selected.length) throw new Error("OSV live execution receipt does not cover every selected input");
  for (const input of selected) {
    const rows = execution.inputs.filter((row) => row.path === input.path && row.sha256 === input.sha256);
    if (rows.length !== 1) throw new Error(`OSV live execution receipt has missing or duplicate input ${input.path}`);
    const row = rows[0]!;
    const invocation = assessment.invocations.find((item) => item.path === input.path && item.sha256 === input.sha256);
    if (!invocation) throw new Error(`OSV live execution receipt lacks an assessment for ${input.path}`);
    if (row.status === "failed") throw new Error(`OSV required live execution failed for ${input.path}: ${row.reason ?? "no reason supplied"}`);
    if (row.status === "input-not-assessed") {
      const gap = row.inputGap;
      const validGap = gap && gap.unresolved === (input.unresolvedPackages?.length ?? 0) && (
        gap.code === "unresolved-versions" ? gap.unresolved > 0
          : gap.code === "incomplete-parse" ? gap.unresolved === 0 && gap.unmatched + (gap.sourceComponents ?? 0) > 0
            : gap.code === "provider-metadata-conflict" ? input.providerRefusal !== undefined
              : gap.code === "no-resolved-packages" && gap.unresolved === 0 && gap.unmatched === 0 && gap.resolved === 0
      );
      if (!validGap) throw new Error(`OSV static input gap lacks its measured preflight condition for ${input.path}`);
      if (!row.reason || invocation.status !== "not-assessed" || invocation.examinedPackages.length) throw new Error(`OSV static input gap is inconsistent for ${input.path}`);
      continue;
    }
    if (row.status !== "completed") throw new Error(`OSV live execution status is invalid for ${input.path}`);
    const missing = invocation.unassessedPackages.filter((identity) => !invocation.ambiguousPackages.includes(identity));
    const unversioned = invocation.unversionedPackages.filter((name) => !input.workspacePackages?.includes(packageIdentity(name, "unresolved")));
    if (missing.length || unversioned.length || invocation.status === "not-assessed") throw new Error(`OSV required live execution has incomplete provider coverage for ${input.path}`);
  }
}

export interface OsvVulnerability {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  // OSV mandates `score` be a CVSS VECTOR STRING ("CVSS:3.1/AV:N/..."), never a number.
  severity?: { type?: string; score?: string }[];
  affected?: OsvAffected[];
  references?: { type?: string; url?: string }[];
  database_specific?: { cwe_ids?: string[]; severity?: string };
  withdrawn?: string;
}

// GitLab #1449: the function-level fields an OSV record may carry for an affected package. Go's vulndb
// records `ecosystem_specific.imports[].symbols`; some databases record `affected_functions` under
// `ecosystem_specific` or `database_specific`. MEASURED 2026-10-20: no npm advisory in the calibration
// or AoP lockfiles carries any of them, so for npm this is a path, not yet a population.
type OsvAffected = OsvAffectedPackage & {
  ecosystem_specific?: { imports?: { path?: string; symbols?: string[] }[]; affected_functions?: string[] };
  database_specific?: { affected_functions?: string[] };
};

const symbolList = (value: unknown): string[] => Array.isArray(value) ? [...new Set(value.filter((s): s is string => typeof s === "string" && s.trim() !== ""))] : [];

/** The vulnerable functions an OSV record names for `name`, per module, cited by the record's id. */
export function osvVulnerableFunctions(vuln: OsvVulnerability, name: string): NonNullable<Finding["vulnerableFunctions"]> {
  const out: NonNullable<Finding["vulnerableFunctions"]> = [];
  for (const affected of vuln.affected ?? []) {
    if (affected.package?.name !== name) continue;
    for (const entry of Array.isArray(affected.ecosystem_specific?.imports) ? affected.ecosystem_specific.imports : []) {
      const symbols = symbolList(entry?.symbols);
      if (symbols.length) out.push({ advisory: vuln.id ?? "unknown-id", module: typeof entry.path === "string" && entry.path ? entry.path : name, symbols });
    }
    const listed = symbolList([...symbolList(affected.ecosystem_specific?.affected_functions), ...symbolList(affected.database_specific?.affected_functions)]);
    if (listed.length) out.push({ advisory: vuln.id ?? "unknown-id", module: name, symbols: listed });
  }
  return out;
}

const OSV_SEVERITY_LABELS: Record<string, Severity> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MODERATE: "Medium", // GitHub's label for the CVSS "Medium" band
  MEDIUM: "Medium",
  LOW: "Low",
};

function severityFromScore(n: number): Severity {
  if (n >= 9) return "Critical";
  if (n >= 7) return "High";
  if (n >= 4) return "Medium";
  return "Low";
}

// #1063: this used to read `severity[].score`, which OSV mandates be a CVSS VECTOR STRING —
// `Number("CVSS:3.1")` is NaN, so EVERY dependency CVE fell through to the Medium default.
// MEASURED 2026-07-26 by regenerating dry-run/findings.json: all 35 DEP-OSV rows were Medium; the
// fix re-spread them to 1 Critical / 15 High / 16 Medium / 3 Low — 19 of 35 had been misrated.
// The two fields osv-scanner actually emits in a
// machine-readable severity form are used instead, per-vulnerability label first because a
// group's `max_severity` is the maximum over every aliased id in that group.
// `basis` is undefined when the advisory carried neither — the caller must say so rather than
// let an unrated advisory look like a rated Medium, which is the defect this fixed.
//
// GitLab #1522: an OSV malicious-package record (`MAL-` id, from the OpenSSF malicious-packages
// feed) carries no severity at all, so it fell to the Medium default while GitHub's records for the
// same flatmap-stream@0.1.1 read Critical. A MAL record is not a flaw in a package but the finding that
// the published package IS malware, so an unrated one is Critical, and the basis says why.
const MALICIOUS_PACKAGE_BASIS = "Harvey's rating for an OSV malicious-package (MAL-) record, which carries no severity of its own: the record states this published package version is malware, so installing it runs attacker-controlled code";

export function resolveOsvSeverity(
  label: string | undefined,
  groupMaxSeverity: string | undefined,
  advisory?: string,
): { severity: Severity; basis?: string } {
  const upper = label?.toUpperCase();
  const mapped = upper ? OSV_SEVERITY_LABELS[upper] : undefined;
  if (mapped) return { severity: mapped, basis: `the advisory's own ${upper} rating` };
  const n = Number(groupMaxSeverity);
  if (groupMaxSeverity && !Number.isNaN(n)) {
    return { severity: severityFromScore(n), basis: `osv-scanner's CVSS base score ${groupMaxSeverity} for this advisory group` };
  }
  if (advisory?.startsWith("MAL-")) return { severity: "Critical", basis: MALICIOUS_PACKAGE_BASIS };
  return { severity: "Medium" };
}

// GitLab #1522: OSV publishes a malicious package under its own MAL- id AND, often, GitHub's GHSA ids,
// with no alias or `related` link between them (MEASURED 2026-10-30: MAL-2025-20690, GHSA-mh6f-8j2x-4483
// and GHSA-9x64-5r7x-2q53 all describe flatmap-stream@0.1.1 and none names another). Each stays a row,
// since each is a distinct record a client can look up, but a MAL row names the other advisories
// matched against the same package version, so the rows read as one malicious package.
export function relateMaliciousRecords(rows: readonly { finding: Finding; advisory: string }[]): void {
  for (const row of rows) {
    if (!row.advisory.startsWith("MAL-")) continue;
    const others = rows.filter((other) => other !== row);
    if (others.length === 0) continue;
    row.finding.impact += ` The same ${row.finding.dependency ?? "package"} version is also matched by ${others.map((other) => `${other.advisory} (${other.finding.severity})`).join(", ")}: every one of these rows concerns this one malicious package, so removing it resolves them together.`;
  }
}

// #512: when osv-scanner cannot run at all (binary missing, crash with no report), the CVE pass
// must degrade to this disclosure — previously it degraded to an empty result, which read as
// "zero vulnerable dependencies" in every deliverable. Same contract as M5-00/M7L-00/M8-00.
export function osvUnavailableFinding(reason: string | OsvAssessment): Finding {
  const assessment = typeof reason === "string" ? undefined : reason;
  const gaps = assessment ? [
    ...assessment.invocations.filter((input) => input.status !== "assessed").map((input) => {
      const missing = input.unassessedPackages.length ? `${input.unassessedPackages.length - input.ambiguousPackages.length} resolved packages absent from provider output${input.ambiguousPackages.length ? `; ${input.ambiguousPackages.length} workspace/third-party origins ambiguous` : ""}` : `${input.unversionedPackages.length} provider packages lack resolved versions`;
      return `${input.path}: ${input.status === "not-assessed" ? (input.reason ?? "provider examination incomplete").split(/\.\s/)[0]!.slice(0, 160) : missing}`;
    }),
    ...assessment.inventory.inputs.filter((input) => ["unsupported", "unselected", "missing-input"].includes(input.disposition)).map((input) => `${input.path}: ${input.disposition === "unselected" ? "alternate tree not assessed" : input.disposition === "missing-input" ? (UNREADABLE_MANIFEST_REASON.exec(input.reason ?? "") ? `manifest ${UNREADABLE_MANIFEST_REASON.exec(input.reason ?? "")![1]}, dependencies not read` : "no supported resolved input") : "unsupported format"}`),
    ...assessment.invocations.filter((input) => input.notApplicablePackages.length).map((input) => `${input.path}: ${input.notApplicablePackages.length} workspace package/link records excluded from third-party examination`),
  ] : [];
  const summary = gaps.length ? `${gaps.slice(0, 3).join("; ")}${gaps.length > 3 ? `; ${gaps.length - 3} more input gaps` : ""}` : "no applicable Node lockfile population";
  return {
    id: "DEP-OSV-00",
    title: assessment ? `Dependency-CVE assessment ${assessment.status} — ${summary}` : "Dependency-CVE scan (osv-scanner) did not run",
    severity: "Info",
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable dependency — coverage not assessed",
    location: "(repo-wide)",
    status: "Open",
    evidence: assessment ? `${assessment.reason} ${assessment.provenance} Falsifier: ${assessment.falsifier}` : `osv-scanner failed to run: ${reason}`,
    impact: (assessment ? `${assessment.reason} ` : "") + (assessment?.status === "not-applicable" ? "This prepared target has no applicable Node dependency population; no dependency examination is claimed." : assessment?.status === "assessed" ? "Third-party registry dependency assessment excludes the named first-party workspace metadata and links." : "Lockfile CVE coverage is incomplete for the named inputs; this is not a finding of zero vulnerable dependencies. Curated checks have their own scope, and a manifest with no lockfile has its declared ranges checked against OSV separately: DEP-OSVQ- rows, with DEP-OSVQ-00 naming any declared dependency not checked."),
    fix: assessment ? "Resolve the named unsupported, unselected or missing-input boundaries and re-run the selected inputs with osv-scanner --all-packages. A target with no applicable ecosystem needs no Node lockfile." : "Install osv-scanner on the scanning machine (see this file's header) and re-run the scan.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// Advisory `details` is Markdown and can run to several thousand characters (MEASURED 2026-07-26:
// 13,729 and 2,850 on two axios advisories). Take the first prose paragraph — the part that says
// what the vulnerability actually does — skipping the GitHub advisory template's leading
// "### Summary" heading and any fenced repro code, and fall back to the one-line summary, which is
// all Harvey used to have. The full text stays one click away behind the advisory link.
const OSV_IMPACT_CHARS = 600;

export function osvImpact(vuln: OsvVulnerability): string {
  const paragraph = (vuln.details ?? "")
    .split(/\n\s*\n/)
    .map((p) => p.trim())
    .find((p) => p.length > 0 && !p.startsWith("#") && !p.startsWith("```"));
  if (!paragraph) return upstreamRefs(vuln.summary ?? "Known vulnerability in a resolved dependency version.", vuln);
  const body = paragraph.length > OSV_IMPACT_CHARS ? `${paragraph.slice(0, OSV_IMPACT_CHARS).trimEnd()}…` : paragraph;
  return upstreamRefs(vuln.summary && !body.startsWith(vuln.summary) ? `${vuln.summary} — ${body}` : body, vuln);
}

// GitLab #1407: a bare "#N" in client-facing text reads as a Harvey issue. In advisory text it is the
// vendor repository's issue or pull request (MEASURED 2026-10-23: GHSA-m7pr-hjqh-92cm's details cite
// "(#10661)", axios's PR), so it is written owner/repo#N when a reference names the GitHub repository
// and "upstream issue N" when none does. Applied to the advisory summary and narrative only.
export function upstreamRefs(text: string, vuln: OsvVulnerability): string {
  const repo = (vuln.references ?? []).map((reference) => /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[/?#]|$)/.exec(reference.url ?? "")?.[1]).find((match) => match !== undefined);
  return text.replace(/(^|[^\w/#])#(\d+)\b/g, (_whole, lead: string, number: string) => `${lead}${repo ? `${repo}#${number}` : `upstream issue ${number}`}`);
}

interface OsvEmittedRepresentatives {
  entries: readonly { source: string; sourceSha256: string; name: string; version: string; finding: Finding }[];
  record: (representativeId: string, reason: string) => void;
}

/** The text of an OSV source lockfile by its report path, or undefined when reading it fails. */
type OsvLockfileReader = (source: string) => string | undefined;

/** Reads a selected lockfile for the tier rule's source check, only while its bytes are still the
 *  ones the assessment recorded osv-scanner examining. */
export function osvLockfileReader(dir: string, assessment: OsvAssessment): OsvLockfileReader {
  return (source) => {
    const input = assessment.invocations.find((invocation) => invocation.path === source);
    if (!input) return undefined;
    try {
      const bytes = readBytesInside(dir, join(dir, source));
      return inputHash(bytes) === input.sha256 ? bytes.toString("utf8") : undefined;
    } catch {
      return undefined;
    }
  };
}

// `lockfiles` and `registry` are required: the tier rule needs each entry's recorded integrity hash
// (src/scan/lockfile-artifact-source.ts) and the npm registry's published one to compare it with
// (src/scan/registry-integrity.ts, GitLab #1544). A lockfile it fails to read, a lookup that fails,
// or a run with no registry source keeps the rows at review.
export async function parseOsvFindings(result: OsvScanResult, lockfiles: OsvLockfileReader, registry: RegistryIntegrityInput, represented?: OsvEmittedRepresentatives): Promise<Finding[]> {
  const findings: Finding[] = [];
  const sources = new Map<string, Map<string, ArtifactEvidence[]> | undefined>();
  const artifactOf = async (source: string | undefined, name: string, version: string): Promise<ArtifactProvenance> => {
    if (!source) return { gap: "reported without a source lockfile, so what it installs is not established" };
    if (!sources.has(source)) {
      const text = lockfiles(source);
      sources.set(source, text === undefined ? undefined : lockfileArtifactSources(source, text));
    }
    const entries = sources.get(source);
    if (!entries) return { gap: "in a lockfile Harvey could not read or parse, so what it installs is not established" };
    const evidence = entries.get(`${name}@${version}`);
    if (!evidence) return { gap: "not found as an entry of that lockfile, so what it installs is not established" };
    return registryArtifactProvenance(evidence, name, version, registry);
  };
  // One provenance answer per source/package/version, resolved up front so the registry is asked
  // once per identity rather than once per advisory.
  const artifacts = new Map<string, ArtifactProvenance>();
  const artifactKey = (source: string | undefined, name: string, version: string): string => JSON.stringify([source ?? null, name, version]);
  const pending = new Map<string, [string | undefined, string, string]>();
  for (const src of result.results ?? []) {
    for (const pkg of src.packages ?? []) {
      if (pkg.package?.version === "" || !(pkg.vulnerabilities ?? []).some((vuln) => !vuln.withdrawn)) continue;
      const name = pkg.package?.name ?? "unknown package";
      const version = pkg.package?.version ?? "unknown version";
      pending.set(artifactKey(src.source?.path, name, version), [src.source?.path, name, version]);
    }
  }
  await Promise.all([...pending].map(async ([key, [source, name, version]]) => { artifacts.set(key, await artifactOf(source, name, version)); }));
  for (const src of result.results ?? []) {
    for (const pkg of src.packages ?? []) {
      const name = pkg.package?.name ?? "unknown package";
      const version = pkg.package?.version ?? "unknown version";
      if (version === "") continue; // Unversioned provider rows are disclosed by the input assessment.
      const packageRows: { finding: Finding; advisory: string }[] = [];
      for (const vuln of pkg.vulnerabilities ?? []) {
        // As in manifest-osv.ts: a withdrawn advisory is OSV retracting it, so it never becomes a row.
        if (vuln.withdrawn) continue;
        const id = vuln.id ?? "unknown-id";
        const ids = new Set([id, ...(vuln.aliases ?? [])]);
        const representative = represented?.entries.find((entry) =>
          entry.source === src.source?.path && entry.name === name && entry.version === version &&
          entry.finding.dependency === name && entry.finding.taxonomy === "Known-vulnerable dependency" &&
          [...curatedAdvisoryIds(entry.finding.id)].some((advisory) => ids.has(advisory)));
        if (representative) {
          represented!.record(representative.finding.id, `OSV also matched ${id}${vuln.aliases?.length ? ` (aliases: ${vuln.aliases.join(", ")})` : ""} against npm:${name}@${version} from ${representative.source} (input SHA-256 ${representative.sourceSha256}). This exact source/package/version/advisory occurrence is represented by this emitted ${representative.finding.id} finding, so the duplicate OSV row is not delivered separately.`);
          continue;
        }
        const group = pkg.groups?.find((g) => g.ids?.includes(id));
        const { severity, basis } = resolveOsvSeverity(vuln.database_specific?.severity, group?.max_severity, id);
        const rating = basis
          ? ` Rated ${severity} from ${basis}.`
          : ` This advisory carried NO machine-readable severity (no database_specific.severity, no group max_severity), so ${severity} is Harvey's default, not the advisory's rating — treat the rating as unknown and check ${id} by hand.`;
        // #1079: every one of these came out of the tool and was thrown away. The fixed version is
        // the difference between a remediation an engineer can act on and "upgrade past the
        // vulnerable range"; the CWE is what #455 routes tickets on, and no DEP-OSV row carried one.
        const remediation = osvRemediation(name, version, id, vuln.affected, pkg.package?.ecosystem);
        const fixedVersions = remediation.fixedVersions;
        // GitLab #1509/#1544: every osv-scanner row is lockfile-resolved, so the tier turns on whether
        // the entry is the registry's artifact by content, and on the advisory's range.
        const tier = osvMatchTier({ kind: "lockfile", path: src.source?.path ?? "the lockfile", artifact: artifacts.get(artifactKey(src.source?.path, name, version))! }, name, version, id, vuln.affected, pkg.package?.ecosystem);
        const cwe = vuln.database_specific?.cwe_ids;
        const advisoryLinks = (vuln.references ?? [])
          .filter((r) => r.type === "ADVISORY" && r.url)
          .map((r) => r.url as string)
          .slice(0, 3);
        findings.push(
          mechanicalFinding({
            // #1175: the id used to be the advisory alone. OSV routinely reports one advisory
            // (e.g. a monorepo-wide dependency) against MULTIPLE packages — id-ing on the advisory
            // alone collided for the second package and validateFindings' unique-id check refused
            // to export the whole document. name+version make the id unique per affected instance
            // while staying stable for a genuine repeat of the same advisory/package/version, which
            // still collapses in dedupeFindings (byte-identical content, not just a matching id).
            id: `DEP-OSV-${id}-${name}@${version}${src.source?.path && !isAbsolute(src.source.path) && src.source.path.includes("/") ? `#${src.source.path}` : ""}`,
            // The summary stays in the title — it is the one line that says what the vuln IS. The
            // #1079 defect was that it was ALSO the impact; the fix is to give impact real content
            // (osvImpact below), not to strip the title down to an advisory id.
            title: `${name}@${version}: ${upstreamRefs(vuln.summary ?? id, vuln)}${fixedVersions.length > 0 ? ` (advisory fix boundaries: ${fixedVersions.join(" / ")})` : ""}`,
            severity,
            category: "Dependency CVE",
            taxonomy: "Known-vulnerable dependency",
            location: `${src.source?.path ?? "lockfile"} (${name}@${version})`,
            dependency: name,
            fixedBoundaries: fixedVersions.map((fixed) => ({ package: name, version: fixed })),
            ...(remediation.affectedRange ? { affectedRange: remediation.affectedRange } : {}),
            vulnerableFunctions: osvVulnerableFunctions(vuln, name),
            ...(cwe?.length ? { cwe } : {}),
            evidence:
              `OSV-Scanner matched ${id}${vuln.aliases?.length ? ` (aliases: ${vuln.aliases.join(", ")})` : ""} against ${name}@${version}.${rating}` +
              (fixedVersions.length > 0 ? ` The advisory reports fixed-event boundaries at ${fixedVersions.join(" / ")}. These boundaries alone do not establish a safe upgrade; the remediation checks the complete affected-version set.` : " The advisory names no fixed version.") +
              // Before the links: the review queue reads "Advisory: <links>." off the END of the evidence.
              tier.sentence +
              (advisoryLinks.length > 0 ? ` Advisory: ${advisoryLinks.join(", ")}.` : ""),
            // The one-line summary was being used as BOTH title and impact while `details` — the
            // advisory's actual narrative — was discarded. Prefer details, capped: it runs to
            // several thousand characters and the report renders it inline.
            impact: osvImpact(vuln),
            fix: remediation.fix,
            precisionTier: tier.tier,
          }),
        );
        packageRows.push({ finding: findings.at(-1)!, advisory: id });
      }
      relateMaliciousRecords(packageRows);
    }
  }
  return findings;
}

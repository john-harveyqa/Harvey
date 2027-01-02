// Findings schema for the audit deliverable. report-template/render.mjs consumes
// this shape; validate an engagement's findings.json here before rendering.

import { brokenSourceHoldsCredential, maskSourceTokens, sourcePartTokenLike, TOKEN_MASK } from "./sbom.js";
import { hideDottedPasswdUntilStable } from "./secret-redact.js";
import { completenessStatement, deriveCompleteness, headlineClaimsCompletion, mayDeclareWithinBudget, WITHIN_BUDGET_PRODUCERS } from "./audit-completeness.js";
import { findingsAdmissionDecisions } from "./findings-boundary.js";
import { assessmentErrors, baselineIntegrityErrors, conservationIntegrityErrors, contentIdentity, populationSummary } from "../report-template/dispositions.mjs";
import { machinePathRefusals, RUN_PATH_PASS } from "./machine-paths.js";
import { isMaskedForm } from "./scan/target-path-identity.js";
import { residualScopeDisclosures, residualScopeErrors, type ResidualScopeInventory } from "./residual-scope.js";
import { validateReadinessDiffV1 } from "./audit-diff.js";
import { validateReadinessDeliveryV1, type ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import { validateJourneyCoverageV1, type JourneyCoverageV1 } from "./journey-grade-schema.js";
import { validateEffectivenessSectionV1, type EffectivenessSectionV1 } from "./effectiveness-report.js";
import { assertReadinessBuiltBundlePreservedV1, reconcileReadinessBuiltBundleFindingsV1, validateReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";

export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"] as const;
export const CONFIDENCES = ["Confirmed", "Likely", "Review", "N/A"] as const;
// Mechanical precision is separate from independent disposition review. Even a high-precision
// secret/advisory/rule result needs attributable review before it becomes a confirmed defect.
export const PRECISION_TIERS = ["high", "review"] as const;

// Per-module coverage ledger carried into the deliverable (#349/#312). Derived by run-audit from
// what each probe reported — never hand-typed. Its presence is what lets the report tell a module
// that ran and found nothing (status "ran", no reason) from one that never ran (a non-"ran" status
// WITH a reason). Without it, both collapse into the same silence, which reads as a clean bill of
// health for a module that was never assessed — the exact inversion the coverage guard exists to
// prevent.
export const COVERAGE_STATUSES = ["ran", "partial", "requires-live-run"] as const;

// #682: a partial row's sub-status. "sub-step-blocked" flags a module marked `partial` because one
// sub-step was BLOCKED (crashed / could not run) while a sibling sub-step COMPLETED and surfaced
// findings — so the reader can tell "we ran part of this and here's what we found" apart from a
// requires-live-run that produced nothing. Set by the probe (M8's test-intent tier survives a
// blocked Stryker run — the #623 silent drop this closes); absent ⇒ an ordinary row.
export const SUB_STATUSES = ["sub-step-blocked"] as const;

// Engagement baseline diff (#457). A finding's standing relative to the prior audit of the same
// client: "persistent" (matched by identity in both), "new" (only this run), "resolved" (only the
// prior run). Set by src/audit-diff.ts, never hand-typed. Absent ⇒ no baseline was supplied.
export const BASELINE_STATUSES = ["new", "persistent", "resolved", "unresolved", "checkpoint", "tool-change", "scope-change", "incompatible"] as const;

export type FindingDisposition = "confirmed" | "actionable" | "pending-review" | "false-positive" | "inventory" | "superseded" | "not-applicable";
export interface FindingAssessment {
  disposition: FindingDisposition;
  evidenceKind: "scanner" | "source-review" | "runtime" | "inventory" | "historical" | "scope";
  reviewStatus: "unreviewed" | "reviewed";
  sourceScope: "current" | "historical" | "unknown";
  reason: string;
  review?: { reviewer: string; evidence: string[] };
  supersededBy?: { artifact: string; reason: string };
}

export interface AuditContext {
  engagementId: string;
  kind: "client-audit" | "same-run-checkpoint";
  target: { id: string; revision: string };
  producerVersions: Record<string, string>;
  /** Exact assessed scope to canonical [producer name, version] identities. */
  producerAssignments?: Record<string, string[]>;
  schemaVersion: string;
  assessedScope: string[];
  scopeComplete: boolean;
  limitations?: string[];
  provenance?: {
    schema: 1;
    kind: "fresh-execution";
    target: { contentSha256: string; gitRevision?: string; complete: boolean; stable: boolean };
    engine: { contentSha256: string; complete: boolean; stable: boolean };
    configurationSha256: string;
    inputBindings: { role: string; identity: string; sha256: string; complete: boolean }[];
    moduleObservations: { module: string; instance: string; status: "examined" | "not-assessed" | "legacy"; unitsExamined: number; scope: string; reason?: string }[];
    observedScopesSha256?: string;
    commandReceiptSha256: string[];
    producerIdentityComplete: boolean;
    retainedBindingSha256?: string;
  };
}

export interface IdentityMigration {
  priorContentKey: string;
  currentContentKey: string;
  reason: string;
  reviewedBy: string;
}

// #874: how reachable a known-vulnerable dependency is IN THIS CODEBASE, at import granularity.
// Orders the CVE list and justifies each row; deliberately NOT an exploitability claim (see
// src/scan/dep-reachability.ts). "not-assessed" exists so an unmeasured row is never presented as
// the least urgent one.
export const REACHABILITY_STATUSES = ["imported", "declared-not-imported", "transitive-only", "not-assessed"] as const;

// #1910: finding-producing code can emit a client defect, a coverage disclosure, or a typed
// not-assessed row. Effectiveness metrics must keep those populations separate: counting a scope
// row as a detected defect inflates recall, while dropping it erases an assessment gap. This is the
// shared classifier used by the versioned producer inventory; individual mixed producers may
// override a family explicitly when an id/taxonomy pattern carries both shapes (M10-VS is one).
export const FINDING_FAMILY_KINDS = ["finding", "coverage-disclosure", "not-assessed"] as const;

export type Severity = (typeof SEVERITIES)[number];
export type Confidence = (typeof CONFIDENCES)[number];
export type PrecisionTier = (typeof PRECISION_TIERS)[number];
export type CoverageStatus = (typeof COVERAGE_STATUSES)[number];
export type SubStatus = (typeof SUB_STATUSES)[number];
export type BaselineStatus = (typeof BASELINE_STATUSES)[number];
export type ReachabilityStatus = (typeof REACHABILITY_STATUSES)[number];
export type FindingFamilyKind = (typeof FINDING_FAMILY_KINDS)[number];

export function findingFamilyKind(input: { id: string; taxonomy: string }): FindingFamilyKind {
  const text = `${input.id} ${input.taxonomy}`.toLowerCase();
  const taxonomy = input.taxonomy.toLowerCase();
  if (/not[- ]assessed|not applicable|not-applicable|\bn\/a\b/.test(text)) return "not-assessed";
  // "tenant scope" and "authorization scope" are ordinary defect language. Only explicit
  // coverage/scope-row wording denotes a disclosure; a bare occurrence of "scope" must not turn
  // BOLA, cache-key, or background-job findings into coverage rows.
  if (
    /\bcoverage\b|\bscope disclosure\b|(?:^|\s)[—:-]\s*scope(?:\b|$)|\bunavailable\b|did not run|not collected|not-collected/.test(taxonomy)
  ) return "coverage-disclosure";
  return "finding";
}

export interface DependencyReachability {
  status: ReachabilityStatus;
  rank: number; // sort key, lower = look at this first
  files?: string[]; // the importing files, when status is "imported"
  // Shown to the client verbatim. States the limit of the signal as well as the signal — a
  // "not imported" row that did not say "this de-prioritizes, it does not clear" would be read
  // as a clearance we have not earned.
  justification: string;
}

// #1049: why a finding's severity is what it is, when M10's data map moved it. Set at assembly time
// (src/data-class-escalation.ts) on any finding whose location/title names a table M10 classified as
// holding PII/PHI/PCI. `escalatedFrom` is present ONLY when the severity was actually raised — a
// match that did not escalate still carries the classes, so the reader sees the data context either
// way. The join only ever raises: a benign table is never evidence a finding is less serious.
export interface DataClassMatch {
  table: string;
  categories: string[]; // PII / SENSITIVE_PII / PHI / PCI / SECRET
  infotypes: string[]; // EMAIL, DOB, US_SSN, …
  escalatedFrom?: Severity;
  // Shown verbatim in the deliverable — a higher severity the client cannot trace back to a table
  // and a data class is an assertion, not a finding.
  reason: string;
}

// GitLab #3037: what a coverage notice does to the module it sits on. The producer that emits the notice declares it,
// from what it measured on this run (src/coverage-notices.ts holds the one derivation every consumer reads):
//   method-limit    what a fully executed method does not establish, whatever this run did; a method note, no status effect.
//   optional-scope  scope present in this target that this run left out; the module stays `ran` and the report lists the
//                   item as "not assessed in this run".
//   core-not-run    a step that did not run, or a population that was not assessed; the module reads `partial`.
//   not-applicable  a feature or layer the audited app does not hold (no migrations, no invitation or share features, no
//                   served app to measure); the module stays `ran` and the report lists the item as "not applicable to this app".
//                   Declare it only from a fact the producer measured that the layer is absent from the target. Never from the
//                   row's id or name, and not when Harvey has no such check, the step failed, or absent and not run look the same to
//                   the producer: those are `core-not-run` (or undeclared). It is not a way to quiet a gap.
// A notice that declares nothing keeps the behaviour it had before the field existed, until its producer is migrated.
export const COVERAGE_CLASSES = ["method-limit", "optional-scope", "core-not-run", "not-applicable"] as const;
export type CoverageClass = (typeof COVERAGE_CLASSES)[number];

// A notice attached to a coverage row: only the classes that have an effect on how the row reads.
export interface CoverageNotice {
  id?: string;
  text: string;
  class: "optional-scope" | "core-not-run" | "not-applicable";
}

export interface CoverageRow {
  module: string; // "M1".."M11"
  name: string;
  status: CoverageStatus;
  // Why the module fell short. Required for anything but a clean "ran": an unexplained gap is
  // indistinguishable from a silent skip.
  reason?: string;
  // What actually executed (command, tier).
  detail?: string;
  // GitLab #2983: limits of the method, shown beside the row. A row whose every applicable tier executed
  // reads `ran` and carries them here; a tier that did not run or a population not examined is a `reason`.
  notes?: string[];
  // GitLab #3037: coverage notices on this module, apart from the method notes above.
  notices?: CoverageNotice[];
  // #506: which app/Supabase project this row covers, on a monorepo per-app/per-DB tier. Absent ⇒
  // a whole-target row.
  instance?: string;
  // #682: on a `partial` row, "sub-step-blocked" means a sub-step was blocked while a sibling ran
  // and surfaced findings — the renderer badges it distinctly from a partial that produced nothing.
  subStatus?: SubStatus;
}

// #825: an applicable remediation for a finding — the paid-tier upgrade of the prose `fix` into a
// mergeable unified diff. INERT / for-review: Harvey never auto-applies it (mirrors the security
// /patch skill's human-review posture). Only a mechanically-verified fix is ever attached to a
// ticket (src/trackers/fix-diff.ts verifySuggestedFix) — an unverified proposal is dropped, not
// filed. Populated by a paid-tier pass (the M6 verdict / M7 triage / M8 mutant-kill pass that
// already has an LLM/human in the loop), never by the deterministic scan.
export interface SuggestedFix {
  diff: string; // git-apply-compatible unified diff
  verified: boolean; // applies cleanly (+ effect confirmed where a ground-truth check exists)
  verification?: string; // how it was verified, surfaced in the ticket body
}

export interface DependencyRangeEvidence {
  schemaVersion: 1;
  examined: number;
  matched: number;
  distinctSpecifications: number;
  displayedSpecifications: number;
  /** Complete matching population; report prose is a bounded projection of this JSON artifact. */
  edges: {
    identity: string;
    source: string;
    format: string;
    sourceVersion: string;
    ownerPath: string;
    ownerName: string;
    ownerVersion?: string;
    name: string;
    range: string;
    section: "dependencies" | "devDependencies" | "optionalDependencies";
    direct: boolean;
    redacted: boolean;
  }[];
}

export type DependencyMetadataOutcomeStatus =
  | "local-manifest"
  | "lockfile"
  | "registry"
  | "cache"
  | "missing-local-license"
  | "private-unpublished"
  | "registry-not-found"
  | "registry-access-denied"
  | "network-denied"
  | "malformed-metadata"
  | "unsupported-install-script"
  | "unresolved-identity";

/** Complete dependency-metadata receipt; report prose is only a bounded projection. */
export interface DependencyMetadataEvidence {
  schemaVersion: 1;
  population: number;
  processed: number;
  cacheHits: number;
  registryRequests: number;
  complete: boolean;
  outcomes: {
    coordinate: string;
    status: DependencyMetadataOutcomeStatus;
    provenance: string;
    license?: string;
    hasInstallScript?: boolean;
    installScriptAssessment: "present" | "absent" | "unsupported";
    detail?: string;
  }[];
}

/**
 * refs #1412: the dependency advisory review queue (DEP-REVIEW-00) as structured data. The row's
 * evidence is a ~36 KB prose projection of this; tooling and re-audit diffs read this instead.
 * `functionDataCoverage` measures the reachability limit: only a group with recorded
 * vulnerable-function data can ever reach "proven-reachable".
 *
 * GitLab #1449: function data has three sources, each tagged on the group, and the coverage counts
 * each. Only `harvey-curated-trigger-specs` models the trigger ARGUMENT, so only it can prove a group
 * reachable; the other two name the vulnerable functions, which narrows an import to its call sites
 * but leaves the group unresolved.
 *   harvey-curated-trigger-specs        symbols, trigger argument and mitigation, curated by Harvey
 *   harvey-curated-advisory-functions   symbols the advisory's own text names, cited by its URL
 *   osv-ecosystem-specific              symbols from the OSV record (`ecosystem_specific.imports[].symbols`,
 *                                       `affected_functions`), cited by the OSV id
 */
export type DependencyReviewScopeState = "proven-reachable" | "proven-out-of-scope" | "unresolved";
export const FUNCTION_DATA_SOURCES = ["harvey-curated-trigger-specs", "harvey-curated-advisory-functions", "osv-ecosystem-specific"] as const;
export type FunctionDataSource = typeof FUNCTION_DATA_SOURCES[number];
export interface DependencyReviewQueueEvidence {
  schemaVersion: 1;
  functionDataCoverage: { advisoryGroupsWithFunctionData: number; advisoryGroups: number; bySource: Record<FunctionDataSource, number> };
  groups: {
    id: string;
    aliases: string[];
    packages: string[];
    instances: { findingId: string; package: string; version: string; source: string; devOnly: boolean | "unknown" }[];
    functionData:
      | { source: "harvey-curated-trigger-specs"; symbols: string[]; trigger: string }
      | { source: "harvey-curated-advisory-functions" | "osv-ecosystem-specific"; symbols: string[]; citation: string }
      | { source: "none" };
    scopes: Record<"production" | "build" | "test", { state: DependencyReviewScopeState; reason: string; importers: string[]; missingEvidence?: string; test?: string }>;
  }[];
}

/** Match consumer trimming and WHATWG's removal of URL tabs/newlines and edge C0 controls. */
export function normalizeDependencyUrlInput(range: string): string {
  const value = range.replace(/[\t\r\n]/g, "").trim();
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) <= 0x20) start++;
  while (end > start && value.charCodeAt(end - 1) <= 0x20) end--;
  return value.slice(start, end);
}

function redactStandaloneDependencyUrl(range: string): string {
  const normalized = normalizeDependencyUrlInput(range);
  const gitPrefix = /^git\+/i.exec(normalized)?.[0] ?? "";
  let input = normalized.slice(gitPrefix.length);
  const malformed = "[redacted malformed dependency URL]";
  // SCP syntax has no URL authority delimiter. Reject ambiguous extra userinfo rather than
  // treating it as a repository path that can bypass URL credential projection.
  if (/^git@/i.test(input)) {
    const scp = /^git@([^/:@?#\s]+):([^@?#]+)([?#].*)?$/i.exec(input);
    if (!scp) return malformed;
    input = `ssh://git@${scp[1]}/${scp[2]}${scp[3] ?? ""}`;
  }
  const relative = /^[/\\]{2}/.test(input);
  let projected = range;
  if (relative || /^(?:https?|ssh|git|ftp|ftps|file):|^[a-z][a-z0-9+.-]*:[/\\]/i.test(input)) {
    try {
      const url = new URL(relative ? `https:${input}` : input);
      if (!url.host && url.protocol !== "file:") return malformed;
      const credentials = Boolean(url.username || url.password);
      if (credentials || url.search || /[=&]/.test(url.hash)) {
        url.username = "";
        url.password = "";
        // Serialize the parsed authority: regex replacement on the input misses WHATWG's
        // backslash/four-slash normalization and can leave credentials in the host spelling.
        const safe = credentials ? url.href.replace(`${url.protocol}//`, `${url.protocol}//[redacted]@`) : url.href;
        projected = relative ? safe.slice(url.protocol.length) : `${gitPrefix}${safe}`;
      }
    } catch { return malformed; }
  }
  return projected
    .replace(/\?[^#]*/g, "?[redacted]")
    .replace(/#[\s\S]*[=&][\s\S]*/g, "#[redacted]");
}

// A specifier that starts as a source: a scheme the structural strip reads, a protocol-relative URL, or npm's `owner/repo` shorthand.
const WHOLE_SOURCE_SPEC = /^(?:(?:git\+|git:|git@|ssh:|https?:|file:|link:|portal:|workspace:|github:|gitlab:|bitbucket:|gist:)|[/\\]{2}|[\w.-]+\/[\w.-]+(?:#|$))/i;

/**
 * URL credentials and query values must not enter prose or the nested range artifact. GitLab #2709: what this prints for a
 * value that is wholly a source is what it always printed, with the host labels and last path segment masked by the one
 * rule of src/sbom.ts (maskSourceTokens) and an http(s) tarball URL of two or more path segments printed as host,
 * ellipsis and file name, as the lockfile strip prints it, so a token in any of its path segments is not printed. A tag or
 * branch fragment, an scp-style address and a registry range print as before.
 *
 * The validator refuses a document whose stored range this would print differently (GitLab#2971), so what a first print turns into another source (an
 * empty query, an address a mask uncovers) is printed again until it stays the same.
 */
export function redactDependencyRange(range: string): string {
  return hideDottedPasswdUntilStable(range, printUntilStable, TOKEN_MASK);
}

function printUntilStable(range: string): string {
  let printed = printDependencyRange(range);
  for (let round = 0; round < MAX_PRINT_ROUNDS; round++) {
    const again = printDependencyRange(printed);
    if (again === printed) return printed;
    printed = again;
  }
  return TOKEN_MASK;
}

const MAX_PRINT_ROUNDS = 5;
function printDependencyRange(range: string): string {
  // GitLab#2971: asked before the URL is serialized, which deletes the tab or line break between a credential word and its value.
  if (brokenSourceHoldsCredential(range)) return TOKEN_MASK;
  const redacted = redactCredentialsInDependencyRange(range);
  return WHOLE_SOURCE_SPEC.test(normalizeDependencyUrlInput(range)) ? maskSourceTokens(redacted) : redacted;
}

function redactCredentialsInDependencyRange(range: string): string {
  const projected = redactStandaloneDependencyUrl(range);
  // Owner metadata may wrap URLs in prose or embed another URL in a path/fragment.
  // Match authority boundaries before applying the standalone URL projection.
  const authorities = /((?<![a-z0-9+.-])(?:git\+)*(?:[a-z][a-z0-9+.-]*:[/\\]+|(?:https?|ssh|git|ftp|ftps|file|github|gitlab|bitbucket):)|git@|[/\\]{2,})([^/\\?#]*)/gi;
  for (const match of normalizeDependencyUrlInput(projected).matchAll(authorities)) {
    const scheme = match[1]!.replace(/^(?:git\+)+/i, "");
    const prefix = /^(?:github|gitlab|bitbucket):$/i.test(scheme) ? "https://" : match[1]!;
    const authority = match[2]!;
    // Keep all potential userinfo, including malformed whitespace, but exclude surrounding
    // prose/quotes after the host. Sanitized [redacted] userinfo stays idempotent on revalidation.
    const hostStart = authority.lastIndexOf("@") + 1;
    const end = authority.slice(hostStart).search(/[\s"'<>]/);
    const candidate = `${prefix}${end < 0 ? authority : authority.slice(0, hostStart + end)}/`;
    if (redactStandaloneDependencyUrl(candidate) !== candidate) return "[redacted embedded dependency URL]";
  }
  return projected;
}

/** Bounds the validator and the scanner share, so a stored trace or excerpt is always admissible. */
export const TRACE_TEXT_LIMIT = 300;
export const TRACE_STEP_LIMIT = 12;
export const SNIPPET_LINE_LIMIT = 9;

// GitLab #1551: a producer result a probe folded or withheld INSIDE the probe instead of emitting it,
// declared on the finding that absorbed it (the finding it was folded into, or the disclosure row
// that names it) so the conservation ledger (src/conservation-ledger.ts) counts it as produced and
// deduped or suppressed rather than never seeing it. `reason` is client-legible and names what was
// dropped and why; the ledger supplies the absorbing finding's id and location.
//
// `within-budget` (GitLab #1151, operator ruling 2026-11-21): a measurement compared with a budget
// the engagement states and found inside it. It is a result, not a finding, so it is listed on the
// row that carries it rather than raised; it is neither a duplicate nor a suppression, and the
// client report says so by name. Only a finding whose intake receipt names a producer in
// WITHIN_BUDGET_PRODUCERS may declare it. The receipt is the finding's own string, so this stops a
// probe that files a drop here by mistake, not one that names that producer on purpose; such a row
// is still listed by name in the report's raw occurrence accounting, as a suppressed one is.
export interface AbsorbedResult {
  ruleId: string;
  location: string;
  disposition: "deduped" | "suppressed" | "within-budget";
  reason: string;
  by: string;
}

// Declared in a module with no imports, so the path printer can ask the same question (GitLab #4065).
export { mayDeclareWithinBudget, WITHIN_BUDGET_PRODUCERS };

// GitLab #1551: how many results a probe TOOK IN, stamped on every finding that is one of those
// results (`fromResult`) and on every row that only absorbs them (SEM-SUPPRESS-00). The conservation
// ledger recounts the carriers of each `batch` plus their `absorbed` declarations and fails when the
// sum falls short of `received`: a result dropped between intake and emission with no declaration.
// An accounting annotation, not content: contentIdentity ignores it, so a re-scan's digest never
// changes a finding's identity.
export interface ProbeIntake {
  producer: string;
  batch: string;
  received: number;
  fromResult: boolean;
}

// GitLab #1708: the source-to-sink path a taint-mode Semgrep rule found, so a reviewer (or a maintainer
// reading a disclosure) sees why the line was flagged without redoing the analysis. Each step is a line of
// the same file the finding is in, with its text as the scanner read it (redacted by the existing secret
// redaction before it is stored). Absent for every finding that is not a taint-mode match.
export interface TaintTraceStep {
  line: number;
  text: string;
}

export interface TaintTrace {
  source: TaintTraceStep;
  intermediates: TaintTraceStep[];
  sink: TaintTraceStep;
}

// GitLab #1708: a bounded excerpt of the target source around `location`, read at scan time. `lines[0]`
// is line `startLine`; `highlight` is the 1-based line number of the finding itself.
export interface SourceSnippet {
  startLine: number;
  highlight: number;
  lines: string[];
}

/** GitLab #1449: the vulnerable functions one OSV record names, in one module of the package. */
interface VulnerableFunctions {
  advisory: string;
  module: string;
  symbols: string[];
}

/** GitLab #1504: one fixed release an advisory names, for the package it names it for. */
interface FixedBoundary {
  package: string;
  version: string;
}

/**
 * GitLab #1576: the SEMVER range an advisory marks affected, for the package a Dependency CVE row names,
 * as the emitter evaluated it. Carried as data so the report, SARIF and tickets render it in ONE notation
 * (`describeAffectedRange`) and the free-report rollup tests a release against it without parsing prose.
 */
export interface AffectedRange {
  package: string;
  /** Half-open or closed version intervals; an absent `from` starts at the first release. */
  intervals: { from?: string; to?: string; inclusive?: boolean }[];
  /** Versions the advisory lists as affected that no interval covers. */
  versions: string[];
}

export interface Finding {
  module?: string;
  assessment?: FindingAssessment;
  origin?: { contentKey: string; occurrenceKey: string; producerId: string };
  absorbed?: AbsorbedResult[];
  intake?: ProbeIntake;
  taintTrace?: TaintTrace;
  sourceSnippet?: SourceSnippet;
  baselineReason?: string;
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  category: string;
  taxonomy: string;
  location: string;
  status: string;
  evidence: string;
  impact: string;
  fix: string;
  dependencyRangeEvidence?: DependencyRangeEvidence;
  dependencyMetadataEvidence?: DependencyMetadataEvidence;
  dependencyReviewQueue?: DependencyReviewQueueEvidence;
  // #825: paid-tier applicable diff, surfaced under the prose `fix` in a filed ticket. Absent ⇒
  // prose-only (free tier, or no diff was produced/verified).
  suggestedFix?: SuggestedFix;
  // BFTB inputs, each 1–5: business value of fixing, ease of fix, safety of fix.
  value: number;
  ease: number;
  safety: number;
  okWhen?: string;
  notOkWhen?: string;
  note?: string;
  // Set by scan modules (src/scan/**) on findings produced by a deterministic tool pass,
  // as opposed to a human/LLM-authored engagement finding.
  mechanical?: boolean;
  // GitLab #3037: set by the producer of a coverage notice, from what it measured (see CoverageClass).
  coverageClass?: CoverageClass;
  precisionTier?: PrecisionTier;
  // GitLab#3470: a listed TruffleHog row (found not tested, or verified) reports this row's matched value on the same line; on a Semgrep row (GitLab#3921), a listed secret-scan row does. Carries no value.
  repeatsListedRow?: boolean;
  /**
   * GitLab#4003: this row reports a credential that another lower-confidence row, left unmarked, already counts at this place.
   * The free report counts the credential once; the row stays in the findings export.
   */
  repeatsCountedRow?: boolean;
  // M10 (#459): columns flagged by the OPAQUE_JSON_BLOB review class (#377) — a container column
  // whose name suggests nested PII, not asserted. reviewFlagOnly is true when a table has ONLY
  // review-flagged columns and no asserted classification, so the renderer never shows it as an
  // asserted PII holding; reviewFlagColumns lists the flagged column names (present even on a
  // finding that also has asserted columns, so the renderer can surface those too).
  reviewFlagOnly?: boolean;
  reviewFlagColumns?: string[];
  // A finding's own claim that it is more than a version/pattern match — that exploitability in
  // THIS codebase has actually been confirmed, not just a fact about which CVE range a dependency
  // falls in. Grading logic (src/quick-scan.ts NON_GRADING_CATEGORIES) treats a whole category as
  // "fact-only" by default but defers to this per-finding override, so a future exploitability-
  // verified finding in a non-grading category isn't silently un-graded (#260). Unset/false is the
  // safe default — set it explicitly, per finding, only when exploitability was actually confirmed.
  exploitabilityVerified?: boolean;
  // #874: the npm package a "Dependency CVE" finding is about, set by the emitters so the
  // reachability pass can rank the row without re-parsing the location string. Reachability is an
  // ORDERING signal — it never sets exploitabilityVerified and never moves the grade.
  dependency?: string;
  // GitLab #1504: the advisory's fixed releases for `dependency`, as the emitter read them from the
  // advisory record (OSV `fixed` events, or a curated range's `fixed`). The dependency review queue
  // reads this field, never the free-text `fix`: a `>= x.y.z` in prose that names ANOTHER package's
  // version (the CVE-2026-96889 workaround naming `sharp`) used to land in this package's boundaries.
  fixedBoundaries?: FixedBoundary[];
  // GitLab #1576: the advisory's affected range for `dependency`, when the emitter evaluated it.
  affectedRange?: AffectedRange;
  // GitLab #1449: vulnerable functions the advisory RECORD names for this dependency (OSV
  // `affected[].ecosystem_specific.imports[].symbols` / `affected_functions`), carried so the review
  // queue can use them; the raw OSV record is otherwise dropped once the row is built.
  vulnerableFunctions?: VulnerableFunctions[];
  reachability?: DependencyReachability;
  // Engagement baseline diff (#457), set by src/audit-diff.ts when a --baseline is supplied.
  // baselineStatus classifies this finding against the prior audit; lowConfidenceMatch names the
  // prior finding's id this MIGHT be the same as (same taxonomy + location basename, exact key
  // differed) — surfaced for a human to confirm, NEVER used to auto-merge (fail loud).
  baselineStatus?: BaselineStatus;
  lowConfidenceMatch?: string;
  // CWE / OWASP Top-10 identifiers (#455), for ticket-routing/compliance mapping. Populated from
  // the detector's own declaration, never invented at report time: for a semgrep row from the rule
  // `metadata.cwe`/`metadata.owasp` (the external p/owasp-top-ten pack AND every harvey-* rule, all
  // of which now carry a CWE — #975); for a TS/AST detector row from the taxonomy→CWE registry in
  // src/cwe-map.ts, keyed on the detector's stable `taxonomy` string. Absent only where the taxonomy
  // is a deliberate no-clean-CWE (a quality/perf/coverage signal, recorded with a reason in cwe-map).
  cwe?: string[];
  owasp?: string[];
  // #1077: the rule's own remediation links (semgrep `metadata.references`, plus its `source` rule
  // page where present) — populated from the detector's own declaration, same provenance rule as
  // cwe/owasp above. Absent ⇒ the source declared none (e.g. every one of Harvey's own harvey-*
  // custom rules today) and the fix stays the generic placeholder.
  references?: string[];
  // #515: cross-module hotspot enrichment. Set at assembly time when a finding's location sits on
  // an M3-ranked hotspot (high churn × complexity × coupling). onHotspot up-ranks it in the report's
  // cross-module ordering; hotspotRank is the file's 1-based position in the top-K (1 = hottest).
  // One mechanism, every module benefits — most valuably M6 (a hand-rolled reinvention on a hot file
  // matters far more than the same pattern on a stable leaf). Absent ⇒ not on a ranked hotspot, or no
  // M3 ranking was available this run.
  onHotspot?: boolean;
  hotspotRank?: number;
  // #1049: M10's data-aware severity join. Set at assembly time by escalateFindingsByDataClass;
  // absent ⇒ the finding names no classified table, or no data map was available (in which case the
  // run carries an M10-ESCALATION-00 not-assessed row instead of silence).
  dataClass?: DataClassMatch;
}

// Engagement baseline diff summary (#457), attached to the deliverable when a --baseline is
// supplied. resolved carries the prior findings absent from this run (each tagged baselineStatus
// "resolved"); counts drives the report's progress banner.
export interface BaselineSummary {
  priorLabel?: string;
  resolved: Finding[];
  counts: { resolved: number; persistent: number; new: number };
  unresolved?: Finding[];
  comparison?: {
    kind: "source-change" | "same-source" | "same-run-checkpoint" | "tool-change" | "scope-change" | "incompatible";
    limitations: string[];
    prior?: AuditContext;
    current?: AuditContext;
    migrations: IdentityMigration[];
    /**
     * GitLab #1471: pairs the superseded identity version joined and the current one does not. Candidates for a
     * reviewed `identityMigrations` row (same content keys), never applied on their own. Absent when there is none.
     */
    supersededIdentityMatches?: { supersededVersion: 2; priorId: string; currentId: string; priorContentKey: string; currentContentKey: string }[];
    denominators: { prior: number; current: number; matched: number; comparablePrior: number; comparableCurrent: number; unresolvedPrior: number; unresolvedCurrent: number };
  };
}

export interface ReportMeta {
  auditContext?: AuditContext;
  identityMigrations?: IdentityMigration[];
  client: string;
  subtitle: string;
  date: string;
  commit: string;
  auditor: string;
  confidential: boolean;
  overallHealth: number;
  tenantIsolation: string;
  /** The operator's own tenant-isolation sentence, set aside by the assembler when the derived one leads (GitLab#3249). */
  tenantIsolationStatement?: string;
  authModel: string;
  headline: string;
  scope: string;
  methodology: string;
  outOfScope: string;
}

// M8's §3b Test-quality payload (#1045). One row per module, the shape
// docs/audit-report-skeleton.md §3b specifies — src/mutation-scan.ts's toReportRows plus the
// honesty context (#319 covered scope, #504 scope verdict, #819 line-coverage pull status) the
// score must never be printed without.
export interface TestQualityRow {
  module: string;
  // Absent when the target's own coverage tool could not be run (#819) — the renderer says so on
  // the row rather than printing 0%.
  lineCoverage?: number;
  mutationScore: number;
  survivingCount: number;
  hotspotSurvivingCount: number;
  // The §3b "Action" column. Written by the operator per row; derived from the numbers when absent.
  action?: string;
}

// A surviving mutant the suite never disproved — the "tests that can't fail" evidence.
export interface TestQualitySurvivor {
  file: string;
  line: number;
  mutator: string;
  hotspot: boolean;
}

export interface TestQuality {
  mutationScore: number;
  // #1076: Stryker's OTHER published headline metric — detected/(detected+survived), i.e. the score
  // over only the mutants a test actually reached. Absent ⇒ the run's artifact predates the metric,
  // never invented as 0/equal-to-mutationScore. Recomputed from the committed ATC capture: 58.1%
  // here vs. 27.8% for mutationScore — "your tests are bad" and "your tests are decent but reach
  // half the code" are different findings, and Stryker's own report shows both.
  mutationScoreBasedOnCoveredCode?: number;
  coveredScope: string[];
  // True only when the scope check VERIFIED the run covered the configured mutate globs in full
  // (#504). An unverifiable scope reads false — "unproven" is not "whole repo".
  wholeRepo: boolean;
  scopeNote: string;
  rows: TestQualityRow[];
  lineCoverage: { status: "ran" | "partial"; reason?: string };
  survivors: TestQualitySurvivor[];
  survivorTotal: number;
}

// #1048: the engagement's limitations/liability wording. Absent ⇒ the renderer emits its DRAFT
// text under a pending-legal-review banner; it is never omitted, because a report with no stated
// limitations reads as an unbounded warranty.
export interface LegalTerms {
  text: string;
  // Who approved it (counsel/operator). Recorded on the page so an unattributed block is visible.
  approvedBy?: string;
}

// GitLab#4095: one file or folder name of the audited tree that the assembling run judged secret, and how that run printed it.
export interface MaskedName {
  name: string;
  shown: string;
  /** Held on a prior document's word alone, for a name this run's tree does not hold: applied to prior evidence only. */
  priorRowsOnly?: true;
}

/** A MaskedName a document holds without printing it. */
export type CarriedName = Pick<MaskedName, "name" | "shown">;

export interface FindingsDocument {
  meta: ReportMeta;
  findings: Finding[];
  // Separate from M1–M10 findings and scores. Historical absence does not imply not requested.
  readiness?: ReadinessDeliveryV1;
  /** Atomic companion source and public projection; its candidates already occur in findings. */
  builtBundle?: ReadinessBuiltBundleDocumentV1;
  readinessDiff?: import("./audit-diff.js").ReadinessDiff;
  auditContext?: AuditContext;
  /** The run that assembled this replaced its own machine folders (src/machine-paths.ts). */
  machinePathPass?: "exact-machine-folders/v1";
  identityMigrations?: IdentityMigration[];
  /**
   * The audited tree's names that the assembling run judged secret and that this document holds, each with the form it prints in
   * (GitLab#4095). Stored sentences and locations keep the name; every printed text replaces it, without judging it again.
   */
  maskedNames?: MaskedName[];
  /**
   * GitLab#4216: names a prior audit's document held that this document does not print, each with its masked form. Nothing
   * prints them; the next re-audit reads them with maskedNames.
   */
  carriedNames?: CarriedName[];
  populations?: { total: number; counts: Record<FindingDisposition, number> };
  conservation?: ReturnType<typeof import("./conservation-ledger.js").conservationLedger>;
  // The derived per-module coverage ledger (#349). Optional for back-compat with hand-authored
  // engagement docs; when present the renderer states coverage from it rather than from the
  // free-text meta.outOfScope.
  coverage?: CoverageRow[];
  // The engagement baseline diff (#457). Present only when a re-audit consumed a prior baseline;
  // the renderer leads with a resolved/persistent/new progress view when it is.
  baseline?: BaselineSummary;
  // M8's per-module test-quality table (#1045). Present when the run's mutation tier produced a
  // measurement; absent when it did not — the M8 coverage row carries the reason in that case.
  testQuality?: TestQuality;
  // M8's Journey Coverage record (GitLab #1160): the graded end-to-end evidence, or the reason the
  // journey tier produced none. Statuses, not findings: a journey row carries no severity, because
  // criticality is the client's to confirm. Absent only on a document assembled before the tier existed.
  journeyCoverage?: JourneyCoverageV1;
  // What was measured about Harvey's own detectors, per module and tier (GitLab #1168): every score
  // with its numerator and denominator, every unscored module/tier with its reason. Absent only on a
  // document assembled before the section existed; the renderer then states that gap for all ten modules.
  effectiveness?: EffectivenessSectionV1;
  // Operator/counsel-approved limitations & liability wording (#1048).
  legalTerms?: LegalTerms;
  // Complete residual assessment inventory. It remains separate from defects: unresolved and
  // intentionally excluded populations are scope claims, with their own owner and falsifier.
  residualScope?: ResidualScopeInventory;
}

// Bang-for-the-buck score, 0–100. Mirrors the formula in report-template/render.mjs.
export function bftb(f: Pick<Finding, "value" | "ease" | "safety">): number {
  return Math.round(((f.value * f.ease * f.safety) / 125) * 100);
}

export interface ValidationResult {
  ok: boolean;
  errors: string[];
}

const META_STRING_FIELDS: (keyof ReportMeta)[] = [
  "client", "subtitle", "date", "commit", "auditor", "tenantIsolation",
  "authModel", "headline", "scope", "methodology", "outOfScope",
];

const FINDING_STRING_FIELDS: (keyof Finding)[] = [
  "id", "title", "category", "taxonomy", "location", "status", "evidence", "impact", "fix",
];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function scoreInRange(v: unknown): boolean {
  return typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 5;
}

function validateDependencyRangeEvidence(value: unknown, at: string, errors: string[]): void {
  if (!isRecord(value) || value.schemaVersion !== 1 || !Array.isArray(value.edges)) {
    errors.push(`${at}: expected a schemaVersion 1 range-edge artifact`);
    return;
  }
  for (const field of ["examined", "matched", "distinctSpecifications", "displayedSpecifications"] as const) {
    if (!Number.isInteger(value[field]) || (value[field] as number) < 0) errors.push(`${at}.${field}: expected nonnegative integer`);
  }
  if (value.matched !== value.edges.length || (value.examined as number) < value.edges.length ||
      (value.displayedSpecifications as number) > (value.distinctSpecifications as number) ||
      (value.distinctSpecifications as number) > value.edges.length) {
    errors.push(`${at}: range-edge population/counts disagree`);
  }
  let previous = "";
  for (const [index, edge] of value.edges.entries()) {
    const path = `${at}.edges[${index}]`;
    if (!isRecord(edge)) { errors.push(`${path}: expected an edge object`); continue; }
    if (typeof edge.identity !== "string" || !/^[a-f0-9]{64}$/.test(edge.identity) || edge.identity <= previous) {
      errors.push(`${path}.identity: expected unique sorted SHA-256 identity`);
    } else previous = edge.identity;
    for (const field of ["source", "format", "sourceVersion", "ownerPath", "ownerName", "name"] as const) {
      if (typeof edge[field] !== "string" || edge[field] === "") errors.push(`${path}.${field}: expected nonempty string`);
    }
    if (typeof edge.ownerName === "string" && redactDependencyRange(edge.ownerName) !== edge.ownerName) errors.push(`${path}.ownerName: URL credentials/query values must be redacted`);
    if (typeof edge.range !== "string") errors.push(`${path}.range: expected string`);
    else if (redactDependencyRange(edge.range) !== edge.range) errors.push(`${path}.range: URL credentials/query values must be redacted`);
    if (edge.ownerVersion !== undefined && typeof edge.ownerVersion !== "string") errors.push(`${path}.ownerVersion: expected string`);
    else if (typeof edge.ownerVersion === "string" && redactDependencyRange(edge.ownerVersion) !== edge.ownerVersion) errors.push(`${path}.ownerVersion: URL credentials/query values must be redacted`);
    if (!["dependencies", "devDependencies", "optionalDependencies"].includes(edge.section as string)) errors.push(`${path}.section: unknown declaration section`);
    if (typeof edge.direct !== "boolean" || typeof edge.redacted !== "boolean") errors.push(`${path}: direct/redacted must be boolean`);
  }
}

// The longest declaration src/scan/supply-chain.ts quotes whole in a finding's text, and what it writes after a cut one.
const DECLARATION_QUOTE_LIMIT = 240;
const CUT_DECLARATION_MARKER = "… (full value in dependencyRangeEvidence)";

/** How src/scan/supply-chain.ts quotes a declaration (`name@range`, with its owner when it has one) in a finding's text. */
export function quotedDeclaration(value: string): string {
  return value.length > DECLARATION_QUOTE_LIMIT ? `${value.slice(0, DECLARATION_QUOTE_LIMIT)}${CUT_DECLARATION_MARKER}` : value;
}

// GitLab #2807: where a part the printer removed is looked for in a stored document. A part the masking rule itself judges
// to be a token (sourcePartTokenLike: 20 or more characters and not name-shaped, a grouped key, a hash in the wrong place) is
// looked for anywhere, as every window of 8 characters, so a cut or reworded copy is found. Any other removed part is an
// ordinary word (`repository`, `releases`, a folder name, the original leak's shape) and is looked for only inside
// address-shaped text naming the same host, as a whole part or as a window of a part an address was cut in: the printer before
// PR 22 wrote a path part of a source only inside an address of that source, which starts with its host (MEASURED 2026-12-11
// against d8d4892e0^1, listed in GitHub PR 49). 8: shorter
// windows of a token are common English and path fragments. A part of fewer than 4 characters, or with no letter or digit, is
// not looked for: no credential is that short (an npm `-`, `v1`). Both sides are compared in one canonical form, lower case
// after one percent-decoding, because the older strip wrote a host in lower case and an address may be percent-encoded.
const REMOVED_WINDOW = 8;
const REMOVED_SHORT_MIN = 4;
const SOURCE_PART_SEPARATORS = /[/\\?#&=@:;,.\s]+/;
// Bounded, so one execution scans at most this much past its start: a URL, or a source written with its scheme.
const ADDRESS_SHAPED = /(?:[a-z][a-z0-9+.-]{0,30}:)?\/\/[^\s"'<>()[\]{},]{1,4096}|\b(?:file|link|portal|workspace|github|gitlab|bitbucket|gist|npm|git\+[a-z]{2,10}):[^\s"'<>()[\]{},]{1,4096}/g;
// The host an address names, after its scheme and any user-info; empty for a source written without `//`.
const addressHost = (address: string): string => /^(?:[a-z][a-z0-9+.-]*:)?\/\/(?:[^/@]*@)?([^/:?#]*)/.exec(address)?.[1] ?? "";
const canonical = (text: string): string => text.replace(/%[0-9a-f]{2}/gi, (code) => String.fromCharCode(Number.parseInt(code.slice(1), 16))).toLowerCase();

const sourceParts = (value: string): string[] => value.split(SOURCE_PART_SEPARATORS).filter((part) => part !== "");

interface StoredChange { stored: string; printed: string; where: string }

const HEX_RUN = /(?<![0-9a-f])[0-9a-f]{13,64}(?![0-9a-f])/gi;
const shortHexPrefix = (run: string): string => `${run.slice(0, 12)}\u2026`;
/** The hex runs of the stored values that the printer shows as their 12-character prefix and an ellipsis, in lower case. */
function shortenedHexRuns(changes: readonly StoredChange[]): Set<string> {
  const runs = new Set<string>();
  for (const { stored, printed } of changes) {
    const shown = printed.toLowerCase();
    for (const run of stored.match(HEX_RUN) ?? []) if (shown.includes(shortHexPrefix(run).toLowerCase())) runs.add(run.toLowerCase());
  }
  return runs;
}

/**
 * The parts of a stored value the current printer no longer prints: host labels, path segments, userinfo, query and fragment
 * pieces. A part the printed value still holds (a package name in its file name) is not one.
 */
function removedParts({ stored, printed }: StoredChange): { part: string; token: boolean }[] {
  const kept = canonical(printed);
  return sourceParts(stored).filter((part) => !kept.includes(canonical(part)) && /[A-Za-z0-9]/.test(part) && part.length >= REMOVED_SHORT_MIN)
    .map((part) => ({ part: canonical(part), token: sourcePartTokenLike(part) }));
}

/**
 * One pass over a string replacing each exact stored value by its printed form, leftmost and then longest first: an
 * Aho-Corasick automaton over the stored values, so the pass costs the string's length however many values there are.
 */
class ExactReplacer {
  private readonly next: Map<number, number>[] = [new Map()];
  private readonly ending: number[][] = [[]];
  constructor(private readonly printed: ReadonlyMap<string, string>) {
    for (const stored of printed.keys()) {
      let state = 0;
      for (let at = 0; at < stored.length; at++) {
        const code = stored.charCodeAt(at);
        let child = this.next[state]!.get(code);
        if (child === undefined) { child = this.next.length; this.next.push(new Map()); this.ending.push([]); this.next[state]!.set(code, child); }
        state = child;
      }
      this.ending[state]!.push(stored.length);
    }
    const fail = new Array<number>(this.next.length).fill(0);
    const queue = [...this.next[0]!.values()];
    for (let head = 0; head < queue.length; head++) {
      const state = queue[head]!;
      for (const [code, child] of this.next[state]!) {
        let back = fail[state]!;
        while (back !== 0 && !this.next[back]!.has(code)) back = fail[back]!;
        const target = this.next[back]!.get(code);
        fail[child] = target !== undefined && target !== child ? target : 0;
        this.ending[child]!.push(...this.ending[fail[child]!]!);
        queue.push(child);
      }
    }
    this.fail = fail;
  }
  private readonly fail: number[];
  replace(text: string): string {
    if (this.printed.size === 0) return text;
    const longest = new Map<number, number>();
    let state = 0;
    for (let at = 0; at < text.length; at++) {
      const code = text.charCodeAt(at);
      while (state !== 0 && !this.next[state]!.has(code)) state = this.fail[state]!;
      state = this.next[state]!.get(code) ?? 0;
      for (const length of this.ending[state]!) {
        const start = at - length + 1;
        if ((longest.get(start) ?? 0) < length) longest.set(start, length);
      }
    }
    if (longest.size === 0) return text;
    let out = "";
    let from = 0;
    for (const start of [...longest.keys()].sort((a, b) => a - b)) {
      if (start < from) continue;
      const length = longest.get(start)!;
      out += `${text.slice(from, start)}${this.printed.get(text.slice(start, start + length))!}`;
      from = start + length;
    }
    return `${out}${text.slice(from)}`;
  }
}

/** Every string of a value with `map` applied; an unchanged branch keeps its identity. */
function mapStrings(value: unknown, map: (text: string) => string): unknown {
  if (typeof value === "string") return map(value);
  if (Array.isArray(value)) {
    let changed = false;
    const next = value.map((item) => { const result = mapStrings(item, map); changed ||= result !== item; return result; });
    return changed ? next : value;
  }
  if (!isRecord(value)) return value;
  let changed = false;
  const next: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) { const result = mapStrings(item, map); changed ||= result !== item; next[key] = result; }
  return changed ? next : value;
}

/** Calls `visit` with every string and object key of a value and a path to it. */
function eachString(value: unknown, path: string, visit: (text: string, path: string) => void): void {
  if (typeof value === "string") { visit(value, path); return; }
  if (Array.isArray(value)) { value.forEach((item, index) => eachString(item, `${path}[${index}]`, visit)); return; }
  if (!isRecord(value)) return;
  // A row is named by its list and position only: an id or a key can hold the very source being looked for.
  for (const [key, item] of Object.entries(value)) {
    visit(key, `${path} (a key)`);
    eachString(item, `${path}.${key}`, visit);
  }
}

interface QuoteRewrite { old: string; printed: string; group: boolean }

/**
 * How src/scan/supply-chain.ts quotes one changed edge, with the stored value and with the printed one: `name@range` and the
 * owner its label names (a transitive edge's lockfile, owner path and section; a direct edge's manifest unless it is the root
 * `package.json`), or, in a group of declarations, `name@range` alone before the group's owner count.
 */
function quoteRewrites(edges: readonly Record<string, unknown>[], printedEdges: readonly Record<string, unknown>[]): QuoteRewrite[] {
  const rewrites: QuoteRewrite[] = [];
  edges.forEach((edge, index) => {
    const printed = printedEdges[index]!;
    if (typeof edge.name !== "string" || typeof edge.range !== "string" || typeof printed.range !== "string" || edge.range === printed.range) return;
    const owner = edge.direct === false ? ` (${String(edge.source)}#${String(edge.ownerPath)}, ${String(edge.section)})` : edge.source === "package.json" ? "" : ` (${String(edge.source)})`;
    rewrites.push({ old: quotedDeclaration(`${edge.name}@${edge.range}${owner}`), printed: quotedDeclaration(`${edge.name}@${printed.range}${owner}`), group: false });
    rewrites.push({ old: quotedDeclaration(`${edge.name}@${edge.range}`), printed: quotedDeclaration(`${edge.name}@${printed.range}`), group: true });
  });
  return rewrites.sort((a, b) => b.old.length - a.old.length);
}

const GROUP_OWNERS = /^ \(\d+ declarations across /;

// A quote stands where the producer lists one: after the finding's label (`: `) or another quote (`, `), and before the next
// quote or the end of the list; a group's quote before its owner count. Anything else is left for residueErrors to judge.
function rewriteQuotes(text: string, rewrites: readonly QuoteRewrite[]): string {
  let out = text;
  for (const { old, printed, group } of rewrites) {
    let next = "";
    let from = 0;
    for (let at = out.indexOf(old); at !== -1; at = out.indexOf(old, at + 1)) {
      if (at < from) continue;
      const before = out.slice(Math.max(0, at - 2), at);
      const after = out.slice(at + old.length, at + old.length + 32);
      const ends = group ? GROUP_OWNERS.test(after) : after === "" || after.startsWith(", ") || after.startsWith(". ");
      if ((before !== ": " && before !== ", ") || !ends) continue;
      next += `${out.slice(from, at)}${printed}`;
      from = at + old.length;
    }
    if (from > 0) out = `${next}${out.slice(from)}`;
  }
  return out;
}

/**
 * GitLab #2807: a range edge's range, owner name and owner version are held to what redactDependencyRange prints now, and a
 * document written before a change to that printer stores what it printed then (before GitLab #2709, the whole path of a
 * tarball address, where a token in a middle segment reads like a folder name). Each such value is printed again by the
 * current printer, so a later change to it needs nothing here. The finding's quote of it is written again the way
 * src/scan/supply-chain.ts writes it (quotedDeclaration), every other exact copy of the stored value anywhere in the document
 * becomes the printed one, an origin bound to a finding's content is bound to the new content with its ordinal kept, and the
 * edge is marked redacted. Fail closed: if any part the printer removed (removedParts) still appears anywhere in the document,
 * in another row's older wording or in a quote this could not match, the document is refused, naming where and never the
 * value. A document with no such value is returned as it is.
 */
function reprintStoredDocument(data: Record<string, unknown>): { document: Record<string, unknown>; changed: number; errors: string[]; hits: ResidueHit[] } {
  const changes: StoredChange[] = [];
  const listsOf = (doc: Record<string, unknown>): [string, unknown[]][] => {
    const lists: [string, unknown[]][] = Array.isArray(doc.findings) ? [["findings", doc.findings]] : [];
    if (isRecord(doc.baseline)) for (const key of ["resolved", "unresolved"] as const) if (Array.isArray(doc.baseline[key])) lists.push([`baseline.${key}`, doc.baseline[key] as unknown[]]);
    return lists;
  };
  // First each finding's own edges and quotes.
  const quoted = new Map<string, unknown[]>();
  for (const [name, list] of listsOf(data)) {
    quoted.set(name, list.map((finding, findingIndex) => {
      if (!isRecord(finding) || !isRecord(finding.dependencyRangeEvidence) || !Array.isArray(finding.dependencyRangeEvidence.edges)) return finding;
      const edges = finding.dependencyRangeEvidence.edges as unknown[];
      const records = edges.filter(isRecord);
      let edgeChanged = false;
      const printedEdges = edges.map((edge, edgeIndex) => {
        if (!isRecord(edge)) return edge;
        const next: Record<string, unknown> = { ...edge };
        for (const field of ["range", "ownerName", "ownerVersion"] as const) {
          const stored = edge[field];
          if (typeof stored !== "string") continue;
          const printed = redactDependencyRange(stored);
          if (printed === stored) continue;
          next[field] = printed;
          next.redacted = true;
          edgeChanged = true;
          changes.push({ stored, printed, where: `${name}[${findingIndex}].dependencyRangeEvidence.edges[${edgeIndex}].${field}` });
        }
        return next;
      });
      if (!edgeChanged) return finding;
      const rewrites = quoteRewrites(records, printedEdges.filter(isRecord));
      const next: Record<string, unknown> = { ...finding, dependencyRangeEvidence: { ...finding.dependencyRangeEvidence, edges: printedEdges } };
      for (const key of FINDING_STRING_FIELDS) if (typeof next[key] === "string") next[key] = rewriteQuotes(next[key] as string, rewrites);
      return next;
    }));
  }
  if (changes.length === 0) return { document: data, changed: 0, errors: [], hits: [] };
  let document: Record<string, unknown> = { ...data, ...(quoted.has("findings") ? { findings: quoted.get("findings") } : {}) };
  if (isRecord(data.baseline)) {
    const baseline: Record<string, unknown> = { ...data.baseline };
    for (const key of ["resolved", "unresolved"] as const) if (quoted.has(`baseline.${key}`)) baseline[key] = quoted.get(`baseline.${key}`);
    document.baseline = baseline;
  }
  // Then every other exact copy of a stored value, in any string of the document.
  const replacer = new ExactReplacer(new Map(changes.map(({ stored, printed }) => [stored, printed])));
  document = mapStrings(document, (text) => replacer.replace(text)) as Record<string, unknown>;
  // A commit the printer now shortens also stands whole in another row's own wording of the source (the metadata and licence
  // rows print it without `git+`), which is no exact copy of the stored value. Only a whole run of the same hex is printed as
  // the prefix; a cut of it, or a longer run holding it, is no copy and is left for the residue check below.
  const shortened = shortenedHexRuns(changes);
  if (shortened.size > 0) document = mapStrings(document, (text) => text.replace(HEX_RUN, (run) => (shortened.has(run.toLowerCase()) ? shortHexPrefix(run) : run))) as Record<string, unknown>;
  // A finding whose content changed keeps an origin bound to its content.
  const original = new Map(listsOf(data));
  for (const [name, list] of listsOf(document)) {
    const before = original.get(name)!;
    const rebound = list.map((finding, index) => {
      const prior = before[index];
      if (finding === prior || !isRecord(finding) || !isRecord(prior)) return finding;
      const origin = prior.origin;
      if (!isRecord(origin) || typeof origin.contentKey !== "string" || typeof origin.occurrenceKey !== "string"
        || origin.contentKey !== contentIdentity(prior as unknown as Finding) || !origin.occurrenceKey.startsWith(`${origin.contentKey}:`)) return finding;
      const contentKey = contentIdentity(finding as unknown as Finding);
      return { ...finding, origin: { ...origin, contentKey, occurrenceKey: `${contentKey}${origin.occurrenceKey.slice(origin.contentKey.length)}` } };
    });
    if (name === "findings") document.findings = rebound;
    else document.baseline = { ...(document.baseline as Record<string, unknown>), [name.slice("baseline.".length)]: rebound };
  }
  const hits = residueHits(document, changes);
  return { document, changed: changes.length, errors: residueErrors(hits), hits };
}

interface ResidueHit { path: string; source: string }

/** Every place a part the printer removed from a changed value still appears in the document: one linear pass over its strings. */
function residueHits(document: Record<string, unknown>, changes: readonly StoredChange[]): ResidueHit[] {
  const anywhere = new Map<string, string>();
  // Per host: the ordinary parts (whole) and their windows, looked for only in an address naming that host.
  const inAddress = new Map<string, Map<string, string>>();
  const wholeInAddress = new Map<string, Map<string, string>>();
  const forHost = (index: Map<string, Map<string, string>>, host: string): Map<string, string> => index.get(host) ?? index.set(host, new Map()).get(host)!;
  for (const change of changes) {
    const kept = canonical(change.printed);
    const host = addressHost(canonical(change.stored));
    for (const { part, token } of removedParts(change)) {
      if (!token) forHost(wholeInAddress, host).set(part, change.where);
      if (part.length < REMOVED_WINDOW) continue;
      for (let at = 0; at + REMOVED_WINDOW <= part.length; at++) {
        const window = part.slice(at, at + REMOVED_WINDOW);
        if (!kept.includes(window)) (token ? anywhere : forHost(inAddress, host)).set(window, change.where);
      }
    }
  }
  const firstCodes = new Set([...anywhere.keys()].map((window) => window.charCodeAt(0)));
  const hits: ResidueHit[] = [];
  eachString(document, "", (raw, path) => {
    const text = canonical(raw);
    for (let at = 0; at + REMOVED_WINDOW <= text.length; at++) {
      if (!firstCodes.has(text.charCodeAt(at))) continue;
      const source = anywhere.get(text.slice(at, at + REMOVED_WINDOW));
      if (source !== undefined) { hits.push({ path, source }); return; }
    }
    if (wholeInAddress.size === 0) return;
    ADDRESS_SHAPED.lastIndex = 0;
    for (let match = ADDRESS_SHAPED.exec(text); match !== null; match = ADDRESS_SHAPED.exec(text)) {
      const host = addressHost(match[0]);
      const whole = wholeInAddress.get(host);
      if (whole === undefined) continue;
      const parts = sourceParts(match[0]);
      let source = parts.map((part) => whole.get(part)).find((where) => where !== undefined);
      // The last part of an address may be cut at a length limit: its windows are looked for too.
      const last = parts.at(-1) ?? "";
      const windows = inAddress.get(host);
      for (let at = 0; windows !== undefined && source === undefined && at + REMOVED_WINDOW <= last.length; at++) source = windows.get(last.slice(at, at + REMOVED_WINDOW));
      if (source !== undefined) { hits.push({ path, source }); return; }
    }
  });
  return hits;
}

const REFUSAL_ACTION = "this document was written before the current printing of dependency sources, so it is refused as written rather than printed; run the audit again at that revision to produce a document in the current form";

function residueErrors(hits: readonly ResidueHit[]): string[] {
  return hits.slice(0, 10).map(({ path, source }) => `${path.replace(/^\./, "")}: still holds a part of ${source} that the current printer hides; ${REFUSAL_ACTION}`);
}

/** Each stored finding printed again (reprintStoredDocument), in order; `errors` refuses them. */
export function reprintStoredFindings<T>(findings: readonly T[]): { findings: T[]; changed: number; errors: string[] } {
  const result = reprintStoredDocument({ findings: [...findings] });
  return { findings: result.document.findings as T[], changed: result.changed, errors: result.errors };
}

// The id a reduced baseline finding gets when its own id held the hidden part: it then has no identity to match on.
const WITHHELD_BASELINE_ID = "BASELINE-WITHHELD-";
export const isWithheldBaselineId = (id: string): boolean => id.startsWith(WITHHELD_BASELINE_ID);

// What a baseline finding that still holds a hidden part is reduced to: its identity, with this in place of its text.
const WITHHELD_BASELINE_TEXT = "Baseline detail withheld: this prior finding was written before the current printing of dependency sources and held a part of a source that the current masking hides.";
const IDENTITY_FIELDS = ["severity", "confidence", "category", "taxonomy", "location", "status", "value", "ease", "safety", "module"] as const;

/**
 * GitLab #2807 (49-R2-1): the prior findings of a re-audit's baseline, printed again. A re-audit never stops on its baseline:
 * a prior finding that still holds a part the printer hides is reduced to its identity (its severity, taxonomy, location and
 * scores; its id only when the id holds no such part), with WITHHELD_BASELINE_TEXT as its text, and `withheld` lists it by
 * position so the comparison matches it by taxonomy, location and its kept id, or not at all (diffAgainstBaseline's withheldPrior).
 */
export function reprintBaselineFindings<T>(findings: readonly T[]): { findings: T[]; changed: number; withheld: number[] } {
  const result = reprintStoredDocument({ findings: [...findings] });
  const affected = new Map<number, Set<string>>();
  for (const { path } of result.hits) {
    const at = /^\.findings\[(\d+)\](?:\.([A-Za-z]+))?/.exec(path);
    if (!at) continue;
    const fields = affected.get(Number(at[1])) ?? new Set<string>();
    fields.add(at[2] ?? "(row)");
    affected.set(Number(at[1]), fields);
  }
  const printed = result.document.findings as Record<string, unknown>[];
  const reduced = printed.map((finding, index) => {
    const fields = affected.get(index);
    if (!fields || !isRecord(finding)) return finding;
    const identity = Object.fromEntries(IDENTITY_FIELDS.filter((field) => finding[field] !== undefined && !fields.has(field)).map((field) => [field, finding[field]]));
    return { ...identity, id: !fields.has("id") && typeof finding.id === "string" ? finding.id : `${WITHHELD_BASELINE_ID}${index + 1}`,
      // An identity field that itself held the part is withheld too; the row then matches nothing.
      ...Object.fromEntries(["taxonomy", "location"].filter((field) => fields.has(field)).map((field) => [field, WITHHELD_BASELINE_TEXT])),
      title: WITHHELD_BASELINE_TEXT, evidence: WITHHELD_BASELINE_TEXT, impact: WITHHELD_BASELINE_TEXT, fix: WITHHELD_BASELINE_TEXT };
  });
  return { findings: reduced as T[], changed: result.changed, withheld: [...affected.keys()].sort((a, b) => a - b) };
}

export const withheldBaselineNotice = (withheld: readonly number[]): string =>
  `BASELINE: ${withheld.length} prior finding(s) were written before the current printing of dependency sources and still held a part of a source the current masking hides; their detail is withheld from this report and they are compared by taxonomy, location and id, or not at all where the id was withheld too: ${withheld.map((index) => `baseline findings[${index}]`).join(", ")}.`;

export const storedFindingsNotice = (changed: number): string =>
  `NORMALISED: ${changed} stored value(s) in dependency range evidence were written before the current printing of dependency sources; they, the finding text that quotes them and every other copy of them in the document were printed again with the current masking before validation. No input file was changed.`;

/**
 * GitLab #2807: the load seam of every command that reads a findings document it did not write in the same run. The
 * document is printed again (reprintStoredDocument), then validated exactly as a document Harvey writes is, and that is what
 * the command uses; one where a hidden part survives is refused. A document Harvey writes itself goes to validateFindings
 * directly, so a stored value that is not what the printer prints still fails there.
 */
export function admitStoredFindings(data: unknown): ValidationResult & { document: unknown; changed: number; notice?: string } {
  if (!isRecord(data)) return { ...validateFindings(data), document: data, changed: 0 };
  const { document, changed, errors } = reprintStoredDocument(data);
  const validation = validateFindings(document);
  const all = [...errors, ...validation.errors];
  return { ok: all.length === 0, errors: all, document, changed, ...(changed > 0 && errors.length === 0 ? { notice: storedFindingsNotice(changed) } : {}) };
}

function validateDependencyReviewQueue(value: unknown, at: string, errors: string[]): void {
  if (!isRecord(value)) { errors.push(`${at}: expected object`); return; }
  if (value.schemaVersion !== 1) errors.push(`${at}.schemaVersion: expected 1`);
  if (!Array.isArray(value.groups)) { errors.push(`${at}.groups: expected array`); return; }
  const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((item) => typeof item === "string" && item.length > 0);
  const states = new Set<DependencyReviewScopeState>(["proven-reachable", "proven-out-of-scope", "unresolved"]);
  const ids = new Set<string>();
  const bySource = new Map<FunctionDataSource, number>();
  value.groups.forEach((group: unknown, index: number) => {
    const where = `${at}.groups[${index}]`;
    if (!isRecord(group)) { errors.push(`${where}: expected object`); return; }
    if (typeof group.id !== "string" || group.id.length === 0) errors.push(`${where}.id: expected non-empty string`);
    else if (ids.has(group.id)) errors.push(`${where}.id: duplicate group id`);
    else ids.add(group.id);
    if (!strings(group.aliases) || group.aliases.length === 0 || (typeof group.id === "string" && !group.aliases.includes(group.id))) errors.push(`${where}.aliases: expected non-empty string array containing the group id`);
    if (!strings(group.packages) || group.packages.length === 0) errors.push(`${where}.packages: expected non-empty string array`);
    if (!Array.isArray(group.instances) || group.instances.length === 0) errors.push(`${where}.instances: expected non-empty array`);
    else group.instances.forEach((instance: unknown, n: number) => {
      if (!isRecord(instance) || ["findingId", "package", "version", "source"].some((key) => typeof instance[key] !== "string" || (instance[key] as string).length === 0)
        || !(instance.devOnly === true || instance.devOnly === false || instance.devOnly === "unknown")) errors.push(`${where}.instances[${n}]: expected findingId/package/version/source strings and a devOnly verdict`);
    });
    const fn = group.functionData;
    const symbolsOk = isRecord(fn) && strings(fn.symbols) && fn.symbols.length > 0;
    const valid = isRecord(fn) && (fn.source === "none"
      || (fn.source === "harvey-curated-trigger-specs" && symbolsOk && typeof fn.trigger === "string" && fn.trigger.length > 0)
      || ((fn.source === "harvey-curated-advisory-functions" || fn.source === "osv-ecosystem-specific") && symbolsOk && typeof fn.citation === "string" && fn.citation.length > 0));
    if (!valid) errors.push(`${where}.functionData: expected {source:"none"}, curated symbols with a trigger, or cited advisory/OSV symbols`);
    else if (fn.source !== "none") bySource.set(fn.source as FunctionDataSource, (bySource.get(fn.source as FunctionDataSource) ?? 0) + 1);
    if (!isRecord(group.scopes)) { errors.push(`${where}.scopes: expected object`); return; }
    for (const scope of ["production", "build", "test"] as const) {
      const verdict = group.scopes[scope];
      const w = `${where}.scopes.${scope}`;
      if (!isRecord(verdict)) { errors.push(`${w}: expected object`); continue; }
      if (!states.has(verdict.state as DependencyReviewScopeState)) errors.push(`${w}.state: invalid state`);
      if (typeof verdict.reason !== "string" || verdict.reason.length === 0) errors.push(`${w}.reason: expected non-empty string`);
      if (!Array.isArray(verdict.importers) || !verdict.importers.every((path) => typeof path === "string")) errors.push(`${w}.importers: expected string array`);
      // An unresolved verdict is only actionable with its missing evidence and its deciding test.
      if (verdict.state === "unresolved" && (typeof verdict.missingEvidence !== "string" || !verdict.missingEvidence || typeof verdict.test !== "string" || !verdict.test)) errors.push(`${w}: unresolved verdict requires missingEvidence and test`);
      // Proven-reachable is strict: it needs recorded vulnerable-function data, never an import alone,
      // and (GitLab #1449) data that models the trigger argument: a named function without its
      // trigger argument narrows an import to a call site, it does not prove request input reaches it.
      if (verdict.state === "proven-reachable" && (!isRecord(fn) || fn.source === "none")) errors.push(`${w}.state: proven-reachable requires recorded vulnerable-function data`);
      else if (verdict.state === "proven-reachable" && isRecord(fn) && fn.source !== "harvey-curated-trigger-specs") errors.push(`${w}.state: proven-reachable requires a modelled trigger argument (harvey-curated-trigger-specs), not ${String(fn.source)}`);
      if (verdict.state === "proven-out-of-scope" && scope !== "production") errors.push(`${w}.state: proven-out-of-scope is a production-only verdict`);
    }
  });
  const coverage = value.functionDataCoverage;
  const withFunctionData = [...bySource.values()].reduce((sum, n) => sum + n, 0);
  const counted = isRecord(coverage) && isRecord(coverage.bySource) && Object.keys(coverage.bySource).length === FUNCTION_DATA_SOURCES.length
    && FUNCTION_DATA_SOURCES.every((source) => (coverage.bySource as Record<string, unknown>)[source] === (bySource.get(source) ?? 0));
  if (!isRecord(coverage) || !counted || "source" in coverage
    || coverage.advisoryGroups !== value.groups.length || coverage.advisoryGroupsWithFunctionData !== withFunctionData) {
    errors.push(`${at}.functionDataCoverage: must count ${withFunctionData} of ${value.groups.length} group(s) with function data, per source`);
  }
}

function validateDependencyMetadataEvidence(value: unknown, at: string, errors: string[]): void {
  if (!isRecord(value)) { errors.push(`${at}: expected object`); return; }
  if (value.schemaVersion !== 1) errors.push(`${at}.schemaVersion: expected 1`);
  for (const field of ["population", "processed", "cacheHits", "registryRequests"] as const) {
    if (!Number.isSafeInteger(value[field]) || (value[field] as number) < 0) errors.push(`${at}.${field}: expected non-negative integer`);
  }
  if (typeof value.complete !== "boolean") errors.push(`${at}.complete: expected boolean`);
  if (!Array.isArray(value.outcomes)) { errors.push(`${at}.outcomes: expected array`); return; }
  if (Number.isSafeInteger(value.processed) && value.processed !== value.outcomes.length) errors.push(`${at}.processed: must equal outcomes.length`);
  if (Number.isSafeInteger(value.population) && Number.isSafeInteger(value.processed) && (value.processed as number) > (value.population as number)) errors.push(`${at}.processed: must not exceed population`);
  if (Number.isSafeInteger(value.population) && value.outcomes.length > (value.population as number)) errors.push(`${at}.outcomes: exceeds population`);
  if (value.complete === true && Number.isSafeInteger(value.population) && value.outcomes.length !== value.population) errors.push(`${at}.complete: requires one outcome per population member`);
  const statuses = new Set<DependencyMetadataOutcomeStatus>(["local-manifest", "lockfile", "registry", "cache", "missing-local-license", "private-unpublished", "registry-not-found", "registry-access-denied", "network-denied", "malformed-metadata", "unsupported-install-script", "unresolved-identity"]);
  const incompleteStatuses = new Set<DependencyMetadataOutcomeStatus>(["registry-not-found", "registry-access-denied", "network-denied", "malformed-metadata", "unresolved-identity"]);
  const coordinates = new Set<string>();
  value.outcomes.forEach((outcome: unknown, index: number) => {
    const where = `${at}.outcomes[${index}]`;
    if (!isRecord(outcome)) { errors.push(`${where}: expected object`); return; }
    if (typeof outcome.coordinate !== "string" || outcome.coordinate.length === 0) errors.push(`${where}.coordinate: expected non-empty string`);
    else if (coordinates.has(outcome.coordinate)) errors.push(`${where}.coordinate: duplicate coordinate`);
    else coordinates.add(outcome.coordinate);
    if (!statuses.has(outcome.status as DependencyMetadataOutcomeStatus)) errors.push(`${where}.status: invalid outcome status`);
    else if (value.complete === true && incompleteStatuses.has(outcome.status as DependencyMetadataOutcomeStatus)) errors.push(`${where}.status: incompatible with complete receipt`);
    if (typeof outcome.provenance !== "string" || outcome.provenance.length === 0) errors.push(`${where}.provenance: expected non-empty string`);
    if (!(["present", "absent", "unsupported"] as const).includes(outcome.installScriptAssessment as "present" | "absent" | "unsupported")) errors.push(`${where}.installScriptAssessment: invalid assessment`);
    if (outcome.license !== undefined && typeof outcome.license !== "string") errors.push(`${where}.license: expected string`);
    if (outcome.hasInstallScript !== undefined && typeof outcome.hasInstallScript !== "boolean") errors.push(`${where}.hasInstallScript: expected boolean`);
    if (outcome.installScriptAssessment === "present" && outcome.hasInstallScript !== true) errors.push(`${where}.installScriptAssessment: present requires hasInstallScript true`);
    if (outcome.installScriptAssessment === "absent" && outcome.hasInstallScript !== false) errors.push(`${where}.installScriptAssessment: absent requires hasInstallScript false`);
    if (outcome.installScriptAssessment === "unsupported" && outcome.hasInstallScript !== undefined) errors.push(`${where}.installScriptAssessment: unsupported forbids hasInstallScript proof`);
    if (outcome.detail !== undefined && typeof outcome.detail !== "string") errors.push(`${where}.detail: expected string`);
  });
}

function validateCoverage(coverage: unknown, errors: string[]): void {
  if (!Array.isArray(coverage)) {
    errors.push("coverage: expected an array of module rows");
    return;
  }
  coverage.forEach((row: unknown, i: number) => {
    const at = `coverage[${i}]`;
    if (!isRecord(row)) {
      errors.push(`${at}: not an object`);
      return;
    }
    if (typeof row.module !== "string" || row.module === "") errors.push(`${at}.module: expected non-empty string`);
    if (typeof row.name !== "string") errors.push(`${at}.name: expected string`);
    if (!COVERAGE_STATUSES.includes(row.status as CoverageStatus)) {
      errors.push(`${at}.status: "${String(row.status)}" not one of ${COVERAGE_STATUSES.join("/")}`);
    }
    if (row.detail !== undefined && typeof row.detail !== "string") errors.push(`${at}.detail: expected string`);
    if (row.notes !== undefined && (!Array.isArray(row.notes) || row.notes.some((note: unknown) => typeof note !== "string" || note.trim() === ""))) errors.push(`${at}.notes: expected an array of non-empty strings`);
    if (row.notices !== undefined) {
      if (!Array.isArray(row.notices)) errors.push(`${at}.notices: expected an array of coverage notices`);
      else row.notices.forEach((notice: unknown, n: number) => {
        if (!isRecord(notice) || typeof notice.text !== "string" || notice.text.trim() === "" || !["optional-scope", "core-not-run", "not-applicable"].includes(String(notice.class)) || (notice.id !== undefined && typeof notice.id !== "string")) errors.push(`${at}.notices[${n}]: expected { id?, text, class: optional-scope|core-not-run|not-applicable }`);
        // A step that did not run is not shown under a badge that says every step ran (GitLab #3037).
        else if (notice.class === "core-not-run" && row.status === "ran") errors.push(`${at}.notices[${n}]: a core-not-run notice (a step that did not run) cannot sit on a row that reads "ran"; the row must read partial`);
      });
    }
    if (row.instance !== undefined && typeof row.instance !== "string") errors.push(`${at}.instance: expected string`);
    if (row.subStatus !== undefined && !SUB_STATUSES.includes(row.subStatus as SubStatus)) {
      errors.push(`${at}.subStatus: "${String(row.subStatus)}" not one of ${SUB_STATUSES.join("/")}`);
    }
    // A non-"ran" row without a reason is a silent skip wearing a status — the exact failure the
    // ledger exists to surface. Mirrors buildAuditCoverage's gap rule (src/audit-coverage.ts).
    if (row.status !== "ran" && (typeof row.reason !== "string" || row.reason.trim() === "")) {
      errors.push(`${at}.reason: required for status "${String(row.status)}" — a gap without a reason is a silent skip`);
    } else if (row.reason !== undefined && typeof row.reason !== "string") {
      errors.push(`${at}.reason: expected string`);
    }
  });
}

function validateBaseline(baseline: unknown, errors: string[], findings: unknown): void {
  if (!isRecord(baseline)) {
    errors.push("baseline: expected an object");
    return;
  }
  if (!Array.isArray(baseline.resolved)) errors.push("baseline.resolved: expected an array");
  const c = baseline.counts;
  if (!isRecord(c)) {
    errors.push("baseline.counts: expected an object");
    return;
  }
  for (const k of ["resolved", "persistent", "new"] as const) {
    if (typeof c[k] !== "number" || !Number.isInteger(c[k]) || c[k] < 0) errors.push(`baseline.counts.${k}: expected nonnegative integer`);
  }
  if (baseline.priorLabel !== undefined && typeof baseline.priorLabel !== "string") {
    errors.push("baseline.priorLabel: expected string");
  }
  if (baseline.comparison !== undefined) {
    const comparison = baseline.comparison;
    if (!isRecord(comparison) || !["source-change", "same-source", "same-run-checkpoint", "tool-change", "scope-change", "incompatible"].includes(String(comparison.kind))) { errors.push("baseline.comparison: invalid comparison kind"); return; }
    if (!Array.isArray(comparison.limitations) || !comparison.limitations.length || comparison.limitations.some((x) => typeof x !== "string" || !x.trim())) errors.push("baseline.comparison.limitations: required");
    for (const key of ["prior", "current"]) if (comparison[key] !== undefined) validateAuditContext(comparison[key], `baseline.comparison.${key}`, errors);
    const d = comparison.denominators;
    if (!isRecord(d) || ["prior", "current", "matched", "comparablePrior", "comparableCurrent", "unresolvedPrior", "unresolvedCurrent"].some((k) => typeof d[k] !== "number" || !Number.isInteger(d[k]) || d[k] < 0)) errors.push("baseline.comparison.denominators: expected nonnegative population counts");
    else if (!Array.isArray(findings) || !Array.isArray(baseline.resolved) || !Array.isArray(baseline.unresolved) || d.current !== findings.length || d.prior !== Number(d.matched) + baseline.resolved.length + baseline.unresolved.length || d.current !== Number(d.matched) + Number(d.unresolvedCurrent) + Number(c.new) || c.resolved !== baseline.resolved.length || c.persistent !== d.matched || d.unresolvedPrior !== baseline.unresolved.length || c.new !== findings.filter((f) => isRecord(f) && f.baselineStatus === "new").length) errors.push("baseline.comparison: populations do not reconcile");
    if (comparison.kind !== "source-change" && (c.new !== 0 || c.resolved !== 0)) errors.push("baseline.comparison: uncomparable evidence cannot claim new/resolved defects");
    const superseded = comparison.supersededIdentityMatches;
    if (superseded !== undefined && (!Array.isArray(superseded) || superseded.some((row) => !isRecord(row) || row.supersededVersion !== 2
      || ["priorId", "currentId", "priorContentKey", "currentContentKey"].some((key) => typeof row[key] !== "string" || !row[key])))) errors.push("baseline.comparison.supersededIdentityMatches: each row needs supersededVersion 2, both ids and both content keys");
  }
}

function validateAuditContext(value: unknown, at: string, errors: string[]): void {
  if (!isRecord(value)) { errors.push(`${at}: expected an object`); return; }
  const nonempty = (x: unknown): boolean => typeof x === "string" && x.trim().length > 0;
  for (const key of ["engagementId", "schemaVersion"]) if (!nonempty(value[key])) errors.push(`${at}.${key}: required`);
  if (!["client-audit", "same-run-checkpoint"].includes(String(value.kind))) errors.push(`${at}.kind: invalid engagement kind`);
  if (!isRecord(value.target) || !nonempty(value.target.id) || !nonempty(value.target.revision)) errors.push(`${at}.target: requires identity and revision`);
  if (!isRecord(value.producerVersions) || !Object.keys(value.producerVersions).length || Object.values(value.producerVersions).some((x) => !nonempty(x))) errors.push(`${at}.producerVersions: requires versioned producers`);
  if (!Array.isArray(value.assessedScope) || !value.assessedScope.length || value.assessedScope.some((x) => !nonempty(x))) errors.push(`${at}.assessedScope: requires explicit scope units`);
  if (value.producerAssignments !== undefined) {
    const assignments = value.producerAssignments;
    const scopes = Array.isArray(value.assessedScope) ? value.assessedScope : [];
    const validProducer = (token: unknown): boolean => {
      if (typeof token !== "string") return false;
      try {
        const pair: unknown = JSON.parse(token);
        return Array.isArray(pair) && pair.length === 2 && pair.every(nonempty)
          && isRecord(value.producerVersions) && (value.producerVersions[token] === pair[1] || value.producerVersions[String(pair[0])] === pair[1]);
      } catch { return false; }
    };
    if (!isRecord(assignments) || Object.keys(assignments).some((scope) => !scopes.includes(scope))
      || scopes.some((scope) => !Object.hasOwn(assignments, String(scope)))
      || Object.values(assignments).some((tokens) => !Array.isArray(tokens) || !tokens.length || tokens.some((token) => !validProducer(token)))) {
      errors.push(`${at}.producerAssignments: requires versioned producer identities for every assessed scope`);
    }
  }
  if (typeof value.scopeComplete !== "boolean") errors.push(`${at}.scopeComplete: expected boolean`);
  if (value.limitations !== undefined && (!Array.isArray(value.limitations) || value.limitations.some((reason) => !nonempty(reason)))) errors.push(`${at}.limitations: expected nonempty reasons`);
  if (value.provenance !== undefined) {
    const p = value.provenance;
    const sha = (x: unknown): boolean => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
    if (!isRecord(p) || p.schema !== 1 || p.kind !== "fresh-execution") { errors.push(`${at}.provenance: unsupported fresh execution binding`); return; }
    for (const key of ["target", "engine"]) {
      const binding = p[key];
      if (!isRecord(binding) || !sha(binding.contentSha256) || typeof binding.complete !== "boolean" || typeof binding.stable !== "boolean") errors.push(`${at}.provenance.${key}: expected content identity and observation completeness/stability`);
    }
    if (isRecord(p.target) && p.target.gitRevision !== undefined && (typeof p.target.gitRevision !== "string" || !/^[a-f0-9]{40,64}$/.test(p.target.gitRevision))) errors.push(`${at}.provenance.target.gitRevision: expected a measured Git revision`);
    if (!sha(p.configurationSha256)) errors.push(`${at}.provenance.configurationSha256: expected SHA-256`);
    if (!Array.isArray(p.inputBindings) || p.inputBindings.some((input) => !isRecord(input) || !nonempty(input.role) || !nonempty(input.identity) || !sha(input.sha256) || typeof input.complete !== "boolean")) errors.push(`${at}.provenance.inputBindings: invalid input binding`);
    if (!Array.isArray(p.moduleObservations) || p.moduleObservations.some((row) => !isRecord(row) || !/^M(?:[1-9]|1[01])$/.test(String(row.module)) || !nonempty(row.instance) || !["examined", "not-assessed", "legacy"].includes(String(row.status)) || !Number.isInteger(row.unitsExamined) || Number(row.unitsExamined) < 0 || (row.status === "examined" && Number(row.unitsExamined) === 0) || !nonempty(row.scope) || (row.reason !== undefined && !nonempty(row.reason)))) errors.push(`${at}.provenance.moduleObservations: invalid measured scope`);
    if (!Array.isArray(p.commandReceiptSha256) || p.commandReceiptSha256.some((digest) => !sha(digest))) errors.push(`${at}.provenance.commandReceiptSha256: expected receipt digests`);
    if (p.observedScopesSha256 !== undefined && !sha(p.observedScopesSha256)) errors.push(`${at}.provenance.observedScopesSha256: expected SHA-256`);
    if (typeof p.producerIdentityComplete !== "boolean") errors.push(`${at}.provenance.producerIdentityComplete: expected boolean`);
    if (p.retainedBindingSha256 !== undefined && !sha(p.retainedBindingSha256)) errors.push(`${at}.provenance.retainedBindingSha256: expected SHA-256`);
    // Every module observed: ten in a context recorded before M11 was a module (GitLab #3499), eleven in one that
    // observed M11. The producer (src/audit-context.ts) lists a module with no observation as a limitation itself.
    const observedModules = new Set(Array.isArray(p.moduleObservations) ? p.moduleObservations.filter(isRecord).map((row) => row.module) : []);
    const complete = isRecord(p.target) && p.target.complete && p.target.stable && isRecord(p.engine) && p.engine.complete && p.engine.stable && p.producerIdentityComplete
      && Array.isArray(p.inputBindings) && p.inputBindings.every((input) => isRecord(input) && input.complete)
      && Array.isArray(p.moduleObservations) && observedModules.size === (observedModules.has("M11") ? 11 : 10) && p.moduleObservations.every((row) => isRecord(row) && row.status === "examined" && !row.reason);
    if (value.scopeComplete && !complete) errors.push(`${at}.scopeComplete: incompatible with incomplete fresh execution evidence`);
    if (!complete && (!Array.isArray(value.limitations) || !value.limitations.length)) errors.push(`${at}.limitations: incomplete fresh execution needs explicit limitations`);
  }
}

// The delivery/decision state of one approved fix. The first three become PRs (they carry a merge
// rank); the rest are the "why not automated" half of the deliverable (§3.2).
// A runtime list (src/fix/handoff.ts derives HandoffStatus from it) so findings admission (GitLab #1469)
// refuses a status the renderer would misreport.
export const HANDOFF_STATUSES = [
  "pr-opened", // draft PR is open, awaiting the operator gate → client merge
  "verified-inert", // diff verified against a disposable worktree; no PR yet (transport is a later gate)
  "awaiting-implementer", // screened auto, but no implementer diff was produced
  "manual", // ease/safety below the automated threshold — an operator drafts it
  "recommend-only", // downgraded: needs DB/secret/contract/product judgment (§3.2)
  "rails-blocked", // a diff that would touch a denylisted/out-of-allowlist/over-cap path
  "verify-failed", // a diff that did not apply clean / did not verify
  "aborted", // rail-violation or stale-location abort
  "not-approved", // present in the findings doc but not client-approved for this engagement
] as const;

// GitLab #1469: the two extensions the renderer reads were admitted by name only, so `auditEvidence: {}`
// passed admission and then threw inside buildHtml, and a fixHandoff row with no status rendered under a
// default badge. Each now checks the fields its renderer section reads.
const nonEmpty = (value: unknown): boolean => typeof value === "string" && value.trim().length > 0;

function validateAuditEvidence(evidence: unknown, errors: string[]): void {
  if (!isRecord(evidence)) { errors.push("auditEvidence: expected an object"); return; }
  const scopeErrors = (scope: unknown, at: string, fields: readonly string[]): void => {
    if (!isRecord(scope)) errors.push(`${at}.scope: expected an object`);
    else for (const field of fields) if (!nonEmpty(scope[field])) errors.push(`${at}.scope.${field}: expected non-empty string`);
  };
  const receiptErrors = (receipt: unknown, at: string): void => {
    if (!isRecord(receipt)) { errors.push(`${at}: expected an object`); return; }
    for (const field of ["id", "generatedAt"] as const) if (!nonEmpty(receipt[field])) errors.push(`${at}.${field}: expected non-empty string`);
    if (!isRecord(receipt.producer) || !nonEmpty(receipt.producer.name) || !nonEmpty(receipt.producer.version)) errors.push(`${at}.producer: expected { name, version }`);
    scopeErrors(receipt.scope, at, ["module", "workspace", "tier", "surface"]);
  };
  if (!Array.isArray(evidence.current)) errors.push("auditEvidence.current: expected an array");
  else evidence.current.forEach((receipt, i) => receiptErrors(receipt, `auditEvidence.current[${i}]`));
  if (!Array.isArray(evidence.history)) errors.push("auditEvidence.history: expected an array");
  else evidence.history.forEach((entry, i) => {
    const at = `auditEvidence.history[${i}]`;
    if (!isRecord(entry) || !nonEmpty(entry.supersededBy) || !nonEmpty(entry.reason)) errors.push(`${at}: expected { receipt, supersededBy, reason }`);
    else receiptErrors(entry.receipt, `${at}.receipt`);
  });
  if (evidence.testQualityByScope === undefined) return;
  if (!Array.isArray(evidence.testQualityByScope)) { errors.push("auditEvidence.testQualityByScope: expected an array"); return; }
  evidence.testQualityByScope.forEach((row, i) => {
    const at = `auditEvidence.testQualityByScope[${i}]`;
    if (!isRecord(row)) { errors.push(`${at}: expected an object`); return; }
    scopeErrors(row.scope, at, ["workspace", "tier", "surface"]);
    const nested: string[] = [];
    validateTestQuality(row.testQuality, nested);
    errors.push(...nested.map((error) => `${at}.${error}`));
  });
}

function validateFixHandoff(handoff: unknown, errors: string[]): void {
  if (!isRecord(handoff)) { errors.push("fixHandoff: expected an object"); return; }
  for (const field of ["client", "baselineCommit"] as const) if (typeof handoff[field] !== "string") errors.push(`fixHandoff.${field}: expected string`);
  if (!Array.isArray(handoff.rows)) errors.push("fixHandoff.rows: expected an array");
  else handoff.rows.forEach((row, i) => {
    const at = `fixHandoff.rows[${i}]`;
    if (!isRecord(row)) { errors.push(`${at}: expected an object`); return; }
    if (!nonEmpty(row.findingId)) errors.push(`${at}.findingId: expected non-empty string`);
    if (!(HANDOFF_STATUSES as readonly unknown[]).includes(row.status)) errors.push(`${at}.status: expected one of ${HANDOFF_STATUSES.join(", ")}`);
    for (const field of ["prUrl", "verification", "reason"] as const) if (row[field] !== undefined && typeof row[field] !== "string") errors.push(`${at}.${field}: expected string`);
    if (row.mergeRank !== undefined && (!Number.isInteger(row.mergeRank) || (row.mergeRank as number) < 1)) errors.push(`${at}.mergeRank: expected a positive integer`);
  });
  if (handoff.mergeOrder !== undefined && (!isRecord(handoff.mergeOrder) || !Array.isArray(handoff.mergeOrder.notes) || handoff.mergeOrder.notes.some((note) => typeof note !== "string"))) errors.push("fixHandoff.mergeOrder.notes: expected an array of strings");
}

// #1045: a malformed testQuality would render a table of "undefined%" — a mutation score is a
// client-facing claim, so a broken one must fail validation rather than reach the page.
function validateTestQuality(tq: unknown, errors: string[]): void {
  if (!isRecord(tq)) {
    errors.push("testQuality: expected an object");
    return;
  }
  if (typeof tq.mutationScore !== "number") errors.push("testQuality.mutationScore: expected number");
  if (tq.mutationScoreBasedOnCoveredCode !== undefined && typeof tq.mutationScoreBasedOnCoveredCode !== "number") {
    errors.push("testQuality.mutationScoreBasedOnCoveredCode: expected number");
  }
  if (typeof tq.wholeRepo !== "boolean") errors.push("testQuality.wholeRepo: expected boolean");
  if (typeof tq.scopeNote !== "string") errors.push("testQuality.scopeNote: expected string");
  if (!Array.isArray(tq.coveredScope)) errors.push("testQuality.coveredScope: expected an array");
  if (typeof tq.survivorTotal !== "number") errors.push("testQuality.survivorTotal: expected number");
  if (!Array.isArray(tq.survivors)) errors.push("testQuality.survivors: expected an array");
  const lc = tq.lineCoverage;
  if (!isRecord(lc) || (lc.status !== "ran" && lc.status !== "partial")) {
    errors.push('testQuality.lineCoverage: expected { status: "ran" | "partial" }');
  } else if (lc.status === "partial" && typeof lc.reason !== "string") {
    // Same rule as the coverage ledger: a gap without a reason is a silent skip.
    errors.push("testQuality.lineCoverage.reason: required when status is \"partial\"");
  }
  if (!Array.isArray(tq.rows)) {
    errors.push("testQuality.rows: expected an array");
    return;
  }
  tq.rows.forEach((row: unknown, i: number) => {
    const at = `testQuality.rows[${i}]`;
    if (!isRecord(row)) {
      errors.push(`${at}: not an object`);
      return;
    }
    if (typeof row.module !== "string" || row.module === "") errors.push(`${at}.module: expected non-empty string`);
    for (const k of ["mutationScore", "survivingCount", "hotspotSurvivingCount"] as const) {
      if (typeof row[k] !== "number") errors.push(`${at}.${k}: expected number`);
    }
    if (row.lineCoverage !== undefined && typeof row.lineCoverage !== "number") errors.push(`${at}.lineCoverage: expected number`);
    if (row.action !== undefined && typeof row.action !== "string") errors.push(`${at}.action: expected string`);
  });
}

// The rules one finding is held to by itself. Shared with the recorded-pass reader and writer (GitLab#3555), so a record
// is refused for what would have the whole document refused here.
function findingFieldErrors(f: Record<string, unknown>, at: string, errors: string[]): void {
  for (const k of FINDING_STRING_FIELDS) {
    if (typeof f[k] !== "string") errors.push(`${at}.${k}: expected string`);
  }
  if (f.assessment !== undefined) for (const error of assessmentErrors(f.assessment)) errors.push(`${at}.assessment: ${error}`);
  if (f.module !== undefined && !/^M(?:1[01]|[1-9])$/.test(String(f.module))) errors.push(`${at}.module: expected M1–M11`);
  if (f.origin !== undefined) {
    if (!isRecord(f.origin) || typeof f.origin.producerId !== "string" || !/^[a-f0-9]{64}:[1-9]\d*$/.test(String(f.origin.occurrenceKey)) || f.origin.contentKey !== contentIdentity(f as unknown as Finding) || !String(f.origin.occurrenceKey).startsWith(`${String(f.origin.contentKey)}:`)) errors.push(`${at}.origin: requires content-bound occurrence identity and producer id`);
  }
  if (!SEVERITIES.includes(f.severity as Severity)) {
    errors.push(`${at}.severity: "${String(f.severity)}" not one of ${SEVERITIES.join("/")}`);
  }
  if (f.coverageClass !== undefined && !COVERAGE_CLASSES.includes(f.coverageClass as CoverageClass)) {
    errors.push(`${at}.coverageClass: "${String(f.coverageClass)}" not one of ${COVERAGE_CLASSES.join("/")}`);
  }
  if (!CONFIDENCES.includes(f.confidence as Confidence)) {
    errors.push(`${at}.confidence: "${String(f.confidence)}" not one of ${CONFIDENCES.join("/")}`);
  }
  for (const k of ["value", "ease", "safety"] as const) {
    if (!scoreInRange(f[k])) errors.push(`${at}.${k}: expected integer 1–5`);
  }
  if (f.mechanical !== undefined && typeof f.mechanical !== "boolean") {
    errors.push(`${at}.mechanical: expected boolean`);
  }
  if (f.dependencyRangeEvidence !== undefined) validateDependencyRangeEvidence(f.dependencyRangeEvidence, `${at}.dependencyRangeEvidence`, errors);
  if (f.dependencyMetadataEvidence !== undefined) validateDependencyMetadataEvidence(f.dependencyMetadataEvidence, `${at}.dependencyMetadataEvidence`, errors);
  if (f.dependencyReviewQueue !== undefined) validateDependencyReviewQueue(f.dependencyReviewQueue, `${at}.dependencyReviewQueue`, errors);
  if (f.vulnerableFunctions !== undefined && (!Array.isArray(f.vulnerableFunctions) || f.vulnerableFunctions.some((v) => !isRecord(v) || typeof v.advisory !== "string" || !v.advisory || typeof v.module !== "string" || !v.module || !Array.isArray(v.symbols) || v.symbols.length === 0 || v.symbols.some((s) => typeof s !== "string" || !s) || Object.keys(v).length !== 3))) {
    errors.push(`${at}.vulnerableFunctions: expected an array of { advisory, module, symbols[] } with non-empty strings`);
  }
  if (f.fixedBoundaries !== undefined && (!Array.isArray(f.fixedBoundaries) || f.fixedBoundaries.some((b) => !isRecord(b) || typeof b.package !== "string" || !b.package || typeof b.version !== "string" || !b.version || Object.keys(b).length !== 2))) {
    errors.push(`${at}.fixedBoundaries: expected an array of { package, version } with non-empty strings`);
  }
  if (f.affectedRange !== undefined) {
    const r = f.affectedRange as unknown;
    const text = (v: unknown): boolean => typeof v === "string" && v !== "";
    if (!isRecord(r) || !text(r.package) || !Array.isArray(r.intervals) || !Array.isArray(r.versions) || Object.keys(r).length !== 3
      || r.intervals.some((i) => !isRecord(i) || (i.from !== undefined && !text(i.from)) || (i.to !== undefined && !text(i.to)) || (i.inclusive !== undefined && typeof i.inclusive !== "boolean") || (i.inclusive === true && i.to === undefined) || Object.keys(i).some((k) => !["from", "to", "inclusive"].includes(k)))
      || r.versions.some((v) => !text(v)) || r.intervals.length + r.versions.length === 0) {
      errors.push(`${at}.affectedRange: expected { package, intervals: { from?, to?, inclusive? }[], versions: string[] } with at least one interval or version`);
    }
  }
  if (f.exploitabilityVerified !== undefined && typeof f.exploitabilityVerified !== "boolean") {
    errors.push(`${at}.exploitabilityVerified: expected boolean`);
  }
  if (f.precisionTier !== undefined && !PRECISION_TIERS.includes(f.precisionTier as PrecisionTier)) {
    errors.push(`${at}.precisionTier: "${String(f.precisionTier)}" not one of ${PRECISION_TIERS.join("/")}`);
  }
  if (f.reviewFlagOnly !== undefined && typeof f.reviewFlagOnly !== "boolean") {
    errors.push(`${at}.reviewFlagOnly: expected boolean`);
  }
  if (f.suggestedFix !== undefined) {
    const sf = f.suggestedFix;
    if (!isRecord(sf)) {
      errors.push(`${at}.suggestedFix: expected an object`);
    } else {
      if (typeof sf.diff !== "string" || sf.diff.trim() === "") errors.push(`${at}.suggestedFix.diff: expected a non-empty unified diff string`);
      if (typeof sf.verified !== "boolean") errors.push(`${at}.suggestedFix.verified: expected boolean`);
      if (sf.verification !== undefined && typeof sf.verification !== "string") errors.push(`${at}.suggestedFix.verification: expected string`);
    }
  }
  if (f.reviewFlagColumns !== undefined) {
    if (!Array.isArray(f.reviewFlagColumns) || f.reviewFlagColumns.some((c) => typeof c !== "string")) {
      errors.push(`${at}.reviewFlagColumns: expected an array of strings`);
    }
  }
  // #1083: the renderer places a finding in the report ONLY if it's in the asserted-findings list
  // (confidence !== "N/A" && !reviewFlagOnly), the N/A list (confidence === "N/A"), or the
  // review-flagged section (reviewFlagColumns.length > 0) — report-template/render.mjs. A
  // reviewFlagOnly finding with no reviewFlagColumns and confidence !== "N/A" matches none of the
  // three and renders in no section, while still being present in findings.json.
  if (f.reviewFlagOnly === true && f.confidence !== "N/A" && !(Array.isArray(f.reviewFlagColumns) && f.reviewFlagColumns.length > 0)) {
    errors.push(`${at}.reviewFlagColumns: required (non-empty) when reviewFlagOnly is true and confidence is not "N/A" — otherwise the finding renders in no report section`);
  }
  if (f.baselineStatus !== undefined && !BASELINE_STATUSES.includes(f.baselineStatus as BaselineStatus)) {
    errors.push(`${at}.baselineStatus: "${String(f.baselineStatus)}" not one of ${BASELINE_STATUSES.join("/")}`);
  }
  // #1156: open fields admission used to pass at any type, so a wrong type reached the renderer.
  for (const k of ["lowConfidenceMatch", "baselineReason", "dependency", "okWhen", "notOkWhen", "note"] as const) {
    if (f[k] !== undefined && typeof f[k] !== "string") errors.push(`${at}.${k}: expected string`);
  }
  if (f.repeatsListedRow !== undefined && typeof f.repeatsListedRow !== "boolean") errors.push(`${at}.repeatsListedRow: expected boolean`);
  if (f.repeatsCountedRow !== undefined && typeof f.repeatsCountedRow !== "boolean") errors.push(`${at}.repeatsCountedRow: expected boolean`);
  if (f.reachability !== undefined) {
    const r = f.reachability;
    if (!isRecord(r) || !REACHABILITY_STATUSES.includes(r.status as ReachabilityStatus) || typeof r.rank !== "number" || typeof r.justification !== "string"
      || (r.files !== undefined && (!Array.isArray(r.files) || r.files.some((file) => typeof file !== "string")))) {
      errors.push(`${at}.reachability: expected { status: ${REACHABILITY_STATUSES.join("/")}, rank, justification, files? }`);
    }
  }
  for (const k of ["cwe", "owasp", "references"] as const) {
    const v = f[k];
    if (v !== undefined && (!Array.isArray(v) || v.some((id) => typeof id !== "string"))) {
      errors.push(`${at}.${k}: expected an array of strings`);
    }
  }
  // GitLab #1551: a probe-internal drop is only accounted for if it says what was dropped and why.
  if (f.absorbed !== undefined && (!Array.isArray(f.absorbed) || f.absorbed.some((a: unknown) => !isRecord(a)
    || typeof a.ruleId !== "string" || typeof a.location !== "string" || (a.disposition !== "deduped" && a.disposition !== "suppressed" && a.disposition !== "within-budget")
    || typeof a.reason !== "string" || !a.reason.trim() || typeof a.by !== "string" || !a.by.trim()))) {
    errors.push(`${at}.absorbed: expected an array of { ruleId, location, disposition: deduped/suppressed/within-budget, reason, by } with a non-empty reason and by`);
  } else if (Array.isArray(f.absorbed) && (f.absorbed as AbsorbedResult[]).some((a) => a.disposition === "within-budget") && !mayDeclareWithinBudget({ intake: isRecord(f.intake) ? f.intake : undefined })) {
    errors.push(`${at}.absorbed: a within-budget result may be declared only on a finding whose intake receipt names a budget-measuring producer (${WITHIN_BUDGET_PRODUCERS.join(", ")})`);
  }
  if (f.intake !== undefined && (!isRecord(f.intake) || typeof f.intake.producer !== "string" || !f.intake.producer.trim()
    || typeof f.intake.batch !== "string" || !f.intake.batch.trim() || !Number.isSafeInteger(f.intake.received) || (f.intake.received as number) < 1
    || typeof f.intake.fromResult !== "boolean")) {
    errors.push(`${at}.intake: expected { producer, batch, received: a positive integer, fromResult: boolean }`);
  }
  const traceStep = (step: unknown): boolean => isRecord(step) && Number.isSafeInteger(step.line) && (step.line as number) >= 1
    && typeof step.text === "string" && step.text.length <= TRACE_TEXT_LIMIT;
  if (f.taintTrace !== undefined && (!isRecord(f.taintTrace) || !traceStep(f.taintTrace.source) || !traceStep(f.taintTrace.sink)
    || !Array.isArray(f.taintTrace.intermediates) || f.taintTrace.intermediates.length > TRACE_STEP_LIMIT || !f.taintTrace.intermediates.every(traceStep))) {
    errors.push(`${at}.taintTrace: expected { source, intermediates (at most ${TRACE_STEP_LIMIT}), sink } where each step is { line: a positive integer, text: a string of at most ${TRACE_TEXT_LIMIT} characters }`);
  }
  if (f.sourceSnippet !== undefined && (!isRecord(f.sourceSnippet) || !Number.isSafeInteger(f.sourceSnippet.startLine) || (f.sourceSnippet.startLine as number) < 1
    || !Number.isSafeInteger(f.sourceSnippet.highlight) || !Array.isArray(f.sourceSnippet.lines) || f.sourceSnippet.lines.length < 1
    || f.sourceSnippet.lines.length > SNIPPET_LINE_LIMIT || !f.sourceSnippet.lines.every((line: unknown) => typeof line === "string" && line.length <= TRACE_TEXT_LIMIT)
    || (f.sourceSnippet.highlight as number) < (f.sourceSnippet.startLine as number)
    || (f.sourceSnippet.highlight as number) >= (f.sourceSnippet.startLine as number) + f.sourceSnippet.lines.length)) {
    errors.push(`${at}.sourceSnippet: expected { startLine, highlight: a line inside the excerpt, lines: 1-${SNIPPET_LINE_LIMIT} strings of at most ${TRACE_TEXT_LIMIT} characters }`);
  }
  if (f.onHotspot !== undefined && typeof f.onHotspot !== "boolean") {
    errors.push(`${at}.onHotspot: expected boolean`);
  }
  if (f.hotspotRank !== undefined && (typeof f.hotspotRank !== "number" || !Number.isInteger(f.hotspotRank) || f.hotspotRank < 1)) {
    errors.push(`${at}.hotspotRank: expected a positive integer (1-based hotspot rank)`);
  }
  if (f.dataClass !== undefined) {
    const dc = f.dataClass;
    if (!isRecord(dc)) {
      errors.push(`${at}.dataClass: expected an object`);
    } else {
      if (typeof dc.table !== "string" || dc.table === "") errors.push(`${at}.dataClass.table: expected non-empty string`);
      for (const k of ["categories", "infotypes"] as const) {
        if (!Array.isArray(dc[k]) || (dc[k] as unknown[]).some((v) => typeof v !== "string")) errors.push(`${at}.dataClass.${k}: expected an array of strings`);
      }
      // The escalation's justification is the whole point of the field — an escalated severity
      // with no stated reason is the silent re-scoring #1049 exists to prevent.
      if (typeof dc.reason !== "string" || dc.reason.trim() === "") errors.push(`${at}.dataClass.reason: required — an escalation without a stated reason is a silent re-scoring`);
      if (dc.escalatedFrom !== undefined && !SEVERITIES.includes(dc.escalatedFrom as Severity)) {
        errors.push(`${at}.dataClass.escalatedFrom: "${String(dc.escalatedFrom)}" not one of ${SEVERITIES.join("/")}`);
      }
    }
  }
}

// The report renderer refuses a blank id, and ids whose unpaired surrogates encode to the same UTF-8 bytes share one link
// target (report-template/render.mjs, report-template/navigation.mjs). One such id renders alone, but its partner can be in
// another module's record, which this per-finding check never sees. A line break beside other text renders, and Harvey's
// producers copy client object names into ids, so it is accepted (GitLab#3855).
const UNPAIRED_SURROGATE = /\p{Surrogate}/u;

// The fields of a recorded finding that do not fit, by name only: a value or an undeclared key is the record's own text.
// Assembly writes `origin` again and keeps only its producer id (report-template/dispositions.mjs, prepareFindings).
export function recordedFindingDefects(finding: Record<string, unknown>): string[] {
  const { origin, ...rest } = finding;
  try {
    const errors: string[] = [];
    findingFieldErrors(rest, "finding", errors);
    const fields = errors.map((error) => /^finding\.(\w+)/.exec(error)?.[1] ?? "a field");
    if (typeof rest.id === "string" && (!rest.id.trim() || UNPAIRED_SURROGATE.test(rest.id))) fields.push("id");
    if (findingsAdmissionDecisions({ findings: [rest] }).some((decision) => decision.verdict === "refuse")) fields.push("an undeclared field");
    const producerId = (origin as { producerId?: unknown } | undefined)?.producerId;
    if (producerId !== undefined && typeof producerId !== "string") fields.push("origin");
    return [...new Set(fields)];
  } catch {
    return ["a field whose value cannot be read"];
  }
}

// Whether a recorded pass's test-quality table can be delivered. Past the schema rules, the renderer also reads each covered
// path and survivor as these types.
export function recordedTestQualityFits(table: unknown): boolean {
  try {
    const errors: string[] = [];
    validateTestQuality(table, errors);
    if (errors.length) return false;
    const { coveredScope, survivors, lineCoverage } = table as TestQuality;
    return coveredScope.every((path: unknown) => typeof path === "string")
      && survivors.every((survivor: unknown) => isRecord(survivor) && typeof survivor.file === "string" && typeof survivor.mutator === "string" && typeof survivor.line === "number")
      && (lineCoverage.reason === undefined || typeof lineCoverage.reason === "string");
  } catch {
    return false;
  }
}

export interface FindingsValidationContext {
  /** Held independently by a fresh/replay caller; never defaulted from the document being read. */
  expectedBuiltBundle?: ReadinessBuiltBundleDocumentV1;
}

export function validateFindings(data: unknown, context: FindingsValidationContext = {}): ValidationResult {
  const errors: string[] = [];

  if (!isRecord(data)) return { ok: false, errors: ["document is not an object"] };

  if (!isRecord(data.meta)) {
    errors.push("meta: missing or not an object");
  } else {
    for (const k of META_STRING_FIELDS) {
      if (typeof data.meta[k] !== "string") errors.push(`meta.${k}: expected string`);
    }
    if (data.meta.tenantIsolationStatement !== undefined && typeof data.meta.tenantIsolationStatement !== "string") errors.push("meta.tenantIsolationStatement: expected string");
    if (typeof data.meta.confidential !== "boolean") errors.push("meta.confidential: expected boolean");
    const h = data.meta.overallHealth;
    if (typeof h !== "number" || h < 0 || h > 10) errors.push("meta.overallHealth: expected number 0–10");
  }

  if (data.coverage !== undefined) validateCoverage(data.coverage, errors);
  if (data.auditContext !== undefined) validateAuditContext(data.auditContext, "auditContext", errors);
  if (isRecord(data.meta) && data.meta.auditContext !== undefined) validateAuditContext(data.meta.auditContext, "meta.auditContext", errors);
  if (data.baseline !== undefined) validateBaseline(data.baseline, errors, data.findings);
  if (data.testQuality !== undefined) validateTestQuality(data.testQuality, errors);
  if (data.journeyCoverage !== undefined) errors.push(...validateJourneyCoverageV1(data.journeyCoverage));
  if (data.effectiveness !== undefined) errors.push(...validateEffectivenessSectionV1(data.effectiveness));
  if (data.auditEvidence !== undefined) validateAuditEvidence(data.auditEvidence, errors);
  if (data.fixHandoff !== undefined) validateFixHandoff(data.fixHandoff, errors);
  if (data.readiness !== undefined) {
    try { validateReadinessDeliveryV1(data.readiness); }
    catch (error) { errors.push(`readiness: ${error instanceof Error ? error.message : "invalid delivery"}`); }
  }
  let builtBundle: ReadinessBuiltBundleDocumentV1 | undefined;
  if (Object.hasOwn(data, "builtBundle") || context.expectedBuiltBundle !== undefined) {
    try {
      builtBundle = context.expectedBuiltBundle === undefined
        ? validateReadinessBuiltBundleDocumentV1(data.builtBundle, data.readiness as ReadinessDeliveryV1 | undefined)
        : assertReadinessBuiltBundlePreservedV1(context.expectedBuiltBundle, data.builtBundle, data.readiness as ReadinessDeliveryV1 | undefined);
    } catch (error) { errors.push(`builtBundle: ${error instanceof Error ? error.message : "invalid companion source/delivery"}`); }
  }
  if (data.readinessDiff !== undefined) {
    try { validateReadinessDiffV1(data.readinessDiff, data.readiness as ReadinessDeliveryV1 | undefined); }
    catch (error) { errors.push(`readinessDiff: ${error instanceof Error ? error.message : "invalid comparison"}`); }
  }
  if (data.residualScope !== undefined) {
    errors.push(...residualScopeErrors(data.residualScope));
    if (isRecord(data.residualScope) && isRecord(data.residualScope.target) && isRecord(data.meta) && data.residualScope.target.revision !== data.meta.commit) errors.push("residualScope.target.revision: must match meta.commit");
    if (isRecord(data.residualScope) && Array.isArray(data.residualScope.rows) && Array.isArray(data.findings)) {
      const ids = new Set(data.findings.filter(isRecord).map(finding => finding.id));
      for (const row of data.residualScope.rows.filter(isRecord)) if (Array.isArray(row.sourceFindingIds) && row.sourceFindingIds.some(id => !ids.has(id))) errors.push("residualScope.sourceFindingIds: every source identity must refer to a retained finding");
      const covered = new Set(data.residualScope.rows.filter(isRecord).flatMap(row => Array.isArray(row.sourceFindingIds) ? row.sourceFindingIds : []));
      for (const finding of residualScopeDisclosures(data.findings)) if (!covered.has(finding.id)) errors.push(`residualScope.sourceFindingIds: missing disposition for ${finding.id}`);
    }
  }
  if (data.identityMigrations !== undefined && !Array.isArray(data.identityMigrations)) errors.push("identityMigrations: expected an array");
  // The message names no entry: the values are what the fields keep out of print.
  for (const field of ["maskedNames", "carriedNames"] as const) {
    const list = data[field];
    if (list !== undefined && (!Array.isArray(list) || list.some((entry) => !isRecord(entry) || !isMaskedForm(entry.name, entry.shown) || (entry.priorRowsOnly !== undefined && entry.priorRowsOnly !== true)))) {
      errors.push(`${field}: expected entries of an entry name and a shown form that only hides parts of it`);
    }
  }
  // #1156: membership is decided before any seam reads the document. An undeclared key is refused
  // here rather than passing admission and being dropped or rendered by a consumer that never knew it.
  for (const decision of findingsAdmissionDecisions(data)) {
    if (decision.verdict === "refuse") errors.push(`${decision.path}: ${decision.reason}`);
  }
  errors.push(...machinePathRefusals(data));
  if (data.machinePathPass !== undefined && data.machinePathPass !== RUN_PATH_PASS) errors.push(`machinePathPass: expected ${RUN_PATH_PASS}`);
  if (data.legalTerms !== undefined && (!isRecord(data.legalTerms) || typeof data.legalTerms.text !== "string" || data.legalTerms.text.trim() === "")) {
    errors.push("legalTerms.text: expected non-empty string — an empty terms block would render as approved-but-blank");
  }

  // #509: refuse a "done"/"complete" headline over a ledger that isn't. Only checked when a
  // derived ledger is present — a hand-authored legacy doc with no coverage[] has nothing to
  // check against, same back-compat carve-out as validateCoverage above.
  if (Array.isArray(data.coverage) && isRecord(data.meta) && typeof data.meta.headline === "string") {
    const coverage = data.coverage as CoverageRow[];
    const { complete, ranCount, total, gaps } = deriveCompleteness(coverage);
    if (!complete && headlineClaimsCompletion(data.meta.headline)) {
      const gapList = gaps.map((g) => g.module).join(", ");
      errors.push(`meta.headline: claims completion ("${data.meta.headline}") but only ${ranCount}/${total} modules ran — not fully run: ${gapList}. ${completenessStatement(coverage)}`);
    }
  }

  if (!Array.isArray(data.findings)) {
    errors.push("findings: missing or not an array");
    return { ok: false, errors };
  }

  if (builtBundle !== undefined) {
    try { reconcileReadinessBuiltBundleFindingsV1(builtBundle, data.findings as Finding[], data.readiness as ReadinessDeliveryV1 | undefined); }
    catch (error) { errors.push(`builtBundle.findings: ${error instanceof Error ? error.message : "invalid candidate association"}`); }
  }

  const seenIds = new Set<string>();
  data.findings.forEach((f: unknown, i: number) => {
    const at = `findings[${i}]`;
    if (!isRecord(f)) {
      errors.push(`${at}: not an object`);
      return;
    }
    findingFieldErrors(f, at, errors);
    if (typeof f.id === "string") {
      if (seenIds.has(f.id)) errors.push(`${at}.id: duplicate id "${f.id}"`);
      seenIds.add(f.id);
    }
  });

  if (data.populations !== undefined && !errors.length) {
    const expected = populationSummary(data.findings as Finding[]);
    const supplied = data.populations;
    if (!isRecord(supplied) || supplied.total !== expected.total || !isRecord(supplied.counts) || Object.entries(expected.counts).some(([key, count]) => (supplied.counts as Record<string, unknown>)[key] !== count)) errors.push("populations: must reconcile every finding by reviewed disposition");
  }
  if (data.baseline !== undefined && !errors.length) errors.push(...baselineIntegrityErrors(data.baseline, data.findings as Finding[]).map((message) => `baseline: ${message}`));
  if (data.conservation !== undefined && !errors.length) errors.push(...conservationIntegrityErrors(data.conservation, data.findings as Finding[]).map((message) => `conservation: ${message}`));
  return { ok: errors.length === 0, errors };
}

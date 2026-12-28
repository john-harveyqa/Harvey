// Compare evidence only after recording source, producer and assessed-scope compatibility.
import { lstatSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep, win32 } from "node:path";
import { assessmentFor, contentIdentity } from "../report-template/dispositions.mjs";
import { assertsFinding } from "./coverage-presentation.mjs";
import { isWithheldBaselineId, type AuditContext, type BaselineSummary, type Finding, type FindingsDocument, type IdentityMigration } from "./findings.js";
import { createReadinessDisclosureV1, validateReadinessDeliveryV1, type ReadinessDeliveryV1, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import type { StageReceiptV1 } from "./audit-readiness-receipts.js";
import { assertReadinessBuiltBundlePreservedV1, reconcileReadinessBuiltBundleFindingsV1, validateReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";

type ReadinessDrift = "changed" | "unchanged" | "not-comparable" | "unknown";
export interface ReadinessDiffEntry {
  population: "workspaces" | "stages";
  /** The upstream workspace/stage identity, never an array offset or displayed command. */
  id: string;
  status: "new" | "unchanged" | "changed" | "resolved" | "unknown";
  presence: { previous: boolean | null; current: boolean | null };
  configurationDrift: ReadinessDrift;
  outcomeDrift: ReadinessDrift;
  /** A fresh timestamp/log/receipt may change without changing configuration or outcome. */
  receiptChanged: boolean | null;
  previousStatus: StageReceiptV1["status"] | null;
  currentStatus: StageReceiptV1["status"] | null;
  previousConfigurationSha256: string | null;
  currentConfigurationSha256: string | null;
  qualityChange: "not-inferred";
  reason: string;
}

export interface ReadinessDiff {
  schemaVersion: 1;
  kind: "harvey-audit-readiness-diff";
  status: "compared" | "unknown";
  previous: ReadinessDiffEvidence;
  current: ReadinessDiffEvidence;
  /** Retained prior population permits downstream recomputation; it grants no authority. */
  previousDelivery: ReadinessDeliveryV1;
  continuity: ReadinessTargetContinuity;
  executionOutcomeDrift: ReadinessDrift;
  entries: ReadinessDiffEntry[];
  interpretation: {
    identityScope: "upstream-workspace-and-stage-ids";
    targetContinuity: ReadinessTargetContinuity["status"];
    qualityChange: "not-inferred";
    resolved: "evidence-no-longer-in-current-plan";
    unknown: "evidence-unavailable-or-target-continuity-not-established";
  };
}

export interface ReadinessTargetContinuity {
  status: "caller-supplied" | "not-established";
  reason: string;
  provenance: string[];
}

function validateReadinessContinuity(value: unknown): ReadinessTargetContinuity {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid readiness diff continuity");
  const row = value as Record<string, unknown>;
  if (Object.keys(row).length !== 3 || !["status", "reason", "provenance"].every((key) => Object.hasOwn(row, key))
    || !["caller-supplied", "not-established"].includes(String(row.status))
    || typeof row.reason !== "string" || !row.reason.trim()
    || !Array.isArray(row.provenance) || row.provenance.length === 0 || row.provenance.some((item) => typeof item !== "string" || !item.trim())) throw new Error("Invalid readiness diff continuity");
  return { status: row.status as ReadinessTargetContinuity["status"], reason: row.reason, provenance: [...row.provenance] as string[] };
}

type ReadinessDiffEvidence =
  | { state: "available"; status: ReadinessEvidenceDeliveryV1["status"]; cleanupStatus: ReadinessEvidenceDeliveryV1["execution"]["cleanup"]["status"]; sourceContentSha256: string; originalPlanSha256: string; descriptorSha256: string; executionSha256: string }
  | Pick<Extract<ReadinessDeliveryV1, { state: "not-assessed" }>, "state" | "reasonCode" | "reason" | "provenance" | "falsifier">;

function readinessEvidence(delivery: ReadinessDeliveryV1): ReadinessDiffEvidence {
  if (delivery.state === "available") return {
    state: "available", status: delivery.status, cleanupStatus: delivery.execution.cleanup.status, sourceContentSha256: delivery.bindings.sourceContentSha256,
    originalPlanSha256: delivery.bindings.originalPlanSha256,
    descriptorSha256: delivery.bindings.descriptorSha256, executionSha256: delivery.bindings.executionSha256,
  };
  return { state: delivery.state, reasonCode: delivery.reasonCode, reason: delivery.reason, provenance: [...delivery.provenance], falsifier: delivery.falsifier };
}

function readinessComparable(value: unknown): string {
  function canonical(value: unknown): unknown {
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, "en")).map(([key, nested]) => [key, canonical(nested)]));
    return value;
  }
  return JSON.stringify(canonical(value));
}

function readinessOutcome(receipt: StageReceiptV1): unknown {
  const execution = receipt.execution;
  return {
    status: receipt.status, executionKind: execution.kind,
    environment: receipt.environment,
    diagnostic: receipt.status === "passed" ? null : receipt.diagnostic,
    blockedByStageIds: receipt.status === "not-assessed" ? [...receipt.blockedByStageIds].sort() : [],
    ...(execution.kind === "install-lifecycle" ? { fulfilledByStageId: execution.fulfilledByStageId } : {}),
    ...(execution.kind === "process" ? {
      processState: execution.process.state, succeeded: execution.process.succeeded,
      exit: execution.process.exit && { code: execution.process.exit.code, signal: execution.process.exit.signal },
      close: execution.process.close && { code: execution.process.close.code, signal: execution.process.close.signal },
      errors: execution.process.errors,
      termination: { reason: execution.process.termination.reason, tree: execution.process.termination.tree, stdioForcedClosed: execution.process.termination.stdioForcedClosed },
      streams: [execution.process.stdout, execution.process.stderr].map(({ complete, truncated, redactionTruncated }) => ({ complete, truncated, redactionTruncated })),
    } : {}),
  };
}

function readinessExecutionOutcome(delivery: ReadinessEvidenceDeliveryV1): unknown {
  const cleanup = delivery.execution.cleanup;
  return {
    status: delivery.status,
    cleanup: "removal" in cleanup ? {
      status: cleanup.status, removal: cleanup.removal,
      source: cleanup.source.status === "passed" ? { status: "passed" } : { status: cleanup.source.status, reasonCode: cleanup.source.reasonCode, reason: cleanup.source.reason, falsifier: cleanup.source.falsifier },
    } : cleanup.status === "not-required" ? { status: cleanup.status, reason: cleanup.reason }
      : { status: cleanup.status, reasonCode: cleanup.reasonCode, reason: cleanup.reason, falsifier: cleanup.falsifier },
  };
}

interface ReadinessComparisonUnit {
  configuration: unknown;
  outcome: unknown;
  receipt: unknown;
  status: StageReceiptV1["status"] | null;
  configurationSha256: string | null;
}

function readinessComparisonUnits(delivery: ReadinessEvidenceDeliveryV1): Record<ReadinessDiffEntry["population"], Map<string, ReadinessComparisonUnit>> {
  const receipts = new Map(delivery.execution.stages.map((row) => [row.stageId, row]));
  const stages = new Map<string, ReadinessComparisonUnit>();
  for (const stage of delivery.descriptor.stages) {
    const receipt = receipts.get(stage.id)!;
    const toolchain = receipt.toolchain;
    stages.set(stage.id, {
      configuration: {
        configurationSha256: stage.configurationSha256,
        assessment: stage.assessment, safety: stage.safety,
        command: stage.assessment === "planned" ? stage.command : null,
        prerequisiteStageIds: [...stage.prerequisiteStageIds].sort(), requiredEnvNames: [...stage.requiredEnvNames].sort(),
        toolchain: toolchain && { controller: toolchain.controller, requestedVersion: toolchain.requestedVersion, observedVersion: toolchain.observedVersion },
      },
      outcome: readinessOutcome(receipt), receipt,
      status: receipt.status, configurationSha256: stage.configurationSha256,
    });
  }
  const workspaces = new Map<string, ReadinessComparisonUnit>();
  for (const workspace of delivery.descriptor.workspaces) {
    const stageIds = [...workspace.stageIds].sort();
    workspaces.set(workspace.id, {
      configuration: { dir: workspace.dir, manifestPath: workspace.manifestPath, installStageId: workspace.installStageId, stageIds, stages: stageIds.map((id) => [id, stages.get(id)!.configuration]) },
      outcome: stageIds.map((id) => [id, stages.get(id)!.outcome]),
      receipt: stageIds.map((id) => [id, stages.get(id)!.receipt]),
      // Upstream has stage outcomes; it does not issue an aggregate workspace pass.
      status: null, configurationSha256: null,
    });
  }
  return { workspaces, stages };
}

/** Compare complete upstream populations. A disappearance is evidence removal, never remediation. */
export function diffReadiness(previousInput: ReadinessDeliveryV1 | undefined, currentInput: ReadinessDeliveryV1 | undefined, continuityInput: ReadinessTargetContinuity = { status: "caller-supplied", reason: "The caller requested comparison of these retained evidence populations. Target continuity is a caller declaration, not authenticated execution.", provenance: ["diffReadiness inputs"] }): ReadinessDiff {
  const continuity = validateReadinessContinuity(continuityInput);
  const read = (input: ReadinessDeliveryV1 | undefined) => input === undefined ? createReadinessDisclosureV1("readiness-field-absent") : validateReadinessDeliveryV1(input);
  const previous = read(previousInput);
  const current = read(currentInput);
  const available = previous.state === "available" && current.state === "available" && continuity.status === "caller-supplied";
  const empty = () => ({ workspaces: new Map<string, ReadinessComparisonUnit>(), stages: new Map<string, ReadinessComparisonUnit>() });
  const before = previous.state === "available" ? readinessComparisonUnits(previous) : empty();
  const after = current.state === "available" ? readinessComparisonUnits(current) : empty();
  const entries: ReadinessDiffEntry[] = [];
  for (const population of ["workspaces", "stages"] as const) {
    const ids = [...new Set([...before[population].keys(), ...after[population].keys()])].sort((a, b) => a.localeCompare(b, "en"));
    for (const id of ids) {
      const prior = before[population].get(id);
      const present = after[population].get(id);
      const drift = (field: "configuration" | "outcome"): ReadinessDrift => !available ? "unknown" : !prior || !present ? "not-comparable" : readinessComparable(prior[field]) === readinessComparable(present[field]) ? "unchanged" : "changed";
      const configurationDrift = drift("configuration");
      const outcomeDrift = drift("outcome");
      const status: ReadinessDiffEntry["status"] = !available ? "unknown" : !prior ? "new" : !present ? "resolved" : configurationDrift === "changed" || outcomeDrift === "changed" ? "changed" : "unchanged";
      entries.push({
        population, id, status,
        presence: { previous: previous.state === "available" ? Boolean(prior) : null, current: current.state === "available" ? Boolean(present) : null },
        configurationDrift, outcomeDrift,
        receiptChanged: available && prior && present ? readinessComparable(prior.receipt) !== readinessComparable(present.receipt) : null,
        previousStatus: prior?.status ?? null, currentStatus: present?.status ?? null,
        previousConfigurationSha256: prior?.configurationSha256 ?? null, currentConfigurationSha256: present?.configurationSha256 ?? null,
        qualityChange: "not-inferred",
        reason: status === "unknown" ? continuity.status === "not-established" ? `Target continuity is not established: ${continuity.reason} Retained populations remain visible; cross-target drift is unknown.` : "A complete readiness population is unavailable on at least one side. Presence, disappearance and outcome change cannot be established."
          : status === "new" ? "This upstream identity is present only in the current complete readiness population. No quality improvement is inferred."
            : status === "resolved" ? "This upstream identity is no longer present in the current complete readiness plan. Resolved describes evidence presence only; remediation is not established."
              : status === "changed" ? `The same upstream identity has ${configurationDrift === "changed" ? "configuration drift" : "unchanged configuration"} and ${outcomeDrift === "changed" ? "outcome drift" : "unchanged outcome"}. No quality improvement is inferred.`
                : "The upstream identity, configuration and outcome are unchanged. Receipt timing and output evidence remain separately identified.",
      });
    }
  }
  return {
    schemaVersion: 1, kind: "harvey-audit-readiness-diff", status: available ? "compared" : "unknown",
    previous: readinessEvidence(previous), current: readinessEvidence(current), previousDelivery: previous, continuity, entries,
    executionOutcomeDrift: !available ? "unknown" : readinessComparable(readinessExecutionOutcome(previous)) === readinessComparable(readinessExecutionOutcome(current)) ? "unchanged" : "changed",
    interpretation: { identityScope: "upstream-workspace-and-stage-ids", targetContinuity: continuity.status, qualityChange: "not-inferred", resolved: "evidence-no-longer-in-current-plan", unknown: "evidence-unavailable-or-target-continuity-not-established" },
  };
}

/** Recompute every declaration from the retained prior and the delivered current carrier. */
export function validateReadinessDiffV1(value: unknown, currentInput: ReadinessDeliveryV1 | undefined): ReadinessDiff {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid readiness diff");
  const row = value as Record<string, unknown>;
  if (row.schemaVersion !== 1 || row.kind !== "harvey-audit-readiness-diff" || !Object.hasOwn(row, "previousDelivery")) throw new Error("Unknown or incomplete readiness diff schema");
  const previous = validateReadinessDeliveryV1(row.previousDelivery);
  const expected = diffReadiness(previous, currentInput, validateReadinessContinuity(row.continuity));
  if (readinessComparable(value) !== readinessComparable(expected)) throw new Error("Readiness diff does not match retained prior and delivered current evidence");
  return expected;
}

/**
 * The identity an audit context holds for the audited folder: a digest of its path, never the path (GitLab #2303: the
 * path names the operator's folders above the target, and the document, the report and the SARIF file carry it). The
 * same folder gives the same identity, a different one a different identity, which is all the comparison reads.
 */
export const auditTargetId = (path: string): string => `target:${createHash("sha256").update(path).digest("hex").slice(0, 16)}`;

// A context written before the identity was a digest holds the absolute path; it names the same target as the digest of that path.
const withTargetIdentity = (context: AuditContext): AuditContext => (isAbsolute(context.target?.id ?? "") ? { ...context, target: { ...context.target, id: auditTargetId(context.target.id) } } : context);

/**
 * GitLab #1471 (operator ruling 2026-11-18): the version of the finding identity. Version 2 read every backslash in
 * a location as a path separator, so `src/a\b.ts` and `src/a/b.ts` were one finding. Version 3 reads a backslash as
 * a separator only where the location or its root is Windows-shaped (a drive letter or a UNC prefix); anywhere else
 * it is a filename character, as the target-path identity contract has it (src/scan/target-path-identity.ts).
 * The two versions give the same identity for every location that holds no such backslash.
 */
export const FINDING_IDENTITY_VERSION = 3;

export interface FindingIdentityOptions {
  /** Authoritative root that file locations are relative to. */
  root?: string;
  /** 2 computes the superseded identity, for the migration map from it; the default is FINDING_IDENTITY_VERSION. */
  identityVersion?: 2 | typeof FINDING_IDENTITY_VERSION;
  /** Override the root filesystem's case policy. Auto-detected when possible. */
  caseSensitive?: boolean;
  priorContext?: AuditContext;
  currentContext?: AuditContext;
  migrations?: IdentityMigration[];
  /**
   * GitLab #2807: positions of prior findings whose detail was withheld (reprintBaselineFindings). One that kept its id matches
   * by taxonomy, location and that id; one whose id was withheld too matches nothing and stays unresolved.
   */
  withheldPrior?: ReadonlySet<number>;
}

function withoutLinePosition(location: string): string {
  return location
    .replace(/#l\d+(?:-l?\d+)?/gi, "") // GitHub blob anchors: #L42, #L42-L48
    // A secret scanner's `[<scope>] path:start-end` (gitleaks prints a multi-line match's span since GitLab
    // #1866, 306-R3-1): the end line is churn too, so a key that moves or grows keeps one identity. Only a
    // scope-labelled location: an M4 clone pair `a.ts:84-104 ↔ b.ts:85-105` keeps its end lines, which are
    // what tell two pairs between the same files apart (306-R4-1).
    .replace(/^(\[[^\]]*\]\s*.+?:\d+(?::\d+)?)-\d+(?::\d+)?/, "$1")
    .replace(/:\d+(?::\d+)?/g, "") // path:line or path:line:col
    .replace(/\(?\blines?\s+\d+(?:\s*[-–]\s*\d+)?\)?/gi, "") // "(line 42)", "lines 10-20"
    .replace(/\s+/g, " ")
    .trim();
}

function looksLikeFileLocation(value: string): boolean {
  return /[/\\]/.test(value) || /(?:^|[/\\])[^/\\\s]+\.[a-z0-9_-]+$/i.test(value);
}

function alternateCase(value: string): string | undefined {
  const at = value.search(/[a-z]/i);
  if (at < 0) return undefined;
  const c = value[at]!;
  const swapped = c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase();
  return `${value.slice(0, at)}${swapped}${value.slice(at + 1)}`;
}

function rootIsCaseSensitive(root: string): boolean {
  const alt = alternateCase(basename(root));
  if (!alt || alt === basename(root)) return true;
  try {
    const exact = lstatSync(root);
    const caseVariant = lstatSync(join(dirname(root), alt));
    // On a case-insensitive filesystem both spellings resolve to the same inode. A distinct sibling
    // differing only by case proves the opposite and must never be collapsed.
    return exact.dev !== caseVariant.dev || exact.ino !== caseVariant.ino;
  } catch {
    return true;
  }
}

function realpathIfPresent(path: string): string | undefined {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
}

function isOutside(relativePath: string): boolean {
  return relativePath === ".." || relativePath.startsWith("../") || isAbsolute(relativePath);
}

function pathUsesSymlink(root: string, candidate: string, options: FindingIdentityOptions): boolean {
  const rel = relative(root, candidate);
  if (isOutside(rel)) return false;
  let cursor = root;
  const parts = rel.split(options.identityVersion === 2 ? /[\\/]/ : sep).filter(Boolean);
  try {
    if (lstatSync(cursor).isSymbolicLink()) return true;
    for (const part of parts) {
      cursor = join(cursor, part);
      if (lstatSync(cursor).isSymbolicLink()) return true;
    }
  } catch {
    return false;
  }
  return false;
}

function canonicalWindowsPath(path: string, options: FindingIdentityOptions): string {
  const windowsPath = path.replace(/\//g, "\\");
  const root = options.root?.replace(/\//g, "\\");
  if (!root) {
    const normalized = win32.normalize(windowsPath).replace(/\\/g, "/");
    return `unbound:${(options.caseSensitive ?? false) ? normalized : normalized.toLowerCase()}`;
  }

  const rootPath = win32.resolve(root);
  const candidate = win32.isAbsolute(windowsPath) ? win32.normalize(windowsPath) : win32.resolve(rootPath, windowsPath);
  const rel = win32.relative(rootPath, candidate).replace(/\\/g, "/") || ".";
  const caseSensitive = options.caseSensitive ?? false;
  const canonical = caseSensitive ? rel : rel.toLowerCase();
  return isOutside(rel) || win32.isAbsolute(rel) ? `external:${canonical}` : canonical;
}

function canonicalPosixPath(path: string, options: FindingIdentityOptions): string {
  // A `//server/share` root is a UNC root spelled with forward slashes (GitLab #1404), so a backslash under it separates.
  const foldsBackslash = options.identityVersion === 2 || /^\/\/[^/]/.test(options.root ?? "");
  const normalized = posix.normalize(foldsBackslash ? path.replace(/\\/g, "/") : path);
  if (!options.root) {
    if (normalized === ".." || normalized.startsWith("../") || normalized.startsWith("/")) {
      return `unbound:${normalized}`;
    }
    return options.caseSensitive === false ? normalized.toLowerCase() : normalized;
  }

  const rootLexical = resolve(options.root);
  const rootReal = realpathIfPresent(rootLexical) ?? rootLexical;
  const candidateLexical = isAbsolute(normalized) ? resolve(normalized) : resolve(rootLexical, normalized);
  const lexicalRel = relative(rootLexical, candidateLexical);
  const observedReal = realpathIfPresent(candidateLexical);
  // A case-insensitive host can resolve a spelling that would be distinct under an explicit
  // case-sensitive policy. Keep the lexical spelling unless an actual symlink requires realpath.
  const useObservedReal = options.caseSensitive !== true || pathUsesSymlink(rootLexical, candidateLexical, options);
  const candidate = (useObservedReal ? observedReal : undefined)
    ?? (isOutside(lexicalRel) ? candidateLexical : resolve(rootReal, lexicalRel));
  // Version 3 turns only the host's own separator into "/": on a POSIX host a backslash here is part of a name.
  const relNative = relative(rootReal, candidate);
  const rel = (foldsBackslash ? relNative.replace(/\\/g, "/") : relNative.split(sep).join("/")) || ".";
  const caseSensitive = options.caseSensitive ?? rootIsCaseSensitive(rootReal);
  const canonical = caseSensitive ? rel : rel.toLowerCase();
  return isOutside(rel) ? `external:${canonical}` : canonical;
}

function canonicalFileLocation(path: string, options: FindingIdentityOptions): string {
  const root = options.root?.replace(/\\/g, "/");
  // A backslash UNC root is Windows whatever the location's separators: under the POSIX branch an
  // in-root `//server/share/repo/src/a.ts` became external (GitLab #1404).
  const windows = /^[a-z]:[/\\]/i.test(path) || /^[a-z]:[/\\]/i.test(root ?? "") || path.startsWith("\\\\") || (options.root?.startsWith("\\\\") ?? false);
  return windows ? canonicalWindowsPath(path, options) : canonicalPosixPath(path, options);
}

// Strip positional churn and canonicalize file paths at the project-root boundary. File case is
// governed by the authoritative root, while descriptive non-file locations retain legacy folding.
export function normalizeLocation(location: string, options: FindingIdentityOptions = {}): string {
  const stripped = withoutLinePosition(location).replace(/^\[[^\]]*\]\s*/, "");
  const suffix = /\s+(\([^)]*\))$/.exec(stripped);
  const candidate = suffix ? stripped.slice(0, suffix.index).trim() : stripped;
  if (!looksLikeFileLocation(candidate)) return stripped.toLowerCase();

  const canonical = canonicalFileLocation(candidate, options);
  return suffix ? `${canonical} ${suffix[1]!.toLowerCase()}` : canonical;
}

// GitLab #1411 split the shared M2 app-route labels into one taxonomy per replayed class; a legacy
// row keeps its class only in its id (`M2-APP-<CLASS>` / `M2-EXT-<CLASS>`). The alias in
// `normalizeTaxonomy` gives a legacy row the per-class IDENTITY of its successor (diff candidate
// keys). It does NOT change a marker already stored in a tracker: that text was computed by the old
// code, which is what `legacyFindingIdentity` reproduces. Whether the diff's `unresolved / possible
// carry-over` outcome satisfies "persistent" is an open operator ruling (awaiting-decision, #1464).
const LEGACY_M2_TAXONOMY: readonly { label: string; idPrefix: string; perClass: string }[] = [
  { label: "m2 — app-route / seam probe", idPrefix: "M2-APP-", perClass: "m2 — app-route / " },
  { label: "m2 — external-target app-route probe", idPrefix: "M2-EXT-", perClass: "m2 — external-target app-route / " },
];

function normalizeTaxonomy(f: Finding): string {
  const t = (f.taxonomy || f.category || "").toLowerCase().trim().replace(/\s+/g, " ");
  const legacy = LEGACY_M2_TAXONOMY.find((l) => l.label === t);
  const cls = legacy && f.id?.startsWith(legacy.idPrefix) ? f.id.slice(legacy.idPrefix.length).trim().toLowerCase() : "";
  return legacy && cls ? `${legacy.perClass}${cls}` : t;
}

// The identity pre-#1411 code computed for a per-class M2 app-route row (its shared taxonomy label):
// the text inside a tracker marker filed before the rename. Undefined for any other finding.
export function legacyFindingIdentity(f: Finding, options: FindingIdentityOptions = {}): string | undefined {
  const t = normalizeTaxonomy(f);
  // Keyed on label history, not the id prefix: only rows whose taxonomy is exactly the per-class
  // label of their own id's class ever carried the shared label. `M2-APP-XTENANT-BOLA` never did.
  const legacy = LEGACY_M2_TAXONOMY.find((l) => f.id?.startsWith(l.idPrefix) && t === `${l.perClass}${f.id.slice(l.idPrefix.length).trim().toLowerCase()}`);
  return legacy ? `${legacy.label}::${normalizeLocation(f.location, options)}` : undefined;
}

// A candidate-location key; semantic evidence and provenance are checked before matching.
export function findingIdentity(f: Finding, options: FindingIdentityOptions = {}): string {
  return `${normalizeTaxonomy(f)}::${normalizeLocation(f.location, options)}`;
}

type SupersededIdentityMatch = NonNullable<NonNullable<BaselineSummary["comparison"]>["supersededIdentityMatches"]>[number];

const SUPERSEDED_IDENTITY_REASON = "A prior finding matches this one only under finding-identity version 2, which read a backslash in a file path as a folder separator. Version 3 reads it as part of the file name, so the two are the same finding only when a reviewed identity migration says so.";

interface BaselineDiff {
  findings: Finding[];
  resolved: Finding[];
  unresolved: Finding[];
  counts: { resolved: number; persistent: number; new: number };
  comparison: NonNullable<BaselineSummary["comparison"]>;
}

function contextComplete(c: AuditContext | undefined): c is AuditContext {
  return !!c && typeof c.engagementId === "string" && !!c.engagementId.trim()
    && ["client-audit", "same-run-checkpoint"].includes(c.kind)
    && !!c.target?.id && !!c.target.revision && !!c.schemaVersion
    && !!c.producerVersions && Object.keys(c.producerVersions).length > 0
    && Object.values(c.producerVersions).every((v) => typeof v === "string" && !!v.trim())
    && Array.isArray(c.assessedScope) && c.assessedScope.length > 0
    && c.assessedScope.every((v) => typeof v === "string" && !!v.trim()) && typeof c.scopeComplete === "boolean";
}

function comparisonContext(options: FindingIdentityOptions): Pick<BaselineDiff["comparison"], "kind" | "limitations"> {
  const a = options.priorContext;
  const b = options.currentContext;
  const answer = (kind: BaselineDiff["comparison"]["kind"], reason: string): Pick<BaselineDiff["comparison"], "kind" | "limitations"> => ({
    kind, limitations: [...new Set([reason, ...(a?.limitations ?? []).map((item) => `Prior audit: ${item}`), ...(b?.limitations ?? []).map((item) => `Current audit: ${item}`)])],
  });
  if (!contextComplete(a) || !contextComplete(b)) return answer("incompatible", "Missing engagement, target revision, producer/schema versions or assessed-scope provenance. Unmatched identities remain unresolved; absence is not remediation.");
  if (a.target.id !== b.target.id) return answer("incompatible", "Baseline and current evidence name different targets.");
  if ([a, b].some((context) => context.provenance && (!context.provenance.target.complete || !context.provenance.target.stable || !context.provenance.engine.complete || !context.provenance.engine.stable))) return answer("incompatible", "Source or engine observation was incomplete or changed during execution; one comparable revision is unproved.");
  if (a.engagementId === b.engagementId || a.kind === "same-run-checkpoint" || b.kind === "same-run-checkpoint") return answer("same-run-checkpoint", "This comparison includes a checkpoint from the same engagement, not a prior client audit. It measures capture changes, not client remediation.");
  if (a.producerAssignments && b.producerAssignments) {
    const priorAssignments = a.producerAssignments, currentAssignments = b.producerAssignments;
    const changed = Object.keys(priorAssignments).some((scope) => Object.hasOwn(currentAssignments, scope)
      && JSON.stringify([...new Set(priorAssignments[scope])].sort()) !== JSON.stringify([...new Set(currentAssignments[scope])].sort()));
    if (changed) return answer("tool-change", "Producer versions assigned to an existing assessed scope changed. New and absent observations are not attributed to source regressions or remediation.");
  } else {
    const ambiguous = (context: AuditContext): boolean => {
      const versions = new Map<string, Set<string>>();
      for (const key of Object.keys(context.producerVersions)) {
        let pair: unknown;
        try { pair = JSON.parse(key); } catch { continue; }
        if (!Array.isArray(pair) || pair.length !== 2 || pair.some((value) => typeof value !== "string")) continue;
        const values = versions.get(pair[0] as string) ?? new Set<string>();
        values.add(pair[1] as string); versions.set(pair[0] as string, values);
      }
      return [...versions.values()].some((values) => values.size > 1);
    };
    if (!!a.producerAssignments !== !!b.producerAssignments || ambiguous(a) || ambiguous(b)) return answer("incompatible", "Producer-to-scope version assignments are unavailable for one or both audits. Global producer versions cannot establish which version examined each scope.");
  }
  const producerKey = (c: AuditContext): string => JSON.stringify(Object.entries(c.producerVersions).sort(([a], [b]) => a.localeCompare(b)));
  const versionSets = (context: AuditContext): Map<string, Set<string>> => {
    const versions = new Map<string, Set<string>>();
    for (const [key, version] of Object.entries(context.producerVersions)) {
      let pair: unknown;
      try { pair = JSON.parse(key); } catch { continue; }
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || pair[1] !== version) continue;
      const values = versions.get(pair[0]) ?? new Set<string>();
      values.add(version); versions.set(pair[0], values);
    }
    return versions;
  };
  const priorVersions = versionSets(a), currentVersions = versionSets(b);
  const changedProducerVersion = [...priorVersions].some(([name, versions]) => currentVersions.has(name)
    && JSON.stringify([...versions].sort()) !== JSON.stringify([...currentVersions.get(name)!].sort()));
  const changedVersion = Object.keys(a.producerVersions).some((key) => key in b.producerVersions && a.producerVersions[key] !== b.producerVersions[key]);
  if (a.schemaVersion !== b.schemaVersion || changedVersion || changedProducerVersion) return answer("tool-change", "Producer, rule or schema versions changed. New and absent observations are not attributed to source regressions or remediation.");
  if (!a.scopeComplete || !b.scopeComplete || JSON.stringify([...new Set(a.assessedScope)].sort()) !== JSON.stringify([...new Set(b.assessedScope)].sort())) return answer("scope-change", "Assessed scope changed or is incomplete. Expanded and missing observations do not establish new or resolved defects.");
  if (producerKey(a) !== producerKey(b)) return answer("tool-change", "The producer population changed within the declared scope. New and absent observations are not attributed to source changes.");
  if (a.provenance?.configurationSha256 !== b.provenance?.configurationSha256 || JSON.stringify(a.provenance?.inputBindings) !== JSON.stringify(b.provenance?.inputBindings)) return answer("scope-change", "Effective configuration or consumed external inputs changed or lack comparable bindings; source-only attribution is unproved.");
  if (a.target.revision === b.target.revision) return answer("same-source", "The target revision is unchanged. Unmatched observations require identity or capture review; no source regression/remediation is claimed.");
  return answer("source-change", "Counts cover only reviewed defects and current health findings within identical, complete assessed scope and producer/schema versions. Ambiguous identities and pending reviews remain unresolved.");
}

export function semanticFindingIdentity(f: Finding, options: FindingIdentityOptions = {}): string {
  const normalized = (s: string): string => s.replace(/\s+/g, " ").trim();
  return createHash("sha256").update(JSON.stringify([findingIdentity(f, options), f.category, f.module, f.dependency, f.cwe, normalized(f.title), normalized(f.evidence), normalized(f.impact), normalized(f.fix)])).digest("hex");
}

export function diffAgainstBaseline(baseline: Finding[], current: Finding[], givenOptions: FindingIdentityOptions = {}): BaselineDiff {
  const options = { ...givenOptions, ...(givenOptions.priorContext ? { priorContext: withTargetIdentity(givenOptions.priorContext) } : {}), ...(givenOptions.currentContext ? { currentContext: withTargetIdentity(givenOptions.currentContext) } : {}) };
  const compatibility = comparisonContext(options);
  // This is a conservative surface classification, not a candidate identity join. Legacy rows
  // without a companion also cannot prove that a later source-only audit examined their output.
  const builtClient = (finding: Finding): boolean => finding.taxonomy === "Client-inlined secret — pattern candidate"
    || finding.location.startsWith("[built-client-assets] ");
  const bundleLimitation = "Built-client source, selection and scanner coverage comparability has not been established; unmatched candidates remain unresolved and absence is not remediation.";
  if ([...baseline, ...current].some(builtClient)) compatibility.limitations.push(bundleLimitation);
  if (options.priorContext && options.currentContext && !options.priorContext.producerAssignments && !options.currentContext.producerAssignments) compatibility.limitations.push("Legacy audit contexts do not bind producer versions to individual assessed scopes; that assignment was not verified.");
  const matched = new Set<number>();
  const indexKeys = (keys: string[]): Map<string, number[]> => {
    const index = new Map<string, number[]>();
    keys.forEach((key, i) => { const bucket = index.get(key) ?? []; bucket.push(i); index.set(key, bucket); });
    return index;
  };
  const priorContent = indexKeys(baseline.map(contentIdentity));
  const currentContentKeys = current.map(contentIdentity);
  const currentContent = indexKeys(currentContentKeys);
  const priorKeys = baseline.map((f) => semanticFindingIdentity(f, options));
  const priorSemantic = indexKeys(priorKeys);
  const withheld = options.withheldPrior ?? new Set<number>();
  const withheldKey = (f: Finding): string => `${findingIdentity(f, options)}\u0000${f.id}`;
  const priorWithheld = indexKeys(baseline.map((f, i) => withheld.has(i) && !isWithheldBaselineId(f.id) ? withheldKey(f) : ""));
  const priorTaxonomy = indexKeys(baseline.map(normalizeTaxonomy));
  const currentTaxonomy = new Set(current.map(normalizeTaxonomy));
  const migrationRows = options.migrations ?? [];
  const validMigrations = migrationRows.filter((m) => typeof m.reason === "string" && m.reason.trim() && typeof m.reviewedBy === "string" && m.reviewedBy.trim()
    && priorContent.get(m.priorContentKey)?.length === 1 && currentContent.get(m.currentContentKey)?.length === 1
    && migrationRows.filter((x) => x.priorContentKey === m.priorContentKey || x.currentContentKey === m.currentContentKey).length === 1);
  const migrationsByCurrent = new Map(validMigrations.map((m) => [m.currentContentKey, m]));
  const reservedForMigration = new Set(validMigrations.map((m) => priorContent.get(m.priorContentKey)![0]!));
  // A row the report lists among the findings (src/coverage-presentation.mjs): a class it declares does not change that.
  const eligible = (f: Finding): boolean => assertsFinding({ ...f, assessment: assessmentFor(f) });
  const canClaim = compatibility.kind === "source-change";
  let matchCount = 0;
  const unmatchedCurrent: number[] = [];
  const currentKeys: string[] = [];
  const mapped = current.map((f, at): Finding => {
    const key = semanticFindingIdentity(f, options);
    currentKeys[at] = key;
    const migration = migrationsByCurrent.get(currentContentKeys[at]!);
    const specificLocation = looksLikeFileLocation(withoutLinePosition(f.location));
    const bucket = migration ? priorContent.get(migration.priorContentKey) : specificLocation ? priorSemantic.get(key) : undefined;
    while (bucket?.length && (matched.has(bucket[bucket.length - 1]!) || (!migration && reservedForMigration.has(bucket[bucket.length - 1]!)))) bucket.pop();
    let index = bucket?.pop() ?? -1;
    let byIdentity = false;
    if (index < 0 && !migration && specificLocation && withheld.size > 0) {
      const identityBucket = priorWithheld.get(withheldKey(f));
      while (identityBucket?.length && matched.has(identityBucket[identityBucket.length - 1]!)) identityBucket.pop();
      index = identityBucket?.pop() ?? -1;
      byIdentity = index >= 0;
    }
    if (index >= 0 && options.priorContext?.target?.id && options.priorContext.target.id === options.currentContext?.target?.id) {
      matched.add(index); matchCount++;
      return { ...f, baselineStatus: compatibility.kind === "same-run-checkpoint" ? "checkpoint" : "persistent", baselineReason: migration ? `Reviewed identity migration: ${migration.reason} (${migration.reviewedBy}).` : byIdentity ? "Matching taxonomy, normalized location and finding id; the prior finding's detail was withheld because it was written before the current printing of dependency sources." : "Matching semantic evidence and normalized location; producer display IDs are not identity." };
    }
    unmatchedCurrent.push(at);
    const candidates = priorTaxonomy.get(normalizeTaxonomy(f)) ?? [];
    const sourceNew = canClaim && !builtClient(f) && eligible(f) && candidates.length === 0;
    const status = sourceNew ? "new" : compatibility.kind === "same-run-checkpoint" ? "checkpoint" : compatibility.kind === "tool-change" || compatibility.kind === "scope-change" || compatibility.kind === "incompatible" ? compatibility.kind : "unresolved";
    return { ...f, baselineStatus: status, baselineReason: sourceNew ? "Current actionable observation absent from the comparable prior scope." : candidates.length ? "Possible prior identity has changed evidence or location; explicit reviewed migration is required." : compatibility.limitations.join(" "), ...(candidates.length ? { lowConfidenceMatch: baseline[candidates[0]!]!.id } : {}) };
  });
  // GitLab #1471: the migration map from identity version 2. A pair that version 2 joined and version 3 does not
  // (one side spells a backslash that version 2 read as a separator) is named, never applied: whether `src\a.ts`
  // was another spelling of `src/a.ts` or a different file is a reviewer's call, recorded in identityMigrations.
  // The pair is decided by comparing the two computed identities, never by the location's text: a link can resolve
  // to a backslash name, and a pair equal under version 3 is unmatched for another reason (provenance, target).
  const supersededMatches: SupersededIdentityMatch[] = [];
  const supersededPrior = new Set<number>();
  const findings = [...mapped];
  const openPrior = baseline.flatMap((_, i) => (matched.has(i) || (withheld.has(i) && isWithheldBaselineId(baseline[i]!.id)) ? [] : [i]));
  if (unmatchedCurrent.length > 0 && openPrior.length > 0) {
    const superseded = { ...options, identityVersion: 2 as const };
    const priorSuperseded = new Map<string, number[]>();
    for (const i of openPrior) {
      const key = semanticFindingIdentity(baseline[i]!, superseded);
      priorSuperseded.set(key, [...(priorSuperseded.get(key) ?? []), i]);
    }
    for (const at of unmatchedCurrent) {
      const f = current[at]!;
      if (!looksLikeFileLocation(withoutLinePosition(f.location))) continue;
      const partners = (priorSuperseded.get(semanticFindingIdentity(f, superseded)) ?? []).filter((i) => priorKeys[i] !== currentKeys[at]);
      if (partners.length === 0) continue;
      for (const i of partners) {
        supersededPrior.add(i);
        supersededMatches.push({ supersededVersion: 2, priorId: baseline[i]!.id, currentId: f.id, priorContentKey: contentIdentity(baseline[i]!), currentContentKey: currentContentKeys[at]! });
      }
      findings[at] = { ...findings[at]!, baselineReason: SUPERSEDED_IDENTITY_REASON, lowConfidenceMatch: baseline[partners[0]!]!.id };
    }
  }
  // A later exact match may consume a candidate. Only still-unmatched prior evidence can resolve.
  const resolved: Finding[] = [];
  const unresolved: Finding[] = [];
  baseline.forEach((f, i) => {
    if (matched.has(i)) return;
    const ambiguous = currentTaxonomy.has(normalizeTaxonomy(f));
    if (withheld.has(i) && isWithheldBaselineId(f.id)) unresolved.push({ ...f, baselineStatus: "unresolved", baselineReason: "The prior finding's detail and id were withheld because they were written before the current printing of dependency sources; it is not compared." });
    else if (canClaim && !builtClient(f) && eligible(f) && !ambiguous) resolved.push({ ...f, baselineStatus: "resolved", baselineReason: "Absent from the same complete scope with unchanged producer/schema versions at a later target revision." });
    else unresolved.push({ ...f, baselineStatus: "unresolved", baselineReason: builtClient(f) ? bundleLimitation : supersededPrior.has(i) ? SUPERSEDED_IDENTITY_REASON : ambiguous ? "Possible changed identity remains unresolved; absence is not a resolution." : compatibility.limitations.join(" ") });
  });
  const comparison: BaselineDiff["comparison"] = { ...compatibility,
    ...(options.priorContext ? { prior: options.priorContext } : {}), ...(options.currentContext ? { current: options.currentContext } : {}), migrations: validMigrations,
    denominators: { prior: baseline.length, current: current.length, matched: matchCount,
      comparablePrior: canClaim ? baseline.filter((finding) => eligible(finding) && !builtClient(finding)).length : 0, comparableCurrent: canClaim ? current.filter((finding) => eligible(finding) && !builtClient(finding)).length : 0,
      unresolvedPrior: unresolved.length, unresolvedCurrent: findings.length - matchCount - findings.filter((f) => f.baselineStatus === "new").length },
  };
  if (supersededMatches.length > 0) {
    comparison.supersededIdentityMatches = supersededMatches;
    comparison.limitations.push(`${supersededMatches.length} pair(s) of prior and current findings match only under finding-identity version 2, which read a backslash in a file path as a folder separator. They are listed as candidates and stay unresolved until a reviewed identity migration joins them.`);
  }
  if (validMigrations.length !== migrationRows.length) comparison.limitations.push("Invalid or ambiguous migration mappings were not applied; mappings must bind one prior occurrence to one current occurrence with a reviewer and reason.");
  return { findings, resolved, unresolved, comparison, counts: { resolved: resolved.length, persistent: matchCount, new: findings.filter((f) => f.baselineStatus === "new").length } };
}

export function applyBaseline(doc: FindingsDocument, prior: Finding[] | FindingsDocument, priorLabel?: string, options: FindingIdentityOptions = {}): FindingsDocument {
  const member = doc.builtBundle === undefined ? undefined : validateReadinessBuiltBundleDocumentV1(doc.builtBundle, doc.readiness);
  if (member !== undefined) reconcileReadinessBuiltBundleFindingsV1(member, doc.findings, doc.readiness);
  if (!Array.isArray(prior) && prior.builtBundle !== undefined) reconcileReadinessBuiltBundleFindingsV1(prior.builtBundle, prior.findings, prior.readiness);
  const baselineFindings = Array.isArray(prior) ? prior : prior.findings;
  const diff = diffAgainstBaseline(baselineFindings, doc.findings, { ...options,
    priorContext: options.priorContext ?? (Array.isArray(prior) ? undefined : prior.auditContext), currentContext: options.currentContext ?? doc.auditContext,
    migrations: options.migrations ?? doc.identityMigrations });
  const readinessDiff = diffReadiness(Array.isArray(prior) ? undefined : prior.readiness, doc.readiness,
    diff.comparison.kind === "incompatible"
      ? { status: "not-established", reason: diff.comparison.limitations.join(" "), provenance: ["Baseline auditContext compatibility", ...(priorLabel ? [priorLabel] : [])] }
      : { status: "caller-supplied", reason: `The baseline auditContext comparison is ${diff.comparison.kind}; readiness drift records configuration and outcomes without quality attribution.`, provenance: ["Baseline auditContext compatibility", ...(priorLabel ? [priorLabel] : [])] });
  const result: FindingsDocument = { ...doc, findings: diff.findings, readinessDiff, baseline: { ...(priorLabel ? { priorLabel } : {}), resolved: diff.resolved, unresolved: diff.unresolved, comparison: diff.comparison, counts: diff.counts } };
  if (member !== undefined) {
    assertReadinessBuiltBundlePreservedV1(member, result.builtBundle, result.readiness);
    reconcileReadinessBuiltBundleFindingsV1(member, result.findings, result.readiness);
  }
  return result;
}

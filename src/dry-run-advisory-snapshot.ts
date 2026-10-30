// GitLab #1036: the calibration dry-run's lockfile OSV input, pinned.
//
// WHY. dry-run/findings.json is committed and contractually deterministic (#285), and every other
// network input it touches was already pinned or skipped (slopsquat, the license registry fallback,
// the declared-range OSV queries #1503, the npm registry integrity #1544). The osv-scanner pass over
// the 16 calibration lockfiles was the last live one: the same pinned binary emits different rows on
// different days because the OSV advisory database moves underneath it. MEASURED 2026-10-29 over the
// artifact's own history (81 commits, 2026-07-26..2026-10-27): 23 commits moved DEP-OSV rows, at
// least 9 of them from the feed alone (5 touched no producer path at all), one per ~10 days and five
// in the 12 days after the lockfile population grew to 16. A fresh capture at osv-scanner 2.3.8 on
// 2026-10-29T21:05Z differed from the 2026-10-27 artifact by exactly one advisory, GHSA-qr28-fpjm-wq7f,
// which OSV published at 16:41Z that day. The series is in the issue and the MR that landed this file.
//
// POLICY (operator ruling 2026-07-31: measure first, then pin with a scheduled refresh).
//   - Detection cadence: DAILY. `schedule:dry-run-advisory` (.gitlab-ci.yml, HARVEY_SCHEDULE_KIND=
//     freshness, main) runs the dry-run with --observe-live-osv: live osv-scanner is compared with this
//     snapshot through the shipping parser and the job is red on any delivered-finding change. The
//     receipt it retains is the honest refresh-rate series the ruling asked for.
//   - Maximum staleness: DRY_RUN_ADVISORY_MAX_STALENESS_DAYS, enforced at load, before any producer
//     runs. An expired snapshot stops a regeneration; it never ships as current.
//   - Accepted cost: between captures the committed calibration artifact lacks advisories published
//     after capturedAt. Real engagement scans are unaffected: only dry-run.ts passes this snapshot, and
//     only for the calibration target or an explicit --osv-snapshot.
//   - Owner and refresh lane (operator ruling 2026-10-29, GitLab #1036 note 4121506135, lane A): the
//     freshness schedule's owner, alerted by GitLab's pipeline-failure email. Detection plus alert IS
//     the refresh lane: the job goes red naming the advisory, and a person refreshes the pin with
//     `tools/harvey-tsx src/cli/dry-run-advisory-snapshot.ts` then regenerates the dry-run family.
//     No write token and no automatic MR; this replaces the 2026-07-31 ruling's "opens a PR" clause.
//   - A planted static input gap (the empty targets/calibration/fixtures/supported-app lockfile) is
//     recorded in the capture's assessment and tolerated by the observation when the live run has the
//     identical gap; any other incomplete live input stops the observation (src/scan/mechanical.ts).
//   - PROVISIONAL (ASSUMED cadence, MEASURED rate): the daily cadence and 30-day bound were chosen
//     from the git-history rate above, before the ruling's 7-14 day daily hosted series existed. The
//     remainder issue split from #1036 collects that series from this job's retained receipts; its
//     reviewer confirms or revises both numbers here and appends `SERIES-REVIEWED <date>` to this line.
//
// FORMAT. A sibling of src/corpus-advisory-snapshot.ts, sharing its canonicalization, assessment
// validation, gzip payload and digest/expiry semantics, but keyed by the OSV input inventory digest
// (every selected lockfile path and sha256) rather than an external target commit, and carrying the
// capture's execution receipt so requireOsvExecution still proves every live call completed.

import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalizeCorpusOsvInput, type CorpusAdvisoryComparisonReceipt } from "./corpus-advisory-snapshot.js";
import { validateOsvAssessment, type OsvAssessment, type OsvExecutionReceipt, type OsvScanResult } from "./scan/dependencies.js";

/** Hard bound on how old the pinned advisory input may be when a dry-run regenerates from it. */
export const DRY_RUN_ADVISORY_MAX_STALENESS_DAYS = 30;

/** The committed snapshot the calibration dry-run replays, repo-relative. */
export const CALIBRATION_DRY_RUN_OSV_SNAPSHOT = "src/scan/__fixtures__/dry-run-osv/calibration-snapshot.json";

export interface DryRunAdvisorySnapshotManifest {
  schema: 1;
  /** What the capture scanned: the target as the dry-run names it, and the exact lockfile population. */
  subject: { target: string; inventorySha256: string };
  /** Payload file beside this manifest, named by its digest so a stale payload can never be mistaken for a current one. */
  file: string;
  sha256: string;
  capturedAt: string;
  expiresAt: string;
  osvScannerVersion: string;
}

export interface LoadedDryRunAdvisorySnapshot {
  result: OsvScanResult;
  assessment: OsvAssessment;
  execution: OsvExecutionReceipt;
  digest: string;
  capturedAt: string;
  expiresAt: string;
  osvScannerVersion: string;
  subject: DryRunAdvisorySnapshotManifest["subject"];
}

/** One daily observation: what the live database answered against what the committed snapshot holds. */
export interface DryRunAdvisoryObservation {
  schema: "dry-run-advisory-observation/v1";
  capturedAt: string;
  target: string;
  inventorySha256: string;
  liveOsvScannerVersion: string;
  provenance: { headSha: string; pipelineId: string; jobId: string };
  snapshot: { digest: string; capturedAt: string; expiresAt: string; osvScannerVersion: string };
  comparison: CorpusAdvisoryComparisonReceipt;
}

function sha256(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isoMillis(value: unknown, field: string): number {
  const millis = typeof value === "string" ? Date.parse(value) : Number.NaN;
  if (!Number.isFinite(millis)) throw new Error(`dry-run advisory snapshot ${field} is not an ISO timestamp`);
  return millis;
}

export function parseDryRunAdvisorySnapshotManifest(value: unknown): DryRunAdvisorySnapshotManifest {
  if (!isRecord(value) || value.schema !== 1 || !isRecord(value.subject)) throw new Error("dry-run advisory snapshot manifest has an unsupported or incomplete schema");
  for (const field of ["file", "sha256", "capturedAt", "expiresAt", "osvScannerVersion"] as const) {
    if (typeof value[field] !== "string" || value[field].length === 0) throw new Error(`dry-run advisory snapshot manifest has an invalid ${field}`);
  }
  for (const field of ["target", "inventorySha256"] as const) {
    if (typeof value.subject[field] !== "string" || value.subject[field].length === 0) throw new Error(`dry-run advisory snapshot subject has an invalid ${field}`);
  }
  if (!/^[a-f0-9]{64}$/.test(value.sha256 as string)) throw new Error("dry-run advisory snapshot manifest has an invalid digest");
  if (basename(value.file as string) !== value.file) throw new Error("dry-run advisory snapshot payload must sit beside its manifest");
  return value as unknown as DryRunAdvisorySnapshotManifest;
}

/** Resolve the committed manifest path from this repository's root, independent of the process cwd. */
export function committedDryRunAdvisorySnapshotPath(): string {
  return fileURLToPath(new URL(`../${CALIBRATION_DRY_RUN_OSV_SNAPSHOT}`, import.meta.url));
}

/**
 * Load a snapshot for replay. Every check fails before the caller can build an artifact: a missing
 * or corrupt payload, a digest that does not match, or an expiry in the past is an error, never a
 * degraded or "current" input. The caller binds the assessment to the scan's own inventory
 * (observeOsvInputs), which is where a lockfile edit without a recapture is caught.
 */
export function loadDryRunAdvisorySnapshot(manifestPath: string, options: { now?: Date } = {}): LoadedDryRunAdvisorySnapshot {
  if (!existsSync(manifestPath)) throw new Error(`dry-run advisory snapshot manifest is missing: ${manifestPath}`);
  const manifest = parseDryRunAdvisorySnapshotManifest(JSON.parse(readFileSync(manifestPath, "utf8")));
  const capturedAt = isoMillis(manifest.capturedAt, "capturedAt");
  const expiresAt = isoMillis(manifest.expiresAt, "expiresAt");
  if (expiresAt <= capturedAt) throw new Error("dry-run advisory snapshot expiresAt is not after capturedAt");
  if (expiresAt - capturedAt > DRY_RUN_ADVISORY_MAX_STALENESS_DAYS * 86_400_000) throw new Error(`dry-run advisory snapshot claims a validity window longer than the ${DRY_RUN_ADVISORY_MAX_STALENESS_DAYS}-day staleness bound`);
  if ((options.now ?? new Date()).getTime() > expiresAt) {
    throw new Error(`dry-run advisory snapshot expired at ${manifest.expiresAt} (captured ${manifest.capturedAt}; the bound is ${DRY_RUN_ADVISORY_MAX_STALENESS_DAYS} days). A regeneration must not report stale advisories as current: recapture with tools/harvey-tsx src/cli/dry-run-advisory-snapshot.ts`);
  }
  const payloadPath = join(dirname(manifestPath), manifest.file);
  if (!existsSync(payloadPath)) throw new Error(`dry-run advisory snapshot payload is missing: ${payloadPath}`);
  const bytes = readFileSync(payloadPath);
  const actual = sha256(bytes);
  if (actual !== manifest.sha256) throw new Error(`dry-run advisory snapshot payload hashes to ${actual}, not ${manifest.sha256}`);
  let result: OsvScanResult;
  let assessment: OsvAssessment;
  let execution: OsvExecutionReceipt;
  try {
    const payload = JSON.parse(gunzipSync(bytes).toString("utf8")) as { schema?: number; result?: OsvScanResult; assessment?: OsvAssessment; execution?: OsvExecutionReceipt };
    if (payload.schema !== 1 || !payload.result || !payload.assessment || !payload.execution) throw new Error("payload lacks result, assessment or execution receipt");
    result = canonicalizeCorpusOsvInput(payload.result);
    assessment = payload.assessment;
    execution = payload.execution;
    validateOsvAssessment(assessment, result);
    if (assessment.inventory.sha256 !== manifest.subject.inventorySha256) throw new Error("payload inventory differs from the manifest subject");
    if (execution.inventorySha256 !== assessment.inventory.sha256) throw new Error("execution receipt belongs to another inventory");
  } catch (error) {
    throw new Error(`dry-run advisory snapshot payload is corrupt: ${error instanceof Error ? error.message : String(error)}`);
  }
  return { result, assessment, execution, digest: manifest.sha256, capturedAt: manifest.capturedAt, expiresAt: manifest.expiresAt, osvScannerVersion: manifest.osvScannerVersion, subject: manifest.subject };
}

/**
 * Write a capture as manifest plus digest-named payload. The payload is staged and renamed so an
 * interrupted write leaves the previous snapshot intact, and the expiry is derived from the policy
 * bound rather than chosen by the caller.
 */
export function writeDryRunAdvisorySnapshot(manifestPath: string, capture: {
  target: string;
  result: OsvScanResult;
  assessment: OsvAssessment;
  execution: OsvExecutionReceipt;
  osvScannerVersion: string;
  capturedAt: Date;
}): DryRunAdvisorySnapshotManifest {
  const failed = capture.execution.inputs.filter((input) => input.status === "failed");
  if (failed.length > 0) throw new Error(`dry-run advisory capture had failed live calls and was not written: ${failed.map((input) => `${input.path}: ${input.reason ?? "no reason"}`).join("; ")}`);
  const result = canonicalizeCorpusOsvInput(capture.result);
  validateOsvAssessment(capture.assessment, result);
  const dir = dirname(manifestPath);
  mkdirSync(dir, { recursive: true });
  const bytes = gzipSync(`${JSON.stringify({ schema: 1, result, assessment: capture.assessment, execution: capture.execution })}\n`, { level: 9 });
  const digest = sha256(bytes);
  const stem = basename(manifestPath).replace(/\.json$/, "");
  const manifest: DryRunAdvisorySnapshotManifest = {
    schema: 1,
    subject: { target: capture.target, inventorySha256: capture.assessment.inventory.sha256 },
    file: `${stem}.${digest}.osv.json.gz`,
    sha256: digest,
    capturedAt: capture.capturedAt.toISOString(),
    expiresAt: new Date(capture.capturedAt.getTime() + DRY_RUN_ADVISORY_MAX_STALENESS_DAYS * 86_400_000).toISOString(),
    osvScannerVersion: capture.osvScannerVersion,
  };
  const staged = `${join(dir, manifest.file)}.${process.pid}.tmp`;
  writeFileSync(staged, bytes);
  renameSync(staged, join(dir, manifest.file));
  const manifestStaged = `${manifestPath}.${process.pid}.tmp`;
  writeFileSync(manifestStaged, `${JSON.stringify(manifest, null, 2)}\n`);
  renameSync(manifestStaged, manifestPath);
  return manifest;
}

/** One line a job log or an issue can quote: which delivered rows the live database would change. */
export function describeDryRunAdvisoryDrift(comparison: CorpusAdvisoryComparisonReceipt): string {
  if (comparison.status !== "finding-change") return `live OSV ${comparison.status === "equal" ? "equals" : "differs from"} the committed snapshot in raw bytes; no delivered row changes`;
  const name = (rows: { id: string }[]): string => rows.map((row) => row.id).sort().join(", ") || "none";
  return `live OSV would change delivered rows: ${comparison.semantic.added.length} added (${name(comparison.semantic.added)}); ${comparison.semantic.removed.length} removed (${name(comparison.semantic.removed)}); ${comparison.semantic.changed.length} changed (${comparison.semantic.changed.map((change) => `${change.id} [${change.fields.join(", ")}]`).sort().join(", ") || "none"}). Recapture with tools/harvey-tsx src/cli/dry-run-advisory-snapshot.ts and regenerate the dry-run family.`;
}

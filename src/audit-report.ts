// The assembler half of #312. run-audit derives the coverage ledger and captures each emitting
// module's findings; this turns those into the single engagement findings.json that
// report-template/ and `pnpm validate:findings` consume. It is what removes the manual "collect
// every module's output by hand" step — a step the operator could do incompletely, leaving a
// module's findings silently out of the deliverable.
//
// The coverage ledger travels WITH the findings so a module that produced no findings because it
// never ran (a requires-live-run row, with its reason) stays distinguishable from a module that ran
// and found nothing (a "ran" row) — those are different claims and the report must not collapse
// them into the same silence (#349).

import { AUDIT_MODULES, buildAuditCoverage, printedTreeName, type AuditModule, type EngagementEnv, type ModuleCoverage } from "./audit-coverage.js";
import { heldCredentials, redactSecrets } from "./secret-redact.js";
import { type DataClassMap, dataClassJoinNotAssessed, escalateFindingsByDataClass } from "./data-class-escalation.js";
import type { AuditContext, CoverageRow, Finding, FindingsDocument, ReportMeta, TestQuality } from "./findings.js";
import { enrichFindingsWithHotspots } from "./hotspot-scan.js";
import { populationSummary, prepareFindings } from "../report-template/dispositions.mjs";
import { tenantIsolationCover } from "../report-template/tenant-isolation.mjs";
import { applyCoverageClasses, NOTICE_FALLBACK_ID, noticeFallbackDisclosure, unmatchedCoverageNotices } from "./coverage-notices.js";
import { conservationLedger } from "./conservation-ledger.js";
import { validateReadinessDeliveryV1, type ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import { heldRedactor, redactTerminalText, stripTerminalControls } from "./terminal-controls.js";
import { reconcileReadinessBuiltBundleFindingsV1, validateReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import { parseJourneyCoverageV1, type JourneyCoverageV1 } from "./journey-grade-schema.js";

// A text that holds no control prints as the row was recorded.
const withoutControls = (text: string): string =>
  stripTerminalControls(text) === text ? text : redactTerminalText(text, { ...heldRedactor(heldCredentials(), redactSecrets), redact: (written) => written });

// The derived coverage report's rows, projected onto the report schema's CoverageRow. A reason or
// detail can quote a child process's terminal output, so escape sequences and control characters
// are removed here, at the one projection every deliverable passes through (GitLab #1593).
export function coverageLedger(recorded: ModuleCoverage[], env?: EngagementEnv): CoverageRow[] {
  return buildAuditCoverage(recorded, env).rows.map((r) => ({
    module: r.module,
    name: r.name,
    status: r.status,
    ...(r.instance ? { instance: r.instance } : {}),
    ...(r.reason ? { reason: withoutControls(r.reason) } : {}),
    ...(r.detail ? { detail: withoutControls(r.detail) } : {}),
    ...(r.notes?.length ? { notes: r.notes.map(withoutControls) } : {}),
    ...(r.subStatus ? { subStatus: r.subStatus } : {}),
  }));
}

// Finished rows as a person reads them. A row's instance is the raw app name until here, because notices are paired to
// rows by the name at the end of their finding ids (src/coverage-notices.ts).
export function printedCoverage(rows: readonly CoverageRow[]): CoverageRow[] {
  const held = heldCredentials();
  return rows.map((row) => {
    if (!row.instance) return row;
    const instance = printedTreeName(row.instance, held);
    // A demoted row's reason names its notices by id.
    return { ...row, instance, ...(row.reason && instance !== row.instance ? { reason: row.reason.replaceAll(row.instance, () => instance) } : {}) };
  });
}

// Drops byte-identical duplicates (same id AND same content). The two shared-CLI seams that once
// produced them now partition their captures instead: M4/M5 over quality-scan via ownRows (#1101),
// and M6/M7/M8/M9 over detect-static via #1084 (M6/M7/M8 filter their own taxonomy prefix at target
// root, M9 collects the COMPLEMENT — everything they don't own). So neither seam captures a finding
// twice for this to collapse; it remains as a defensive net for any residual byte-identical repeat.
// A same-id-but-different-content collision is deliberately left in place so validateFindings flags
// it loudly rather than letting one variant silently win.
export function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = JSON.stringify(f);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

// #515: when the run captured an M3 hotspot ranking, tag every module's findings on a ranked hotspot
// (onHotspot/hotspotRank) so the report up-ranks them across modules — one mechanism, every module.
// Absent hotspots ⇒ findings pass through untagged, unchanged.
//
// #1049: the same shape for M10's data map — every module's severity is weighted by the sensitivity
// of the data it touches. `dataMap` undefined means M10 classified NOTHING (no schema, no DB), which
// is different from an empty map (M10 classified and found no regulated data): the first cannot run
// the join and gets a not-assessed row, the second ran it and legitimately escalated nothing.
//
// #1045: M8's §3b test-quality table travels with the document the same way the ledger does — the
// mutation tier's per-module measurement is a client-facing deliverable section, and an assembler
// that dropped it left the scanner computing numbers with nowhere to go.
//
// GitLab #1160: M8's Journey Coverage record travels the same way, and is validated on the way in so
// a malformed record fails here rather than rendering as a blank section.
export function assembleEngagementDocument(recorded: ModuleCoverage[], env: EngagementEnv, findings: Finding[], meta: ReportMeta, hotspots?: string[], dataMap?: DataClassMap, testQuality?: TestQuality, auditContext?: AuditContext, readiness?: ReadinessDeliveryV1, builtBundle?: ReadinessBuiltBundleDocumentV1, journeyCoverage?: JourneyCoverageV1): FindingsDocument {
  const member = builtBundle === undefined ? undefined : validateReadinessBuiltBundleDocumentV1(builtBundle, readiness);
  // Check before deduplication: repeated candidate injection must not disappear as a repeat row.
  if (member !== undefined) reconcileReadinessBuiltBundleFindingsV1(member, findings, readiness);
  const { prepared, coverage } = deriveCoverage(recorded, env, findings, hotspots, dataMap);
  if (member !== undefined) reconcileReadinessBuiltBundleFindingsV1(member, prepared, readiness);
  // Operator metadata supplies presentation, while only the execution owner supplies context.
  // The cover's derived sentence leads; the operator's own words travel beside it (report-template/tenant-isolation.mjs).
  const { sentence, statement } = tenantIsolationCover(meta, coverage, prepared);
  const presentation = { ...meta, tenantIsolation: sentence, tenantIsolationStatement: statement };
  if (statement === undefined) delete presentation.tenantIsolationStatement;
  delete presentation.auditContext;
  // GitLab #3232: the scope flag reads the ledger the client reads, here, so a fresh run and an assembled one agree.
  const held = auditContext ? scopeFollowingReport(auditContext, coverage) : undefined;
  return { meta: { ...presentation, ...(held ? { auditContext: held } : {}) }, ...(held ? { auditContext: held } : {}), coverage, findings: prepared, populations: populationSummary(prepared), conservation: conservationLedger(findings, prepared), ...(meta.identityMigrations ? { identityMigrations: meta.identityMigrations } : {}), ...(testQuality ? { testQuality } : {}), ...(journeyCoverage === undefined ? {} : { journeyCoverage: parseJourneyCoverageV1(journeyCoverage) }), ...(readiness === undefined ? {} : { readiness: validateReadinessDeliveryV1(readiness) }), ...(member === undefined ? {} : { builtBundle: member }) };
}

/**
 * The findings the document delivers and the coverage ledger with the run's declared coverage classes applied: the one
 * derivation behind the assembled document, the SARIF ledger and the ledger run-audit prints and writes with `--out`
 * (GitLab #3222). A caller that needs the status a client will read calls this, not a copy of the rule.
 */
export function deriveCoverage(recorded: ModuleCoverage[], env: EngagementEnv, findings: Finding[], hotspots?: string[], dataMap?: DataClassMap): { prepared: Finding[]; coverage: CoverageRow[] } {
  const deduped = prepareFindings(dedupeFindings(findings));
  const enriched = hotspots?.length ? enrichFindingsWithHotspots(deduped, hotspots) : deduped;
  const weighted = dataMap
    ? escalateFindingsByDataClass(enriched, dataMap)
    : enriched.some((finding) => finding.id === "M10-ESCALATION-00")
      ? enriched
      : [...enriched, dataClassJoinNotAssessed(m10NotRunReason(recorded))];
  // The ledger is derived once: the notices that matched no row of their module are found against it, stated as a row
  // of their own, and then applied to it (GitLab #3068).
  const ledger = coverageLedger(recorded, env);
  const unmatched = unmatchedCoverageNotices(ledger, weighted);
  const prepared = prepareFindings(unmatched.length === 0 || weighted.some((finding) => finding.id === NOTICE_FALLBACK_ID) ? weighted : [...weighted, noticeFallbackDisclosure(unmatched)]);
  return { prepared, coverage: printedCoverage(applyCoverageClasses(ledger, prepared)) };
}

/**
 * The audit context with its complete-scope flag following the derived ledger (GitLab #3232, operator ruling 2026-12-20):
 * a module the report shows as anything but `ran`, a core-not-run notice included, makes the assessed scope incomplete,
 * and the limitation says which row. The flag only ever moves to false, so applying it twice, or to a context that
 * already reads incomplete, changes nothing. The baseline comparison reads it (`scope-change`, src/audit-diff.ts).
 */
export function scopeFollowingReport(context: AuditContext, coverage: readonly CoverageRow[]): AuditContext {
  const gaps = coverage.filter((row) => row.status !== "ran");
  if (!context.scopeComplete || gaps.length === 0) return context;
  const reasons = gaps.map((row) => `${row.module}${row.instance ? ` (${row.instance})` : ""}: the report shows this module as ${row.status}, so the assessed scope is incomplete.`);
  return { ...context, scopeComplete: false, limitations: [...new Set([...(context.limitations ?? []), ...reasons])] };
}

/** The modules with a derived row that ran in full: what `run-audit --record` banks (GitLab #3232). */
export function modulesRanInReport(coverage: readonly CoverageRow[]): AuditModule[] {
  return AUDIT_MODULES.filter((module) => coverage.some((row) => row.module === module && row.status === "ran"));
}

/**
 * The console report of a run with the derived statuses laid over it: a row a declared notice made partial prints as
 * partial, and the count of modules that ran in full counts it as not run in full. Rows pair with the derived ledger by
 * position, because `coverageLedger` projects `buildAuditCoverage(...).rows` one for one.
 */
export function withDerivedStatuses<T extends ReturnType<typeof buildAuditCoverage>>(report: T, derived: readonly CoverageRow[]): T {
  const rows = report.rows.map((row, index) => (derived[index]!.status === row.status ? row : { ...row, status: derived[index]!.status, ...(derived[index]!.reason ? { reason: derived[index]!.reason } : {}) }));
  const ranCount = AUDIT_MODULES.filter((module) => derived.some((row) => row.module === module) && derived.filter((row) => row.module === module).every((row) => row.status === "ran")).length;
  return { ...report, rows, ranCount };
}

/** The `--out` ledger: each recorded entry whose derived row changed status carries that status and its reason; every other entry is written as recorded. */
export function recordedWithDerivedStatuses(recorded: ModuleCoverage[], derived: readonly CoverageRow[]): ModuleCoverage[] {
  // Derived rows pair with the report's by position (withDerivedStatuses). Their instance is the printed spelling, which
  // two redacted names can share, so an entry is found by its raw one.
  const rows = buildAuditCoverage(recorded).rows;
  return recorded.map((entry) => {
    const row = derived[rows.findIndex((candidate) => candidate.module === entry.module && (candidate.instance ?? "") === (entry.instance ?? ""))];
    return row && row.status !== entry.status ? { ...entry, status: row.status, ...(row.reason ? { reason: row.reason } : {}) } : entry;
  });
}

// The M10 rows' own words for why nothing was classified — quoted into M10-ESCALATION-00 so the
// not-assessed row names the actual cause instead of restating that it is absent.
function m10NotRunReason(recorded: ModuleCoverage[]): string {
  const reasons = recorded.filter((r) => r.module === "M10" && r.reason).map((r) => `${r.instance ? `${printedTreeName(r.instance, heldCredentials())}: ` : ""}${r.reason}`);
  return reasons.length ? reasons.join(" | ") : "M10 emitted no data-map artifact this run (no --findings-out/--sarif-out capture, or the classifier wrote none).";
}

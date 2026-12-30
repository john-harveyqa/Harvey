import { createHash } from "node:crypto";
import { assertsFinding } from "../src/coverage-presentation.mjs";

export const DISPOSITIONS = ["confirmed", "actionable", "pending-review", "false-positive", "inventory", "superseded", "not-applicable"];
// GitLab #3157: the not-applicable population holds every coverage and scope row, method notes on steps that ran among them,
// so its label claims nothing a method note would contradict; the report lists each row under its class's own heading.
export const DISPOSITION_LABELS = {
  confirmed: "Confirmed defects", actionable: "Current health findings", "pending-review": "Pending review",
  "false-positive": "False positives", inventory: "Data inventory", superseded: "Superseded evidence", "not-applicable": "Coverage and scope statements",
};

// GitLab #3499: a delivery-pipeline row carries this category and no module prefix on its taxonomy, so the category is
// what attributes it to M11 (src/pipeline-security.ts holds the same rule for the scanner; its test fails if they differ).
export const PIPELINE_CATEGORY = "CI/CD pipeline hygiene";

export function findingModule(f) {
  const explicit = /^M(?:1[01]|[1-9])$/.test(f.module ?? "") ? f.module : undefined;
  return explicit ?? /^(M(?:1[01]|[1-9]))(?:\b|[-—])/.exec(f.taxonomy ?? "")?.[1]
    ?? (f.category === "Security" ? "M1" : f.category === "Data classification" ? "M10" : f.category === PIPELINE_CATEGORY ? "M11" : undefined);
}

const text = (value) => typeof value === "string" && value.trim().length > 0;

/** Review claims need attributable evidence; scanner confidence is a separate measurement. */
export function assessmentErrors(a) {
  if (!a || typeof a !== "object" || Array.isArray(a)) return ["expected an assessment object"];
  const errors = [];
  if (!DISPOSITIONS.includes(a.disposition)) errors.push("unknown disposition");
  if (!["scanner", "source-review", "runtime", "inventory", "historical", "scope"].includes(a.evidenceKind)) errors.push("unknown evidenceKind");
  if (!["unreviewed", "reviewed"].includes(a.reviewStatus)) errors.push("unknown reviewStatus");
  if (!["current", "historical", "unknown"].includes(a.sourceScope)) errors.push("unknown sourceScope");
  if (!text(a.reason)) errors.push("reason is required");
  if (a.reviewStatus === "reviewed" && (!text(a.review?.reviewer) || !Array.isArray(a.review?.evidence) || !a.review.evidence.length || a.review.evidence.some((x) => !text(x)))) errors.push("review requires a reviewer and evidence references");
  if (a.disposition === "confirmed" && (a.reviewStatus !== "reviewed" || !["source-review", "runtime"].includes(a.evidenceKind) || a.sourceScope !== "current")) errors.push("confirmed requires reviewed current source/runtime evidence");
  if (a.disposition === "false-positive" && a.reviewStatus !== "reviewed") errors.push("false-positive requires review");
  if (a.disposition === "superseded" && (a.sourceScope !== "historical" || !text(a.supersededBy?.artifact) || !text(a.supersededBy?.reason))) errors.push("superseded requires a historical scope and replacement artifact/reason");
  if (["confirmed", "actionable"].includes(a.disposition) && a.sourceScope !== "current") errors.push("current finding requires current sourceScope");
  return errors;
}

export function assessmentFor(f) {
  if (f.assessment !== undefined) {
    const errors = assessmentErrors(f.assessment);
    if (errors.length) throw new Error(`Invalid assessment for ${f.id}: ${errors.join("; ")}`);
    return f.assessment;
  }
  const module = findingModule(f);
  if (f.confidence === "N/A") return { disposition: "not-applicable", evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "unknown", reason: f.note || f.evidence };
  if ((module === "M10" && f.category === "Data classification") || f.reviewFlagOnly) return { disposition: "inventory", evidenceKind: "inventory", reviewStatus: "unreviewed", sourceScope: "current", reason: "Data classification records sensitivity and review needs; it does not establish a vulnerability." };
  if ((module && !["M1", "M10", "M11"].includes(module)) || (!module && ["Quality", "Performance", "Reliability", "Maintainability", "Testing"].includes(f.category))) return { disposition: "actionable", evidenceKind: "scanner", reviewStatus: "unreviewed", sourceScope: "current", reason: "Current codebase-health finding; module severity and priority are preserved. Independent review is not recorded." };
  return { disposition: "pending-review", evidenceKind: "scanner", reviewStatus: "unreviewed", sourceScope: "unknown", reason: "Scanner output awaits attributable source or runtime review. Severity and scanner confidence do not establish independent confirmation." };
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.keys(value).sort().filter((key) => value[key] !== undefined).map((key) => [key, canonical(value[key])]));
  return value;
}

/** Content survives producer rekeys; only documented assembly annotations are excluded. */
export function contentIdentity(f) {
  const body = { ...f, severity: f.dataClass?.escalatedFrom ?? f.severity };
  // `intake` (GitLab #1551) is a per-scan accounting digest, so it would rekey every finding on a re-scan.
  // `taintTrace` and `sourceSnippet` (GitLab #1708) quote the target's source around the finding, so an unrelated
  // edit to a neighbouring line would otherwise turn a persistent finding into a resolved one and a new one.
  // `repeatsListedRow` (GitLab#3470) and `repeatsCountedRow` (GitLab#4003) say what another row reported in this run, not anything about this finding.
  for (const key of ["id", "origin", "assessment", "baselineStatus", "baselineReason", "lowConfidenceMatch", "onHotspot", "hotspotRank", "dataClass", "_bftb", "_linked", "intake", "taintTrace", "sourceSnippet", "repeatsListedRow", "repeatsCountedRow"]) delete body[key];
  return createHash("sha256").update(JSON.stringify(canonical(body))).digest("hex");
}

/** Each distinct capture retains a stable content key and a separate occurrence identity. */
export function prepareFindings(findings) {
  const idCounts = new Map();
  for (const f of findings) idCounts.set(f.id, (idCounts.get(f.id) ?? 0) + 1);
  const entries = findings.map((f) => ({ f, contentKey: contentIdentity(f), assessment: assessmentFor(f), ordinal: 0 }));
  const byContent = new Map();
  for (const entry of entries) { const group = byContent.get(entry.contentKey) ?? []; group.push(entry); byContent.set(entry.contentKey, group); }
  // Ties on assessment break on the whole finding (id included), so an occurrence ordinal never
  // depends on encounter order (GitLab #1404); only fully identical captures share a sort key.
  const whole = (entry) => JSON.stringify(canonical(entry.f));
  for (const group of byContent.values()) {
    group.sort((a, b) => JSON.stringify(canonical(a.assessment)).localeCompare(JSON.stringify(canonical(b.assessment)))
      || (whole(a) < whole(b) ? -1 : whole(a) > whole(b) ? 1 : 0));
    group.forEach((entry, i) => { entry.ordinal = i + 1; });
  }
  const reserved = new Set(findings.map((f) => f.id));
  return entries.map(({ f, contentKey, ordinal, assessment }) => {
    const origin = { contentKey, occurrenceKey: `${contentKey}:${ordinal}`, producerId: f.origin?.producerId ?? f.id };
    let id = f.id;
    if (idCounts.get(f.id) > 1) {
      const stem = `${f.id}~${contentKey}-${ordinal}`;
      id = stem;
      let suffix = 0;
      while (reserved.has(id)) id = `${stem}~${++suffix}`;
      reserved.add(id);
    }
    return { ...f, id, origin, assessment };
  });
}

export function populationSummary(findings) {
  const counts = Object.fromEntries(DISPOSITIONS.map((key) => [key, 0]));
  for (const f of findings) counts[assessmentFor(f).disposition]++;
  return { total: findings.length, counts };
}

/** A comparison summary must balance its populations before the renderer makes progress claims. */
export function baselineIntegrityErrors(baseline, findings) {
  if (!baseline?.comparison) return [];
  const c = baseline.comparison;
  const d = c.denominators;
  const n = baseline.counts;
  const errors = [];
  const integer = (x) => Number.isInteger(x) && x >= 0;
  if (!d || !n || ![d.prior, d.current, d.matched, d.unresolvedPrior, d.unresolvedCurrent, d.comparablePrior, d.comparableCurrent, n.new, n.persistent, n.resolved].every(integer)
    || !Array.isArray(baseline.resolved) || !Array.isArray(baseline.unresolved)
    || d.current !== findings.length || d.prior !== d.matched + baseline.resolved.length + baseline.unresolved.length
    || d.current !== d.matched + d.unresolvedCurrent + n.new || n.persistent !== d.matched
    || n.resolved !== baseline.resolved.length || d.unresolvedPrior !== baseline.unresolved.length
    || n.new !== findings.filter((f) => f.baselineStatus === "new").length) errors.push("comparison population denominators do not reconcile");
  if (!Array.isArray(c.limitations) || !c.limitations.length) errors.push("comparison limitations are required");
  if (c.kind !== "source-change" && (n?.new || n?.resolved)) errors.push("uncomparable evidence cannot claim new/resolved defects");
  if (c.kind === "source-change") {
    const a = c.prior, b = c.current;
    if (!a || !b || !a.scopeComplete || !b.scopeComplete || a.kind !== "client-audit" || b.kind !== "client-audit"
      || !text(a.engagementId) || !text(b.engagementId) || a.engagementId === b.engagementId
      || !text(a.target?.id) || a.target.id !== b.target?.id || !text(a.target.revision) || !text(b.target.revision) || a.target.revision === b.target.revision
      || !text(a.schemaVersion) || a.schemaVersion !== b.schemaVersion || !a.producerVersions || !b.producerVersions || !Object.keys(a.producerVersions).length
      || JSON.stringify(canonical(a.producerVersions)) !== JSON.stringify(canonical(b.producerVersions))
      || !Array.isArray(a.assessedScope) || !a.assessedScope.length || !Array.isArray(b.assessedScope) || JSON.stringify([...new Set(a.assessedScope)].sort()) !== JSON.stringify([...new Set(b.assessedScope)].sort())) errors.push("source-change claims require matching complete scope and producer/schema provenance across distinct client audits and source revisions");
    if ([...findings.filter((f) => f.baselineStatus === "new"), ...(baseline.resolved ?? [])].some((f) => !f || (f.assessment !== undefined && assessmentErrors(f.assessment).length > 0) || !assertsFinding({ ...f, assessment: assessmentFor(f) }))) errors.push("new/resolved defect counts cannot include pending review or inventory");
  }
  return errors;
}

// `withinBudget` (GitLab #1151) is absent from a ledger written before that column existed; such a
// ledger holds no within-budget row, so it reads as zero. Present, it is held to the same rules as
// every other column.
export const ledgerWithinBudget = (ledger) => ledger.withinBudget ?? 0;

export function conservationIntegrityErrors(ledger, findings) {
  if (ledger === undefined) return [];
  const keys = ["produced", "delivered", "deliveredFromProduced", "deduped", "suppressed", "capped", "notApplicable", "unaccounted", "synthesized"];
  if (!ledger || keys.some((key) => !Number.isInteger(ledger[key]) || ledger[key] < 0) || !Array.isArray(ledger.rows)) return ["invalid raw occurrence ledger"];
  const withinBudget = ledgerWithinBudget(ledger);
  if (!Number.isInteger(withinBudget) || withinBudget < 0) return ["invalid raw occurrence ledger"];
  if (!ledger.ok || ledger.unaccounted || ledger.delivered !== findings.length
    || ledger.produced !== ledger.deliveredFromProduced + ledger.deduped + ledger.suppressed + ledger.capped + ledger.notApplicable + withinBudget
    || ledger.delivered !== ledger.deliveredFromProduced + ledger.synthesized) return ["raw occurrence totals do not reconcile"];
  const totals = { deduped: 0, suppressed: 0, capped: 0, "not-applicable": 0, "within-budget": 0 };
  for (const row of ledger.rows) {
    if (!row || !Object.hasOwn(totals, row.disposition) || !text(row.id) || !text(row.reason) || !Number.isInteger(row.count ?? 1) || (row.count ?? 1) < 1) return ["every non-delivered occurrence requires an identity, disposition, count and reason"];
    totals[row.disposition] += row.count ?? 1;
  }
  return totals.deduped !== ledger.deduped || totals.suppressed !== ledger.suppressed || totals.capped !== ledger.capped || totals["not-applicable"] !== ledger.notApplicable || totals["within-budget"] !== withinBudget ? ["non-delivery reasons do not account for every raw occurrence"] : [];
}

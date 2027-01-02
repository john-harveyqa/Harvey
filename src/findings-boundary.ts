// GitLab #1156: the findings-document delivery boundary, versioned.
//
// Every field a findings document or a finding may carry is one row: its class and the delivery
// seams that read it. findings-boundary.test.ts discovers the population independently (the
// Finding/FindingsDocument interfaces plus the fields each consumer actually reads when run) and
// fails if this matrix is missing a field, a field's class does not match what admission enforces,
// or a consumer reads a field it is not listed for.
//
// Classes:
//   closed      — a fixed vocabulary or bounded domain; admission refuses any other value
//   open        — any value of the declared type is admitted; a wrong type is refused
//   structured  — a nested object/array with its own validator
//   extension   — a document field declared beside its owner by an intersection type
//                 (FindingsDocument & {...}); admitted by name, value checked by its owner
//
// Policy (v1): there is no open extension namespace. An undeclared key at either scope is refused
// at admission (validateFindings), so it can never pass silently and then vanish at a seam that
// does not know it.

const FINDINGS_BOUNDARY_VERSION = "harvey.findings-boundary/v1";

type BoundaryClass = "closed" | "open" | "structured" | "extension";

// The production symbol each consumer id stands for. The SBOM export is a deliberate
// non-consumer: src/sbom.ts#buildSbom reads the target's lockfile and never a findings document,
// so no field crosses into it.
const BOUNDARY_CONSUMERS = {
  admission: "src/findings.ts#validateFindings",
  assembly: "src/audit-report.ts#assembleEngagementDocument",
  renderer: "report-template/render.mjs#buildHtml",
  conservation: "src/conservation-ledger.ts#conservationLedger",
  sarif: "src/sarif.ts#toSarif",
  "json-export": "JSON.stringify of the assembled document (src/cli/run-audit.ts, src/audit-replay-delivery.ts)",
} as const;
type BoundaryConsumer = keyof typeof BOUNDARY_CONSUMERS;

interface BoundaryRow {
  readonly field: string;
  readonly class: BoundaryClass;
  /** How admission decides the value: the rule validateFindings applies, or the owner that does. */
  readonly admission: string;
  readonly consumers: readonly BoundaryConsumer[];
}

const ALL = Object.keys(BOUNDARY_CONSUMERS) as BoundaryConsumer[];
const row = (field: string, cls: BoundaryClass, admission: string, consumers: readonly BoundaryConsumer[] = ALL): BoundaryRow => ({ field, class: cls, admission, consumers });

export const FINDING_BOUNDARY: readonly BoundaryRow[] = [
  row("absorbed", "structured", "AbsorbedResult[] with a deduped/suppressed/within-budget disposition and a non-empty reason and by (GitLab #1551); within-budget only on a finding whose intake producer is in WITHIN_BUDGET_PRODUCERS (GitLab #1151)"),
  row("intake", "structured", "ProbeIntake with a non-empty producer and batch, a positive received count and a boolean fromResult (GitLab #1551)"),
  row("assessment", "structured", "assessmentErrors"),
  row("baselineReason", "open", "string"),
  row("baselineStatus", "closed", "one of BASELINE_STATUSES"),
  row("category", "open", "string"),
  row("affectedRange", "structured", "{ package, intervals, versions }"),
  row("confidence", "closed", "one of CONFIDENCES"),
  // GitLab #3037: assembly reads it through applyCoverageClasses (src/coverage-notices.ts). The trace missed that while the maximal
  // fixture lacked the field: it records a read of a key the fixture holds, and assembly reads a copy of each finding.
  row("coverageClass", "closed", "one of COVERAGE_CLASSES (GitLab #3037)"),
  row("cwe", "structured", "string[]"),
  row("dataClass", "structured", "DataClassMatch with a stated reason"),
  row("dependency", "open", "string"),
  row("dependencyMetadataEvidence", "structured", "validateDependencyMetadataEvidence"),
  row("dependencyRangeEvidence", "structured", "validateDependencyRangeEvidence"),
  row("dependencyReviewQueue", "structured", "validateDependencyReviewQueue"),
  row("ease", "closed", "integer 1-5"),
  row("evidence", "open", "string"),
  row("exploitabilityVerified", "open", "boolean"),
  row("fix", "open", "string"),
  row("fixedBoundaries", "structured", "{ package, version }[]"),
  row("hotspotRank", "open", "positive integer"),
  row("id", "open", "string, unique in the document"),
  row("impact", "open", "string"),
  row("location", "open", "string"),
  row("lowConfidenceMatch", "open", "string"),
  row("mechanical", "open", "boolean"),
  row("module", "closed", "M1-M11"),
  row("notOkWhen", "open", "string"),
  row("note", "open", "string"),
  row("okWhen", "open", "string"),
  row("onHotspot", "open", "boolean"),
  row("origin", "structured", "content-bound occurrence identity"),
  row("owasp", "structured", "string[]"),
  row("precisionTier", "closed", "one of PRECISION_TIERS"),
  row("reachability", "structured", "DependencyReachability with a REACHABILITY_STATUSES status"),
  row("references", "structured", "string[]"),
  row("repeatsListedRow", "open", "boolean"),
  row("repeatsCountedRow", "open", "boolean"),
  row("reviewFlagColumns", "structured", "string[], required for a reviewFlagOnly asserted finding"),
  row("reviewFlagOnly", "open", "boolean"),
  row("safety", "closed", "integer 1-5"),
  row("severity", "closed", "one of SEVERITIES"),
  row("status", "open", "string"),
  row("sourceSnippet", "structured", "{ startLine, highlight inside the excerpt, lines: 1-9 bounded strings } (GitLab #1708)"),
  row("suggestedFix", "structured", "non-empty diff with a verified flag"),
  row("taintTrace", "structured", "{ source, intermediates (at most 12), sink }, each a line number and bounded text (GitLab #1708)"),
  row("taxonomy", "open", "string"),
  row("title", "open", "string"),
  row("value", "closed", "integer 1-5"),
  row("vulnerableFunctions", "structured", "{ advisory, module, symbols[] }[]"),
];

export const DOCUMENT_BOUNDARY: readonly BoundaryRow[] = [
  row("artifactLinkage", "extension", "owner: src/dry-run-artifacts.ts, checked by src/cli/validate-findings.ts", ["admission", "renderer", "json-export"]),
  row("auditContext", "structured", "validateAuditContext", ["admission", "renderer", "json-export"]),
  row("auditEvidence", "extension", "owner: src/audit-replay-delivery.ts, checked by validateAuditEvidence", ["admission", "renderer", "json-export"]),
  row("baseline", "structured", "validateBaseline + baselineIntegrityErrors", ["admission", "renderer", "json-export"]),
  row("builtBundle", "structured", "validateReadinessBuiltBundleDocumentV1", ["admission", "renderer", "json-export"]),
  row("conservation", "structured", "conservationIntegrityErrors", ["admission", "renderer", "json-export"]),
  row("coverage", "structured", "validateCoverage", ["admission", "renderer", "json-export"]),
  row("effectiveness", "structured", "validateEffectivenessSectionV1", ["admission", "renderer", "json-export"]),
  row("findings", "structured", "Finding[] under FINDING_BOUNDARY", ["admission", "renderer", "json-export"]),
  row("fixHandoff", "extension", "owner: src/cli/fix-execute.ts, checked by validateFixHandoff", ["admission", "renderer", "json-export"]),
  row("identityMigrations", "structured", "array", ["admission", "json-export"]),
  row("journeyCoverage", "structured", "validateJourneyCoverageV1", ["admission", "renderer", "json-export"]),
  row("legalTerms", "structured", "non-empty text", ["admission", "renderer", "json-export"]),
  row("meta", "structured", "META_STRING_FIELDS + confidential + overallHealth", ["admission", "assembly", "renderer", "json-export"]),
  row("populations", "structured", "reconciles with populationSummary", ["admission", "json-export"]),
  row("maskedNames", "structured", "entries of an entry name and a shown form that only hides parts of it (GitLab#4095)", ["admission", "renderer", "json-export"]),
  row("carriedNames", "structured", "the entries of maskedNames this document does not print (GitLab#4216)", ["admission", "json-export"]),
  row("machinePathPass", "closed", "RUN_PATH_PASS (GitLab #3536)", ["admission", "json-export"]),
  row("readiness", "structured", "validateReadinessDeliveryV1", ["admission", "renderer", "json-export"]),
  row("readinessDiff", "structured", "validateReadinessDiffV1", ["admission", "renderer", "json-export"]),
  row("residualScope", "structured", "residualScopeErrors", ["admission", "renderer", "json-export"]),
  row("testQuality", "structured", "validateTestQuality", ["admission", "renderer", "json-export"]),
];

const FINDING_FIELDS = new Set(FINDING_BOUNDARY.map((entry) => entry.field));
const DOCUMENT_FIELDS = new Set(DOCUMENT_BOUNDARY.map((entry) => entry.field));

type AdmissionDecision =
  | { readonly path: string; readonly verdict: "admit"; readonly class: BoundaryClass }
  | { readonly path: string; readonly verdict: "refuse"; readonly reason: string };

/**
 * The typed admission decision for every key a document carries, by matrix class. Value rules for
 * admitted keys are applied by validateFindings; this decides membership, which it otherwise could
 * not: an unknown key has no row, so nothing downstream would know to keep or refuse it.
 */
export function findingsAdmissionDecisions(document: Record<string, unknown>): AdmissionDecision[] {
  const decide = (path: string, key: string, rows: readonly BoundaryRow[], known: ReadonlySet<string>, scope: string): AdmissionDecision =>
    known.has(key)
      ? { path, verdict: "admit", class: rows.find((entry) => entry.field === key)!.class }
      : { path, verdict: "refuse", reason: `undeclared ${scope} field refused: ${FINDINGS_BOUNDARY_VERSION} has no extension namespace` };
  const decisions = Object.keys(document).map((key) => decide(key, key, DOCUMENT_BOUNDARY, DOCUMENT_FIELDS, "document"));
  const findings = Array.isArray(document.findings) ? document.findings : [];
  findings.forEach((finding, index) => {
    if (!finding || typeof finding !== "object" || Array.isArray(finding)) return;
    for (const key of Object.keys(finding)) decisions.push(decide(`findings[${index}].${key}`, key, FINDING_BOUNDARY, FINDING_FIELDS, "finding"));
  });
  return decisions;
}

import { ENGAGEMENT_REQUIREMENTS_VERSION, engagementRequirement } from "./engagement-requirements.js";
import type { CoverageClass, Finding, Severity } from "./findings.js";
import type { ProtectionCheck } from "./pii-protection-review-evidence.js";
import { reviewFinding } from "./review-tier.js";

export interface ClassifiedColumn {
  schema: string;
  table: string;
  column: string;
  category: "PII" | "SENSITIVE_PII" | "PHI" | "PCI" | "SECRET";
  infotype: string;
  /** A supplied protection fact; catalog configuration alone does not set this. */
  encrypted: boolean;
}

export interface ColumnReadAccess {
  schema: string;
  table: string;
  column: string;
  principals: { role: string; read: "all" | "none" | "conditional"; reason: string }[];
}

export interface ExposureFacts {
  exposedSchemas: string[];
  autoExposedTables: string[];
  /** Undefined retains the schema-only review path; an empty array is unavailable evidence. */
  columnAccess?: ColumnReadAccess[];
  apiConfigurationKnown?: boolean;
  provenance?: string;
}

function severityFor(category: ClassifiedColumn["category"]): Severity {
  return category === "PII" ? "Medium" : "High";
}

interface PiiExposure {
  column: string;
  reason: string;
  category: ClassifiedColumn["category"];
}

export function reviewPiiColumn(col: ClassifiedColumn, facts: ExposureFacts): PiiExposure | null {
  const qualified = `${col.schema}.${col.table}.${col.column}`;
  const schemaExposed = facts.exposedSchemas.map((s) => s.trim()).includes(col.schema);
  const tableExposed = facts.autoExposedTables.includes(`${col.schema}.${col.table}`);
  if (col.encrypted) return null;
  if (facts.apiConfigurationKnown !== false && !schemaExposed && !tableExposed) return null;
  let access: string;
  if (facts.columnAccess !== undefined) {
    const column = facts.columnAccess.find((entry) => entry.schema === col.schema && entry.table === col.table && entry.column === col.column);
    const principals = column?.principals.filter((p) => p.role === "anon" || p.role === "authenticated") ?? [];
    if (principals.length === 2 && principals.every((p) => p.read === "none")) return null;
    access = principals.length
      ? principals.map((p) => `${p.role} SELECT=${p.read} (${p.reason})`).join("; ")
      : "effective column SELECT and row-policy evidence is unavailable for the client roles";
    if (facts.apiConfigurationKnown === false) access += "; API schema configuration is unavailable, so API reachability is unverified";
    else access += "; this column belongs to an exposed API schema";
  } else {
    access = `this column belongs to ${tableExposed ? "a table identified as potentially exposed" : "an exposed API schema"}; schema/table exposure alone does not prove permission to read this column or any row`;
  }
  return {
    column: qualified,
    category: col.category,
    reason: `${col.category}/${col.infotype} is a name/type sensitivity classification. Access evidence: ${access}. Encryption and masking adequacy remain unverified; missing encryption metadata is not evidence of plaintext. Provenance: ${facts.provenance ?? "supplied exposure metadata"}.`,
  };
}

/**
 * GitLab #3099: the row's class, from what the run measured. A protection check that did not run (a failed or refused read,
 * a refused statement or one that leaves a check out) is a step that did not run; scope this run left out (schemas outside the
 * allowlist, evidence the statement records as not requested, or no statement supplied at all) is optional scope; otherwise
 * only the method's limits remain.
 */
export function protectionCoverageClass(scopeClass: CoverageClass, checks: readonly ProtectionCheck[]): CoverageClass {
  if (scopeClass === "core-not-run" || checks.some((c) => c.state === "not-run" || c.state === "partial")) return "core-not-run";
  if (scopeClass === "optional-scope" || checks.some((c) => c.state === "not-requested" || c.state === "not-supplied")) return "optional-scope";
  return "method-limit";
}

const CHECK_WORD: Record<ProtectionCheck["state"], string> = { examined: "examined", partial: "PARTLY READ", "not-applicable": "n/a", "not-requested": "not requested", "not-supplied": "not assessed in this run (no statement)", "not-run": "NOT RUN" };
const checkLine = (checks: readonly ProtectionCheck[]): string => checks.map((c) => `${c.id} ${CHECK_WORD[c.state]}${c.state === "examined" || c.state === "partial" ? ` ${c.examined} (${c.flagged} flagged)` : ""}`).join(", ");

export function piiProtectionScope(
  scope: { assessed: false; reason: string } | { assessed: true; detail: string; columnsChecked: number; unprotected: number; coverage: { coverageClass: CoverageClass; leftOutSchemas: number }; checks?: readonly ProtectionCheck[] },
): Finding {
  const requirements = ["database.schema-scope", "database.catalog", "database.api-configuration", "database.authorization", "database.encryption-boundaries"].map(engagementRequirement);
  const prerequisites = `Prerequisite contract ${ENGAGEMENT_REQUIREMENTS_VERSION}. ` + requirements.map((r) => `${r.id}: ${r.limitation} Metadata needed: ${r.metadata.join("; ")}. Access needed: ${r.access.join("; ")}. Falsifier: ${r.falsifier} Next step: ${r.nextStep}`).join(" ");
  const checks = scope.assessed ? scope.checks ?? [] : [];
  const checkClass = scope.assessed ? protectionCoverageClass(scope.coverage.coverageClass, checks) : "core-not-run";
  const notRun = checks.filter((c) => c.state === "not-run" || c.state === "partial").map((c) => c.id);
  const checkText = checks.length ? ` Protection checks (GitLab #3099): ${checks.map((c) => c.text).join(" ")}` : "";
  return {
    id: "M10-PROT-00",
    // Protection that was not assessed is a step that did not run; an assessed review takes the class its measured scope and checks give.
    coverageClass: checkClass,
    title: scope.assessed
      ? `PII protection review — ${scope.columnsChecked} classified column(s), ${scope.unprotected} access/protection question(s)${scope.coverage.coverageClass === "optional-scope" ? `; ${scope.coverage.leftOutSchemas} schema(s) outside the operator's allowlist not assessed in this run` : ""}${checks.length ? `; checks: ${checkLine(checks)}` : ""}${notRun.length ? `; not run: ${notRun.join(", ")}` : ""}`
      : "PII protection NOT verified — protection evidence unavailable on this run",
    severity: "Info",
    confidence: "N/A",
    category: "Data protection",
    taxonomy: "M10 — PII/PHI/PCI protection",
    location: "(engagement-wide)",
    status: "Open",
    evidence: scope.assessed
      ? `${scope.detail}${checkText} Sensitivity, effective direct column access, and encryption adequacy are separate assessments. No production row values were sampled by the catalog assessment. Review-flagged free-text/JSON containers are not asserted sensitive columns. [MEASURED — read-only catalog/configuration evidence.] ${prerequisites}`
      : `Name/type classification is an inventory, not a protection verdict. Reason: ${scope.reason}. [MEASURED — protection metadata was not assessed on this run.] ${prerequisites}`,
    // 164-R1-3: a row with no protection checks (the schema tier, a live run that gathered none) keeps main's sentence as it was.
    impact: `${checks.length
      ? "No finding is a claim that encryption is absent. A denied direct client SELECT path does not certify application/server roles or storage encryption; views, RPCs, row-policy caller context, storage buckets, backups and key management are each reported by their own check above, which states what it examined or why it did not run."
      : "No finding is a claim that encryption is absent. A denied direct client SELECT path does not certify views, RPCs, application/server roles, backups, storage encryption, or key management."} Prerequisite contract ${ENGAGEMENT_REQUIREMENTS_VERSION}. ${requirements.map((r) => `${r.id}: ${r.limitation} Falsifier: ${r.falsifier}`).join(" ")}`,
    fix: requirements.map((r) => `${r.id}: ${r.nextStep}`).join(" "),
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

export function piiProtectionFindings(columns: ClassifiedColumn[], facts: ExposureFacts): Finding[] {
  return columns
    .map((c) => reviewPiiColumn(c, facts))
    .filter((r): r is PiiExposure => r !== null)
    .map((r, i) => reviewFinding({
      id: `M10-PII-${String(i + 1).padStart(2, "0")}`,
      title: `Review ${r.category} access and protection: ${r.column}`,
      severity: severityFor(r.category),
      category: "Data protection",
      taxonomy: "M10 — PII/PHI/PCI protection",
      location: r.column,
      evidence: r.reason,
      question: "Do the supported client roles have an intended read path to this sensitive column, and what evidence covers encryption and masking along that path?",
      impact: "Sensitive information could be disclosed if the observed or unresolved read path returns raw values. Classification and incomplete protection evidence alone do not establish a vulnerability.",
      fix: "Review the exact column grants, applicable row policies, views/RPCs and source encryption boundaries using synthetic fixtures. Supply configuration and reviewed source provenance; do not infer plaintext from absent catalog metadata.",
      okWhen: "The read path is intended and appropriately restricted, or verified encryption/masking covers every relevant path.",
      notOkWhen: "A synthetic control demonstrates unintended reading of a raw sensitive value by a client role.",
    }));
}

/**
 * A protection check's finding (GitLab #3099), numbered by src/pii-protection-review-evidence.ts: M10-PROT-VIEW-nn,
 * M10-PROT-RPC-nn, M10-PROT-POLICY-nn, M10-PROT-STORAGE-nn, M10-PROT-BACKUP-nn, M10-PROT-KEYS-nn. A review-tier row of the
 * same shape reviewFinding gives, built here as M10-PROT-00 is: the backup and key-management rows quote the operator's
 * statement file (operator input, not the client's source), whose strings the evidence module passes through the shared
 * credential patterns first.
 */
export function protectionEvidenceFinding(input: {
  check: "VIEW" | "RPC" | "POLICY" | "STORAGE" | "BACKUP" | "KEYS"; category: ClassifiedColumn["category"]; location: string;
  title: string; evidence: string; question: string; fix: string; impact?: string;
}): Finding {
  const severity = severityFor(input.category);
  return {
    id: `M10-PROT-${input.check}`,
    title: input.title,
    severity,
    confidence: "Review",
    category: "Data protection",
    taxonomy: "M10 — PII/PHI/PCI protection",
    location: input.location,
    status: "Open",
    evidence: `${input.evidence} Review question: ${input.question}`,
    impact: input.impact ?? "Personal data could be read by callers it is not meant for along this path. The catalog shows the path is open; whether the rows it returns are intended for those callers is the review question.",
    fix: input.fix,
    ...(severity === "High" ? { value: 4, ease: 3, safety: 4 } : { value: 3, ease: 4, safety: 4 }),
    mechanical: true,
    precisionTier: "review",
    okWhen: "What this row shows is intended for these callers, or a control the evidence does not show covers it (state which).",
    notOkWhen: "A synthetic check shows personal data read by a caller it is not meant for, or lost with no tested way back.",
  };
}

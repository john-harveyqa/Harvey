// The cover's tenant-isolation sentence, derived in one place for the assembled document (src/audit-report.ts) and the
// renderer (sections.mjs), so a document assembled before a rule changed is re-rendered under the current one.
//
// While the run is short of the claim (`shortTenantScope`), the sentence is derived from the document and leads. The
// operator's own words are kept beside it, never dropped (operator ruling 2026-12-21 on GitLab#3249). They are free text:
// never read for meaning, never able to move the sentence or the pill. An empty string is not a sentence; the only other
// value run-audit writes for this field on its own is that empty string.

import { assessmentFor, findingModule } from "./dispositions.mjs";
import { shortTenantScope } from "./tenant-scoping.mjs";

// The categories a producer files tenant-isolation defects under (the finding's own `category`, not a module fallback).
const ISOLATION_CATEGORIES = new Set(["Multi-tenant security", "Multi-tenant isolation", "Broken access control"]);
// The M2 taxonomies that are cross-tenant isolation results: every taxonomy that says "cross-tenant" and the three
// "Tenant isolation" ones. The producers' registry (`findingFamilies`, src/audit-runners.ts) holds the full list, but it is
// not read here; GitLab#3257 moves this decision to the producer. A family not named here, such as provisioning,
// availability, client-surface, data-residue or any scope disclosure, reads as not about isolation.
const M2_ISOLATION_TAXONOMY = /cross-tenant|^(?:M2 — Tenant isolation|Tenant isolation \/ RLS(?: \(write\))?)$/i;

// The one M9 class that is a cross-tenant exposure (GitLab#3254, operator ruling 2026-12-21); other M9 findings are not.
const isCrossUserCacheBleed = (finding) => finding.taxonomy === "M9 — Cross-user cache bleed";
const isM2 = (finding) => findingModule(finding) === "M2" || /^M2-/.test(finding.id);

/**
 * Whether a finding is positively about tenant isolation (GitLab #3238). No registry of that family is read, so it is
 * decided from what the producer declared and never from the ledger's M1 fallback for unprefixed rows. A coverage row (one
 * carrying a coverage class, or with confidence N/A) never counts. An M2 finding counts only when its taxonomy is a
 * cross-tenant isolation one (above). Any other finding counts when it is the M9 cache bleed, is filed under an isolation
 * category, or is a Supabase configuration finding whose taxonomy names RLS. A row that matches none of these, a
 * performance advisory about RLS included (its category is Performance), is not counted.
 */
function isTenantIsolationFinding(finding) {
  if (finding.coverageClass !== undefined || finding.confidence === "N/A") return false;
  if (isM2(finding)) return M2_ISOLATION_TAXONOMY.test(finding.taxonomy);
  if (isCrossUserCacheBleed(finding)) return true;
  return ISOLATION_CATEGORIES.has(finding.category) || (finding.category === "Supabase config" && /RLS|row-level security/i.test(finding.taxonomy));
}

/**
 * Whether a counted finding states a gap rather than a possible one: a reviewed one (assessment disposition confirmed), an
 * M2 cross-tenant result the producer graded Confirmed, or an M9 cross-user cache bleed the report holds as actionable,
 * which is how it grades an M9 finding nobody has reviewed (GitLab#3254). M2 emits its family only from the seeded
 * two-tenant probe, so its Confirmed is the probe having observed the cross-tenant result; a scanner row from M1 is
 * confirmed only through review.
 */
function isConfirmedIsolation(finding) {
  const { disposition } = assessmentFor(finding);
  return disposition === "confirmed" || (isM2(finding) && finding.confidence === "Confirmed") || (isCrossUserCacheBleed(finding) && disposition === "actionable");
}

// From the weakest statement to the strongest.
const EVIDENCE = ["none", "possible", "gaps"];

function isolationEvidence(findings) {
  const open = findings.filter((finding) => isTenantIsolationFinding(finding) && ["confirmed", "actionable", "pending-review"].includes(assessmentFor(finding).disposition));
  if (open.some(isConfirmedIsolation)) return "gaps";
  return open.length > 0 ? "possible" : "none";
}

/** The derived sentence names the scope rows to read: each module `shortTenantScope` found short. */
function derivedSentence(evidence, modules) {
  const scope = `see ${modules.join(" and ")} scope`;
  return { gaps: `Gaps found — not fully verified (${scope})`, possible: `Possible gaps pending review — not fully verified (${scope})`, none: `Not fully verified — ${scope}` }[evidence];
}

/** The evidence a sentence this file derived states, or nothing for any other text. */
function derivedEvidence(text) {
  return EVIDENCE.find((evidence) => [["M1"], ["M2"], ["M1", "M2"]].some((modules) => derivedSentence(evidence, modules) === text));
}

/**
 * What the cover says: `sentence` leads, and `statement`, when present, is the operator's own words to show under it. The
 * operator's words are `tenantIsolation` unless it is empty or a sentence this file wrote, and then the ones an earlier
 * assembly set aside in `tenantIsolationStatement`. A derived sentence already stored is never weakened.
 */
export function tenantIsolationCover(meta, coverage, findings) {
  const stored = derivedEvidence(meta.tenantIsolation);
  // A sentence this file did not write is the operator's current one and wins over a set-aside one (a reused, edited meta).
  const current = stored === undefined ? (meta.tenantIsolation ?? "") : "";
  const written = current.trim() ? current : (meta.tenantIsolationStatement ?? "");
  const short = shortTenantScope(coverage);
  if (short.length === 0) return { sentence: written || meta.tenantIsolation };
  const evidence = EVIDENCE[Math.max(EVIDENCE.indexOf(isolationEvidence(findings ?? [])), EVIDENCE.indexOf(stored ?? "none"))];
  return { sentence: derivedSentence(evidence, short.map((entry) => entry.module)), ...(written.trim() ? { statement: written } : {}) };
}

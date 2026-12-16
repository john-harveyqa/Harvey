// What a coverage notice does to the module it sits on (GitLab #3037, operator ruling 2026-12-16).
//
// A producer's coverage or scope notice says one of three things, and the report treats each differently:
//   statement  it states what a step covered or found (a count, a scope, a configuration); no step was left out.
//   optional   scope the engagement left out of this run. The module stays "Assessed" and the item is listed
//              separately as "not assessed in this run".
//   core       a step of the module's own method did not run, or did not run for part of its population. The
//              module reads "Partial".
// None of them is a "Method note", which is only what a fully executed method does not establish (GitLab #2983).
//
// The table is reviewed by hand, one line and one reason per notice id (a trailing * matches a family of ids).
// An id the table does not list is treated as core: an unclassified notice must never read as the more
// favourable status. src/sample-report.test.ts holds the committed sample to this table without that fallback.

export type NoticeClass = "statement" | "optional" | "core";

interface NoticeRule { match: string; class: NoticeClass; reason: string }

const statement = (match: string, reason: string): NoticeRule => ({ match, class: "statement", reason });
const optional = (match: string, reason: string): NoticeRule => ({ match, class: "optional", reason });
const core = (match: string, reason: string): NoticeRule => ({ match, class: "core", reason });

export const NOTICE_RULES: readonly NoticeRule[] = [
  // M1
  core("SEC-BUNDLE-00", "the built-bundle secret scan is a step of M1 and it did not run"),
  core("SEM-APPLICABILITY-UNRESOLVED-*", "a Semgrep rule family could not be matched to the code, so the family was not assessed"),
  core("SEM-ERR-00", "Semgrep could not fully evaluate some files, which M1's pattern pass was meant to read"),
  core("M1-MWSOLE-01", "routes behind a middleware that was not confirmed to deny anonymous callers were not judged"),
  core("RUNTIME-VERSION-00", "the runtime version could not be checked against runtime vulnerabilities, a check of M1's supply-chain step"),
  core("SUP-LICENSE-00", "the license check did not run for a package, a step of M1's supply-chain review"),
  optional("INFRA-SCOPE-00", "infrastructure code is outside the scope of this audit; the notice says it was found and not assessed"),
  optional("M1-SQL-SCOPE-00", "SQL outside the migration and schema files M1 is defined to read was left unread"),
  optional("SB-SCOPE-00", "checks of a hosted Supabase project need that project, which a local-stack engagement does not include"),
  statement("DEP-REVIEW-00", "counts the advisory review queue; the advisories themselves were all assessed"),
  statement("M1-BRIEF-00", "names the catalog version the semantic brief was built from"),
  statement("SB-AUTHZ-00", "states what the database authorization catalog covered"),
  statement("SB-DRIFT-00", "states what the database was compared against"),
  statement("SB-DRIFT-COLUMNS-00", "states what the column comparison covered"),
  statement("SEC-SCOPE-00", "states that the secret scan reports verified credentials only, which is what the method establishes"),
  statement("SEM-APPLICABILITY-NA-*", "a Semgrep family had no applicable files, so it was not applicable rather than skipped"),
  statement("SUP-METADATA-00", "states that every package's metadata outcome was recorded"),
  statement("SUP-SCOPE-00", "states which supply-chain check families ran"),
  // M2
  core("M2-ACTIVE-EXPLOIT-COVERAGE", "probes of this suite returned no verdict (requires-live-run)"),
  core("M2-APP-ROUTE-COVERAGE", "some probe classes were not assessed"),
  core("M2-AUTH-ATTACK-COVERAGE", "some authentication probes returned no verdict"),
  core("M2-BIZLOGIC-COVERAGE", "the business-logic probes returned no verdict"),
  core("M2-RACE-TOCTOU-COVERAGE", "race probes stayed not assessed"),
  core("M2-UPLOAD-COVERAGE", "some upload probes returned no verdict"),
  core("M2-WEBHOOK-REPLAY-COVERAGE", "webhook replay probes stayed not assessed"),
  core("M2-EXPLORE-SCOPE", "some tables could not be scored for cross-tenant reads"),
  core("M2-REALTIME-SCOPE-*", "Realtime authorization on a table was not assessed"),
  optional("M2-INVITATION-SCOPE", "the app has no invitation surface the probe could resolve from its schema"),
  optional("M2-SHARE-SCOPE", "the app has no share-link surface the probe could resolve from its schema"),
  optional("M2-TOKEN-SCOPE", "the app has no API-token table the probe could resolve from its schema"),
  statement("M2-AUTH-AUTH-SESSION-FIXATION", "states the result of the session fixation check"),
  statement("M2-DATA-RESIDUE-SCOPE", "states what the data-residue probe covered"),
  statement("M2-GRAPHQL-SCOPE", "states what the GraphQL probe covered"),
  statement("M2-GUEST-SCOPE", "states what the guest-access probe covered"),
  statement("M2-REALTIME-CHANNEL-SCOPE", "states the result of the channel check"),
  statement("M2-SCOPE-RECONSTRUCTION", "states that the probes ran against a reconstruction, which is how the dynamic pass is defined"),
  statement("M2-STORAGE-SCOPE", "states what the storage probe covered"),
  // M3 to M5
  statement("M3-AVAILABILITY-00", "states which signals were available and examined"),
  statement("M3-KNOWLEDGE-00", "states what the authorship analysis read"),
  statement("M3-SCOPE-00", "states the tool's own list caps with their true totals"),
  optional("M4-97", "the diverged-clone pass is defined to compare the security-relevant files only; the other files were left out"),
  statement("M5-SCOPE-00", "states how far the dead-code result extends"),
  core("M5-UNUSED-CSS-SCOPE-00", "counted populations of the unused-CSS check were not assessed"),
  // M7, M9, M10
  optional("M7-SCOPE-00", "the Lighthouse pass was configured for the Performance category only"),
  optional("M7CAP-NA-*", "capacity measurements the engagement contract gives no budget for carry no verdict"),
  statement("M7CAP-SCOPE-00", "states what the capacity run covered"),
  optional("M9-11", "an adjacent query pair was excluded by policy"),
  core("M9-29", "the retry and fan-out detector did not fully assess its sub-shapes"),
  statement("M10-PROT-00", "states what the protection review covered"),
];

export interface NoticeVerdict { class: NoticeClass; reason: string; classified: boolean }

const matches = (rule: NoticeRule, id: string): boolean => (rule.match.endsWith("*") ? id.startsWith(rule.match.slice(0, -1)) : rule.match === id);

/** The class of a notice by its id; an id the table does not list is core. */
export function classifyNotice(id: string): NoticeVerdict {
  const rule = NOTICE_RULES.find((candidate) => matches(candidate, id));
  return rule ? { class: rule.class, reason: rule.reason, classified: true } : { class: "core", reason: "not classified, so treated as a step that did not run", classified: false };
}

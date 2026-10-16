// #1364 (GitHub #2229): the CWE decision for every Supabase Advisor row. An advisor row's taxonomy
// is the EXTERNAL lint name, so a taxonomy-keyed lookup let a shared string decide the weakness:
// `rls_disabled_in_public` acquired CWE-862 Missing Authorization while the adapter emits it as
// Info/review inventory that explicitly disclaims a missing-authorization conclusion. Advisor rows
// are therefore classified here, by the adapter's own branches, and never by the shared map.
//
// Source for each lint's meaning: the vendored Splinter set (src/scan/rules/splinter.sql — its
// `description` per lint) for the database lints, and the GoTrue config check that observes the
// same fact (src/scan/supabase-config.ts#checkAuthConfig) for the hosted-only auth lints.

import type { Finding } from "../findings.js";

export const SUPABASE_ADVISOR_ID_PREFIX = "SB-ADV-";

// Emitted by the adapter as RLS configuration inventory; effective grants decide access.
export const RLS_INVENTORY_LINTS: ReadonlySet<string> = new Set(["rls_enabled_no_policy", "rls_disabled_in_public"]);

// Emitted as "caller authorization needs review": EXECUTE is catalog evidence only.
export const DEFINER_EXECUTE_LINTS: ReadonlySet<string> = new Set(["anon_security_definer_function_executable", "authenticated_security_definer_function_executable"]);

// These lints observe one part of authorization. Keep the upstream observation, but
// let the combined catalog assessment establish supported direct table-read paths.
export const AUTHORIZATION_REVIEW: Partial<Record<string, string>> = {
  policy_exists_rls_disabled: "Inactive policies do not establish current schema/table/column grants or a reachable client path.",
  rls_policy_always_true: "An unconditional permissive policy can still be constrained by applicable restrictive policies, command applicability and effective grants. This lint alone does not prove unrestricted access.",
  rls_references_user_metadata: "A reference to editable metadata requires expression and caller review; its presence alone does not establish authorization dependence or a reachable row path.",
  sensitive_columns_exposed: "Column-name patterns do not establish sensitive contents. Effective schema usage, grants, RLS and API reachability are assessed separately.",
  security_definer_view: "View predicates, effective owner privileges and underlying RLS context remain unproved by the definer setting alone.",
  auth_users_exposed: "A view dependency and SELECT grant require schema, view predicate and effective owner review before asserting auth-user data exposure.",
  materialized_view_in_api: "A materialized-view grant and advertised schema require effective caller and contents review before asserting data exposure.",
  foreign_table_in_api: "Foreign-table access also depends on effective caller privileges, user mappings and remote authorization; this context remains unproved.",
  insecure_queue_exposed_in_api: "Queue table grants and API schema configuration do not establish the queue function's caller restrictions or effective execution context.",
  public_bucket_allows_listing: "A broad permissive storage policy remains subject to applicable restrictive policies, grants and the storage caller context; listing access is not proved by this lint alone.",
};

export type AdvisorCweDecision =
  | { kind: "cwe"; cwe: string[]; owasp?: string[] }
  | { kind: "none"; reason: string }
  | { kind: "unassessed"; reason: string };

// Lints the adapter reports as asserted facts (its generic, high-precision branch) whose meaning is
// one weakness class. OWASP is given only where this repo's other rows already carry it for the
// same CWE; CWE-426 is in no cross-checked table here, so no category is asserted for it.
const ASSERTED: Record<string, { cwe: string; owasp?: string }> = {
  // splinter.sql: "functions where the search_path parameter is not set". Unqualified references
  // then resolve through the caller's search_path, so whoever can create an object earlier on that
  // path decides what the function runs — CWE-426's definition.
  function_search_path_mutable: { cwe: "CWE-426: Untrusted Search Path" },
  // Same fact checkAuthConfig reports as "Auth config: leaked-password protection off" (521/A07).
  auth_leaked_password_protection: { cwe: "CWE-521: Weak Password Requirements", owasp: "A07:2021 - Identification and Authentication Failures" },
  // Same fact checkAuthConfig reports as "Auth config: long OTP expiry" (613/A07).
  auth_otp_long_expiry: { cwe: "CWE-613: Insufficient Session Expiration", owasp: "A07:2021 - Identification and Authentication Failures" },
};

// Lints Splinter files under SECURITY whose fact is not, on its own, a weakness.
const NO_WEAKNESS: Record<string, string> = {
  pg_graphql_anon_table_exposed: "GraphQL discoverability follows the SELECT grant, which Supabase grants to anon by default on every API table; row access is still decided by RLS, so no exposure is established",
  pg_graphql_authenticated_table_exposed: "GraphQL discoverability follows the SELECT grant, which Supabase grants to authenticated by default on every API table; row access is still decided by RLS, so no exposure is established",
  extension_in_public: "schema placement of an extension; Splinter reports the location, not a reachable weakness",
  extension_versions_outdated: "version currency against the recommended default; no specific vulnerability of the installed version is identified",
  unsupported_reg_types: "reg* columns block pg_upgrade (splinter.sql); an upgrade-compatibility defect, not a security weakness despite its SECURITY category",
  fkey_to_auth_unique: "coupling to auth-schema internals that can break on an auth migration; a maintainability risk with no common weakness",
};

// Hosted-only lints the adapter knows by name but whose definition is in neither the vendored
// Splinter source nor a config check here. Their meaning is unverified, so nothing is asserted.
const KNOWN_UNVERIFIED: ReadonlySet<string> = new Set(["auth_otp_short"]);

export function supabaseAdvisorCweDecision(finding: Pick<Finding, "taxonomy" | "category">): AdvisorCweDecision {
  const name = finding.taxonomy;
  if (RLS_INVENTORY_LINTS.has(name)) return { kind: "none", reason: "RLS configuration inventory: the adapter disclaims an access conclusion; effective grants, roles and definer context decide access in the effective-authorization rows" };
  if (DEFINER_EXECUTE_LINTS.has(name)) return { kind: "none", reason: "EXECUTE grant inventory: caller restrictions in the definer body are unproved by the grant alone" };
  const boundary = AUTHORIZATION_REVIEW[name];
  if (boundary) return { kind: "none", reason: `authorization review observation, not an effective-access verdict: ${boundary}` };
  if (finding.category === "Performance") return { kind: "none", reason: "Supabase PERFORMANCE advisor (M7 overlap); not a security weakness" };
  const asserted = ASSERTED[name];
  if (asserted) return { kind: "cwe", cwe: [asserted.cwe], ...(asserted.owasp ? { owasp: [asserted.owasp] } : {}) };
  const none = NO_WEAKNESS[name];
  if (none) return { kind: "none", reason: none };
  if (KNOWN_UNVERIFIED.has(name)) return { kind: "unassessed", reason: `"${name}" has no definition in the vendored Splinter source or a matching config check; its weakness class is not verified` };
  return { kind: "unassessed", reason: `"${name}" is outside Harvey's reviewed advisor policy; a new upstream lint gets no CWE until it is reviewed here` };
}

// Which parts of the run the cover's tenant-isolation claim rests on: M2, and the M1 steps that check tenant scoping
// (GitLab#3249, operator ruling 2026-12-21: a core-not-run notice on a NAMED list of M1 tenant-scoping steps lowers the
// cover sentence and the pill as a short M2 does). The sentence (src/audit-report.ts) and the pill (sections.mjs) both
// read `shortTenantScope`, so they cannot disagree.
//
// No registry says which step checks tenant scoping, so the list is kept by hand. src/tenant-scoping-steps.test.ts fails
// when a registered M1 step, or a coverage-row id in the source, is on neither side of it.
//
// A step is named `<phase>:<id>` (src/scan/mechanical-engine-registry.ts), by its producer id (src/audit-runners.ts), or
// `scope:<name>` for a scope row no registry lists. `notices` are the ids its notices carry; a trailing `*` is a prefix.

import { coveragePresentation } from "../src/coverage-presentation.mjs";

const step = (name, reason, notices = []) => Object.freeze({ step: name, reason, notices: Object.freeze(notices) });

export const TENANT_SCOPING_STEPS = Object.freeze([
  step("structural-ast:bola-owner", "checks whether a client-supplied owner id scopes a query"),
  step("structural-ast:pg-idor", "checks whether a client-supplied id reads another tenant's row"),
  step("structural-ast:prisma-tenant-scope", "checks Prisma queries for a tenant predicate", ["M1-WRAPPER-00"]),
  step("structural-ast:drizzle-tenant-scope", "checks Drizzle queries for a tenant predicate"),
  step("structural-ast:client-supplied-tenant", "checks whether the tenant predicate is taken from the request"),
  step("structural-ast:tenant-guc-scope", "checks whether the tenant database setting leaks across pooled connections"),
  step("structural-ast:cache-tenant-scope", "checks cache keys for a tenant discriminator", ["CACHE-SCOPE-00"]),
  step("structural-ast:storage-tenant-scope", "checks storage object paths for a tenant prefix"),
  step("structural-ast:audit-log-tenant", "checks audit log entries for a tenant discriminator"),
  step("structural-ast:bola-cross-file", "checks object ownership across a module boundary"),
  step("structural-ast:job-tenant-scope", "checks background-job queries for a tenant predicate", ["M1-JOBPATH-00"]),
  step("structural-ast:m1-hardcoded-tenant", "checks for a tenant identity fixed in the code"),
  step("structural-ast:unwalkable-source-disclosure", "names source the tenant-scoping detectors did not walk", ["MECH-DEEP-NESTING-*"]),
  step("semgrep:semgrep-and-companion-config", "runs the rules for queries with no owner or tenant predicate", ["SEM-*"]),
  step("configuration:migration-rls-static", "checks migration tables for row-level security"),
  step("configuration:migration-rls-bypass", "checks for roles and owners that row-level security does not bind"),
  step("configuration:migration-rls-command", "checks the row-level security policies per command"),
  step("configuration:migration-policy-semantics", "checks what the row-level security policies admit"),
  step("configuration:migration-definer-authz", "checks SECURITY DEFINER functions, which read past row-level security"),
  step("configuration:migration-definer-anon", "checks SECURITY DEFINER functions granted to anonymous callers"),
  step("configuration:migration-storage-buckets", "checks who can read stored objects"),
  step("configuration:unread-sql-surfaces", "names SQL the row-level security checks did not read", ["M1-SQL-SCOPE-00"]),
  step("configuration:language-coverage", "names source not analysed for tenant isolation", ["M1-LANG-00"]),
  step("configuration:sfc-coverage", "names component source the tenant-scoping detectors did not read", ["M1-SFC-00"]),
  step("configuration:path-identity-coverage", "names files and folders the tenant-scoping detectors did not read", ["M1-PATH-00", "M1-ALIAS-00", "M1-UNREAD-00", "M1-UNREAD-STATIC-00", "M1-WIDE-00", "M1-WIDE-STATIC-00"]),
  step("disclosure:source-extension", "names source files the static passes did not read", ["M1-EXT-00"]),
  step("disclosure:import-graph", "names import edges the cross-file ownership checks did not follow", ["M1-IMPORTGRAPH-00"]),
  step("detector:deeper-definer", "checks deployed SECURITY DEFINER functions"),
  step("detector:deeper-definer-review", "reviews deployed SECURITY DEFINER functions"),
  step("detector:deeper-grants", "checks which deployed roles can reach tenant data"),
  step("detector:deeper-policy-review", "reviews deployed row-level security policies"),
  step("scope:mechanical-scan", "the whole mechanical scan did not run", ["M1-LOOP-00"]),
  step("scope:effective-authorization", "reads the authorization the deployed database enforces", ["SB-AUTHZ-00"]),
  step("scope:supabase-advisor", "runs the Advisor lints, row-level security among them", ["SB-SPLINTER-00", "SB-SPLINTER-FAIL-00"]),
  step("scope:supabase-connection", "reads the local database for every database check", ["SB-SESSION-TLS-00"]),
  step("scope:supabase-filtered-reads", "names tables the connected scan read through row-level security", ["SB-RLS-READ-00"]),
  step("scope:supabase-drift", "compares deployed tables and policies with the committed migrations", ["SB-DRIFT-00"]),
]);

/** Registered M1 steps that do not check tenant scoping, with why. */
export const NOT_TENANT_SCOPING_STEPS = Object.freeze({
  "a dependency or supply-chain check": [
    "dependency-advisory:next-curated-cves", "dependency-advisory:curated-dependency-cves", "dependency-advisory:osv-advisories",
    "dependency-advisory:dependency-typosquat", "dependency-advisory:dependency-ioc", "dependency-advisory:manifest-osv-advisories",
    "dependency-advisory:dependency-pinning", "dependency-advisory:non-registry-dependency", "dependency-advisory:manifest-install-scripts",
    "dependency-advisory:resolved-install-scripts", "dependency-advisory:dependency-slopsquat", "dependency-advisory:dependency-license",
    "dependency-advisory:supply-chain-scope", "dependency-advisory:lockfile-sync", "dependency-advisory:lockfile-presence",
    "normalization:dependency-reachability-and-cwe",
  ],
  "looks for exposed secrets, not for which tenant a query is limited to": [
    "secrets-history:secrets-history-bundle", "structural-ast:service-role-literal", "structural-ast:secret-rotation",
  ],
  "checks whether a caller is signed in or what a route accepts, not which tenant's data it reaches": [
    "structural-ast:leftover-auth", "structural-ast:mw-sole-authz", "structural-ast:webhook-signature",
    "configuration:edge-function-jwt", "configuration:open-signup-config",
  ],
  "a web, runtime or infrastructure hardening check": [
    "structural-ast:ssrf-wrapper", "structural-ast:pg-response-exposure", "structural-ast:emitter-error",
    "structural-ast:express-powered-by", "structural-ast:express-security-headers", "structural-ast:raw-body-limit",
    "structural-ast:ssr-sanitizer", "structural-ast:prop-overshare", "structural-ast:env-schema", "structural-ast:m1-exception-flow",
    "configuration:migration-dynamic-sql", "configuration:web-extension-manifest", "configuration:infrastructure-scope",
    "configuration:compose-misconfiguration", "configuration:workflow-permissions", "configuration:runtime-interpreter-version",
  ],
  "a data-consistency or performance check": [
    "structural-ast:counter-race", "structural-ast:migration-column-drift", "structural-ast:idempotency",
    "structural-ast:stale-quota-read", "structural-ast:dedup-unique", "configuration:migration-rls-initplan",
  ],
  "routes the target or records a pass, and checks no code itself": [
    "configuration:architecture-router", "disclosure:m1-brief-provenance", "synthesizer:m1-recorded-pass-ingest",
  ],
  "its rows are numbered as M9 rows, which the M1 row does not carry": ["detector:app-router"],
  "read from the M1 row's own status, not from a notice": ["audit:not-assessed:M1"],
  "per-detector path populations, none of which declares a coverage class": ["structural-ast:path-scope-disclosure"],
});

/** Coverage-row ids found in the source that no tenant-scoping step carries, with why. */
export const NOT_TENANT_SCOPING_NOTICES = Object.freeze({
  "sole-middleware authorization: whether a caller is signed in": ["M1-MWSOLE-*"],
  "a path population that declares no coverage class": ["M1-PATHSCOPE-*"],
  "what the semantic brief was derived from": ["M1-BRIEF-00"],
  "the browser-sanitizer check": ["M1-SSR-SANITIZER-00"],
  "Supabase auth-server settings": ["SB-GOTRUE-00", "SB-SCOPE-00"],
  "column drift, not who can read a row": ["SB-DRIFT-COLUMNS-00"],
});

const matches = (pattern, id) => (pattern.endsWith("*") ? id.startsWith(pattern.slice(0, -1)) : id === pattern);

/** A notice's id as its producer wrote it: without the repeated-id suffix (dispositions.mjs) and the `@instance` tag. */
const producerId = (id) => id.replace(/~[0-9a-f]{64}-\d+(?:~\d+)?$/, "").replace(/@.*$/, "");

export const isTenantScopingNotice = (id) => TENANT_SCOPING_STEPS.some((entry) => entry.notices.some((pattern) => matches(pattern, producerId(id))));

/**
 * What the run left short of the tenant-isolation claim, one entry per module: M2 unless every M2 row ran; M1 when a row
 * did not run at all, or a listed step on it left a core-not-run notice. A ledger with no row for the module is short.
 * An M1 row that is partial for its other tiers or steps is not.
 */
export function shortTenantScope(coverage) {
  const short = [];
  const rows = (module) => (coverage ?? []).filter((row) => row.module === module);
  const m1 = rows("M1");
  const ids = [...new Set(m1.flatMap((row) => row.notices ?? []).filter((notice) => coveragePresentation(notice.class) === coveragePresentation("core-not-run") && notice.id && isTenantScopingNotice(notice.id)).map((notice) => producerId(notice.id)))].sort();
  const notRun = m1.find((row) => row.status === "requires-live-run");
  if (m1.length === 0) short.push({ module: "M1", why: "M1 absent from the coverage ledger" });
  else if (notRun) short.push({ module: "M1", why: `M1 ${notRun.status}` });
  else if (ids.length > 0) short.push({ module: "M1", why: `M1 tenant-scoping step not run (${ids.join(", ")})` });
  const m2 = rows("M2");
  const m2Short = m2.find((row) => row.status !== "ran");
  if (m2.length === 0) short.push({ module: "M2", why: "M2 absent from the coverage ledger" });
  else if (m2Short) short.push({ module: "M2", why: `M2 ${m2Short.status}` });
  return short;
}

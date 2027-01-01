// Which parts of the run the cover's tenant-isolation claim rests on: M2, and the M1 steps that check tenant scoping
// (GitLab#3249, operator ruling 2026-12-21: a core-not-run notice on a NAMED list of M1 tenant-scoping steps lowers the
// cover sentence and the pill as a short M2 does). The sentence (src/audit-report.ts) and the pill (sections.mjs) both
// read `shortTenantScope`, so they cannot disagree.
//
// No registry says which step checks tenant scoping, so the list is kept by hand. src/tenant-scoping-steps.test.ts fails
// when a registered M1 step, or a producer of a core-not-run row that lands on M1, is neither listed here nor excluded there with
// a reason.
//
// A step is named `<phase>:<id>` (src/scan/mechanical-engine-registry.ts), by its producer id (src/audit-runners.ts), or
// `scope:<name>` for a scope row no registry lists. `notices` are the ids of the rows that say the step did not run, each
// named: no family of ids is taken by prefix. A trailing `*` stands only for the generated end of one row's id.
// `reportedBy` is for a step with no row of its own: the listed rows that say it did not run.

import { coveragePresentation } from "../src/coverage-presentation.mjs";

const step = (name, reason, notices = [], reportedBy = []) => {
  // A structural or configuration detector that overflows the call stack writes a row under its own id (src/scan/walk-depth.ts).
  const detector = /^(?:structural-ast|configuration):(.+)$/.exec(name)?.[1];
  const overflow = detector ? [`MECH-DEEP-NESTING-${detector}-00`] : [];
  return Object.freeze({ step: name, reason, notices: Object.freeze([...notices, ...overflow]), reportedBy: Object.freeze([...reportedBy]) });
};

// A migration check reads SQL the scan admitted: a scan that did not run, or a file it could not read, is its not-run row.
const migration = (name, reason) => step(`configuration:${name}`, reason, [], ["M1-LOOP-00", "M1-UNREAD-00"]);

export const TENANT_SCOPING_STEPS = Object.freeze([
  step("structural-ast:bola-owner", "checks whether a client-supplied owner id scopes a query"),
  step("structural-ast:pg-idor", "checks whether a client-supplied id reads another tenant's row"),
  step("structural-ast:prisma-tenant-scope", "checks Prisma queries for a tenant predicate", ["M1-WRAPPER-00"]),
  step("structural-ast:drizzle-tenant-scope", "checks Drizzle queries for a tenant predicate"),
  step("structural-ast:client-supplied-tenant", "checks whether the tenant predicate is taken from the request"),
  step("structural-ast:tenant-guc-scope", "checks whether the tenant database setting leaks across pooled connections"),
  step("structural-ast:cache-tenant-scope", "checks cache keys for a tenant discriminator"),
  step("structural-ast:storage-tenant-scope", "checks storage object paths for a tenant prefix"),
  step("structural-ast:audit-log-tenant", "checks audit log entries for a tenant discriminator"),
  step("structural-ast:bola-cross-file", "checks object ownership across a module boundary"),
  step("structural-ast:job-tenant-scope", "checks background-job queries for a tenant predicate", ["M1-JOBPATH-00"]),
  step("structural-ast:m1-hardcoded-tenant", "checks for a tenant identity fixed in the code"),
  step("structural-ast:unwalkable-source-disclosure", "names source the tenant-scoping detectors did not walk", ["MECH-DEEP-NESTING-00", "MECH-DEEP-NESTING-STATIC-00"]),
  // local-auth holds harvey-idor-param; local-injection holds harvey-path-traversal, whose storage object keys cross tenants.
  step("semgrep:semgrep-and-companion-config", "holds the rules for a missing owner or tenant predicate and for a storage key that leaves its tenant", [
    "SEM-00", "SEM-SCOPE-00", "SEM-SCOPE-02", "SEM-ERR-00", "SEM-TAINT-NA-local-auth", "SEM-APPLICABILITY-UNRESOLVED-LOCAL-AUTH-*",
    "SEM-TAINT-NA-local-injection", "SEM-APPLICABILITY-UNRESOLVED-LOCAL-INJECTION-*",
  ]),
  step("detector:app-router", "names the client-supplied owner id writes it set aside without judging them", ["M1-OWNERID-SCOPE-*", "M1-SAFEACTION-SCOPE-*"]),
  step("configuration:architecture-router", "names data layers whose tenant-scope checks did not run", [
    "M1-ARCH-DRIZZLE", "M1-ARCH-KNEX", "M1-ARCH-KYSELY", "M1-ARCH-TYPEORM", "M1-ARCH-SEQUELIZE", "M1-ARCH-MONGOOSE", "M1-ARCH-RAW-SQL",
  ]),
  migration("migration-rls-static", "checks migration tables for row-level security"),
  migration("migration-rls-bypass", "checks for roles and owners that row-level security does not bind"),
  migration("migration-rls-command", "checks the row-level security policies per command"),
  migration("migration-policy-semantics", "checks what the row-level security policies admit"),
  migration("migration-definer-authz", "checks SECURITY DEFINER functions, which read past row-level security"),
  migration("migration-definer-anon", "checks SECURITY DEFINER functions granted to anonymous callers"),
  migration("migration-storage-buckets", "checks who can read stored objects"),
  step("configuration:unread-sql-surfaces", "names SQL the row-level security checks did not read", ["M1-SQL-SCOPE-00"]),
  step("configuration:language-coverage", "names source not analysed for tenant isolation", ["M1-LANG-00"]),
  step("configuration:sfc-coverage", "names component source the tenant-scoping detectors did not read", ["M1-SFC-00"]),
  step("configuration:path-identity-coverage", "names files and folders the tenant-scoping detectors did not read", ["M1-PATH-00", "M1-ALIAS-00", "M1-UNREAD-00", "M1-UNREAD-STATIC-00", "M1-WIDE-00", "M1-WIDE-STATIC-00", "M1-BUILDDIR-00"]),
  step("disclosure:source-extension", "names source files the static passes did not read", ["M1-EXT-00"]),
  step("disclosure:import-graph", "names import edges the cross-file ownership checks did not follow", ["M1-IMPORTGRAPH-00"]),
  step("detector:deeper-definer", "checks deployed SECURITY DEFINER functions", ["M1-LIVE-00"]),
  step("detector:deeper-definer-review", "reviews deployed SECURITY DEFINER functions", ["M1-LIVE-00"]),
  step("detector:deeper-grants", "checks which deployed roles can reach tenant data", ["M1-LIVE-00"]),
  step("detector:deeper-policy-review", "reviews deployed row-level security policies", ["M1-LIVE-00", "M1-LIVE-POLICY-00"]),
  step("disclosure:m1-live-checks-not-run", "says the four live database checks above did not run", ["M1-LIVE-00"]),
  step("disclosure:m1-connected-checks-not-run", "says the connected database checks below did not run", ["M1-CONNECTED-00"]),
  step("disclosure:m1-policy-review-not-run", "says the deployed policy review was skipped", ["M1-LIVE-POLICY-00"]),
  step("scope:mechanical-scan", "the whole mechanical scan did not run", ["M1-LOOP-00"]),
  step("scope:effective-authorization", "reads the authorization the deployed database enforces", ["SB-AUTHZ-00", "M1-CONNECTED-00"]),
  step("scope:supabase-advisor", "runs the Advisor lints, row-level security among them", ["SB-SPLINTER-00", "SB-SPLINTER-FAIL-00", "M1-CONNECTED-00"]),
  step("scope:supabase-connection", "reads the local database for every database check", ["SB-SESSION-TLS-00", "M1-CONNECTED-00"]),
  step("scope:supabase-filtered-reads", "names tables the connected scan read through row-level security", ["SB-RLS-READ-00", "M1-CONNECTED-00"]),
  step("scope:supabase-drift", "compares deployed tables and policies with the committed migrations", ["SB-DRIFT-00", "M1-CONNECTED-00"]),
]);

const matches = (pattern, id) => (pattern.endsWith("*") ? id.startsWith(pattern.slice(0, -1)) : id === pattern);

/** A notice's id as its producer wrote it: without the repeated-id suffix (dispositions.mjs) and the `@instance` tag. */
const producerId = (id) => id.replace(/~[0-9a-f]{64}-\d+(?:~\d+)?$/, "").replace(/@[\s\S]*$/, "");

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

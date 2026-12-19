/** Non-secret intake contract shared by metadata and database assessment consumers. */
export const ENGAGEMENT_REQUIREMENTS_VERSION = "harvey-engagement-requirements/1";

interface EngagementRequirement {
  id: string;
  modules: readonly string[];
  capability: string;
  metadata: readonly string[];
  access: readonly string[];
  limitation: string;
  falsifier: string;
  nextStep: string;
  /** The M10 protection checks (ids in src/pii-protection-review-evidence.ts) whose source and needs this record states. */
  checks?: readonly string[];
}

/** The grants the storage check needs, worded once for the record and for the evidence module's own messages (GitLab #3154). */
export const STORAGE_ROLE_GRANTS = "BYPASSRLS, USAGE on schema storage and SELECT on storage.buckets (id, public), with no SELECT on application tables, and neither a superuser nor the table owner";

/** The read-only session, TLS and host rules the connected scan applies to its own database session and to the Advisor's PostgreSQL client session (src/scan/supabase.ts, session-tls.ts, supabase-splinter.ts), worded once for the client-binary record. */
const CLIENT_BINARY_ACCESS = "it connects only to the local stack. It opens that connection read-only (as `supabase_read_only_user` by default, else `postgres`) and refuses to run when the database does not confirm `default_transaction_read_only=on`, for example through a pooler that drops startup parameters. The Supabase Advisor (Splinter) PostgreSQL client session confirms the same for itself, on the same server, database and role, before any Advisor query; when it does not, the deliverable carries SB-SPLINTER-FAIL-00 instead of Advisor findings. The scan's own database session and the Advisor (Splinter) PostgreSQL client session both read `PGSSLMODE` and `PGSSLROOTCERT`: each asks for the stricter of `PGSSLMODE` and the connection string's TLS, and a Unix-socket connection is left without TLS, as libpq leaves it. Under `require`, a root certificate file that exists (`PGSSLROOTCERT`, or `~/.postgresql/root.crt`) turns on a check of the server certificate chain against that file; under `verify-ca` or `verify-full` the same file is the one checked against, and the host name is checked only under `verify-full`. `PGSSLROOTCERT=system` means full verification whatever `PGSSLMODE` says; the scan's own session then checks against Node's built-in list of public certificate authorities, the nearest equivalent of the system store. Two differences from libpq remain. Under `verify-ca` or `verify-full` with no root file, libpq refuses, and the scan's own session checks against the public authorities instead. When the connection string itself asks for full verification (`sslmode=verify-full` or `ssl=true`), both sessions check against the public authorities and do not read `PGSSLROOTCERT`. A host written as a numeric IPv4 address in any form but four plain decimal numbers (`0127.0.0.1`, `127.1`, `0x7f.0.0.1`), or holding a space, a control character or a non-ASCII character, is refused before any connection, in the connection string or `PGHOST`, whatever TLS is asked for; write the address in dotted-decimal form, such as 127.0.0.1, and an international name in its xn-- form. A connection string that lists several hosts is refused where a certificate must be checked and at least one of the hosts is an IP address; name the one host, or list host names. A connection string that lists several hosts and holds more than one unencoded `@` before its path is refused as well; write each `@` in the password as %40. A server that resets, closes or stays silent before it answers the request for TLS is an ordinary connection error, not a TLS refusal. A root certificate file that is unreadable or holds no usable certificate, a refused host, or a server that does not complete the TLS the session must use stops the scan before any password is sent, and the deliverable carries SB-SESSION-TLS-00. To scan a local stack without TLS, set `PGSSLMODE` to `prefer` or unset it, unset `PGSSLROOTCERT`, and leave any `sslmode` that asks for TLS out of the connection string. Every other `PG*` variable on the operator machine is ignored by the Advisor session, which signs in where the scan's own session did; both sessions run every statement in one read-only transaction";

export const ENGAGEMENT_REQUIREMENTS: readonly EngagementRequirement[] = [
  { id: "registry.public-metadata", modules: ["M1"], capability: "Public package metadata",
    metadata: ["registry origin", "package name and resolved version", "lockfile identity", "request outcome and retrieval time"],
    access: ["authorized registry metadata endpoint; respect rate limits"],
    limitation: "Unavailable package metadata is an unresolved assessment, not a healthy package.",
    falsifier: "A bounded metadata request returns the exact locked package and version with usable provenance.",
    nextStep: "Confirm the intended registry and retry only the unresolved package metadata requests." },
  { id: "registry.private-authorization", modules: ["M1"], capability: "Private package metadata",
    metadata: ["private registry origin and namespace", "package scope", "authorization availability; never its value"],
    access: ["operator-configured read-only package metadata authorization"],
    limitation: "A private, forbidden or missing package response does not establish package health or absence.",
    falsifier: "An authorized read returns metadata for the exact private package version.",
    nextStep: "Have the operator configure scoped read access locally; provide only non-secret authorization status to intake." },
  { id: "database.client-binary", modules: ["M1"], capability: "PostgreSQL client for the Supabase Advisor pass",
    metadata: ["whether an executable `psql` is on the operator machine's PATH", "the client version", "never a connection string"],
    access: ["a PostgreSQL client installed on the operator machine that runs `scan --supabase local`", CLIENT_BINARY_ACCESS],
    limitation: "Without an executable `psql` the Supabase Advisor (Splinter) pass does not run; the scan prints a PREFLIGHT warning on stderr before starting and the deliverable carries SB-SPLINTER-FAIL-00, which discloses that the pass did not run and is not evidence that it found nothing.",
    falsifier: "`command -v psql` exits 0 on the operator machine.",
    nextStep: "Install a PostgreSQL client (or fix its permissions) on the operator machine and re-run the connected scan." },
  { id: "database.schema-scope", modules: ["M10"], capability: "Authorized product schema inventory",
    metadata: ["explicit product schema allowlist", "relation and column denominators", "unqueried, inaccessible and missing-schema reasons"],
    access: ["operator authorization for each selected schema", "read-only pg_namespace, pg_class, pg_attribute and pg_type metadata"],
    limitation: "Unselected or inaccessible schemas and their unknown denominators remain unassessed.",
    falsifier: "A complete catalog response accounts for every authorized schema, relation and column.",
    nextStep: "Confirm the product schema allowlist and grant catalog visibility, then rerun metadata-only classification." },
  { id: "database.catalog", modules: ["M10"], capability: "Protection catalog visibility",
    metadata: ["catalog query outcomes", "relation kinds", "extension and security-label metadata"],
    access: ["read-only visibility of catalog rows for the authorized schema allowlist"],
    limitation: "Missing or unreadable metadata is unknown protection, not absent protection.",
    falsifier: "The required catalog queries complete for every selected object with a recorded denominator.",
    nextStep: "Provide catalog-only visibility or an attributable metadata export; do not provide production row values." },
  { id: "database.api-configuration", modules: ["M10"], capability: "API schema configuration",
    metadata: ["actual API-exposed schema list", "configuration source and revision"],
    access: ["read-only effective API configuration or explicit operator-supplied configuration evidence"],
    limitation: "An API schema setting alone proves neither a column grant nor readable rows.",
    falsifier: "The effective API schema list is known and the same column/principal read path is independently assessed.",
    nextStep: "Supply the API schema configuration with provenance and compare it to effective grants and RLS." },
  { id: "database.authorization", modules: ["M10"], capability: "Effective column authorization",
    metadata: ["schema USAGE", "table and column SELECT privileges", "role inheritance and attributes", "applicable RLS policies and FORCE/owner context"],
    access: ["read-only pg_roles, pg_auth_members, pg_policy and ACL metadata"],
    limitation: "On a connected run (a direct read-only database connection), direct column grants and row policies are read from catalog metadata, and views, callable functions and the caller checks inside row policies are read by the protection checks (database.protection-catalog). On a run with no database connection none of this is read. Roles the run does not enumerate, application and server connections, and whether a predicate isolates every row still need caller-specific review.",
    falsifier: "The exact column/principal path has complete effective grants and supported policy semantics, or a bounded authorized caller test resolves it.",
    nextStep: "Review the identified predicate or call boundary using synthetic allowed/denied callers; keep production values out of intake." },
  { id: "database.protection-catalog", modules: ["M10"], capability: "Protection checks read from the live catalog: views, callable functions, row policies, storage buckets",
    metadata: ["views and materialized views in the authorized schemas: security mode, owner, client-role SELECT and the classified columns they read", "functions callable as RPCs: SECURITY DEFINER flag, owner, client-role EXECUTE and the classified columns they reach", "row policies on classified tables: whether each compares the signed-in user's id or e-mail (or an app_metadata claim)", "storage buckets with their public flag, and the storage object policies"],
    access: ["a connected run: a direct, read-only database connection (the run reads these checks itself; the client supplies no file for them)", "a role that can read pg_catalog", `for the storage check, the same role with ${STORAGE_ROLE_GRANTS}: the check reads storage.buckets with row security off and PostgreSQL refuses a role row security applies to, and BYPASSRLS lifts row security on every table the role can read, so keep its SELECT to the catalog and storage.buckets; the protection checks run in a transaction the database confirms read-only, whatever the role's rights; without these grants the storage check reads not run (the read of storage.buckets failed or was refused) and the other three checks are unaffected`, "value sampling (--value-sampling) uses the same connection, so do not give this role to a run that also samples values: under BYPASSRLS the sampling would read rows past row policies; use a separate role for sampling"],
    limitation: "On a connected run each of the four checks reports its own result: examined with a count; not applicable where the catalog shows the layer is absent; partly read where some objects' text could not be fully read (those are counted); or not run where the read failed or was refused. A run with no database connection does not make these checks and the report does not certify views, functions, row-policy caller context or storage. Each result is a review question, not a conclusion: whether a comparison isolates every row is not judged.",
    falsifier: "On a connected run each check reads examined with a count of its objects, or not applicable from a measured absence (no view, no function, no policy on a classified table, no storage schema or bucket).",
    nextStep: `Run connected, on a direct connection, with one read-only role that can read the catalog and, for the storage check, has ${STORAGE_ROLE_GRANTS}, and rerun; do not combine that role with --value-sampling; review each flagged object with synthetic allowed and denied callers.`,
    checks: ["views", "functions", "policies", "storage"] },
  { id: "database.encryption-boundaries", modules: ["M10"], capability: "Encryption and masking boundaries",
    metadata: ["schema-qualified encryption/masking configuration", "source file and digest for the reviewed write/read boundary", "which principals hold key access to the reviewed boundary (no access for Harvey), without key material"],
    access: ["read-only encryption catalog/configuration", "authorized source checkout and attributable boundary-review records"],
    limitation: "Encryption metadata alone does not prove all writes are encrypted or that every exposed read path hides plaintext. Missing metadata proves neither absence nor adequacy.",
    falsifier: "A complete reviewed write/read boundary and its synthetic plaintext/ciphertext controls establish the stated protection for the exact column.",
    nextStep: "Review the named source/configuration boundary, key access and decrypting views/RPCs with synthetic data; on a connected run, backups and key management are read from the operator statement (database.protection-statement)." },
  { id: "database.protection-statement", modules: ["M10"], capability: "Backups and key management, from an operator statement",
    metadata: ["statement file (kind harvey-m10-protection-statement, schema version 1): who attests it, the date, and the deployment it covers", "a backups section and a keyManagement section, each with a status (in place, not in place or not requested), a statement and evidence references; never key material"],
    access: ["a connected run: the statement is read only on a run with a direct database connection, and a file given to a run with no connection is not read", "an operator-supplied statement file of at most 64 KiB, passed with --protection-statement or PII_PROTECTION_STATEMENT"],
    limitation: "Backups and key management are not in the database, so a connected run reads them only from the operator's statement and does not inspect the infrastructure or verify what it says. On a run with no database connection the statement is not opened and these checks are not made. On a connected run a stated control reads examined, and a control stated as not in place also produces a finding; a section marked not requested reads not requested; with no statement file the checks read not assessed in this run; a refused file, or a section it leaves out, reads not run.",
    falsifier: "On a connected run, a valid statement file with a section and evidence references for the control makes its check read examined, as stated.",
    nextStep: "Run connected, and have the infrastructure owner write the statement, attributed by name and date with evidence references (no key material), and pass it with --protection-statement or PII_PROTECTION_STATEMENT.",
    checks: ["backups", "keyManagement"] },
];

export function engagementRequirement(id: string): EngagementRequirement {
  const row = ENGAGEMENT_REQUIREMENTS.find((entry) => entry.id === id);
  if (!row) throw new Error(`Unknown engagement requirement: ${id}`);
  return row;
}

export function renderEngagementRequirements(): string {
  return `# Engagement capability prerequisites\n\nContract: ${ENGAGEMENT_REQUIREMENTS_VERSION}. Supply metadata and authorization status only; configure credentials locally. Do not submit secrets or production row values.\n\n`
    + ENGAGEMENT_REQUIREMENTS.map((r) => `## ${r.id}: ${r.capability}\n\nModules: ${r.modules.join(", ")}.\n\nMetadata: ${r.metadata.join("; ")}.\n\nAccess: ${r.access.join("; ")}.\n\nLimit: ${r.limitation}\n\nFalsifier: ${r.falsifier}\n\nNext step: ${r.nextStep}\n`).join("\n");
}

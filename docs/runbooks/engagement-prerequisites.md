# Engagement capability prerequisites

Contract: harvey-engagement-requirements/1. Supply metadata and authorization status only; configure credentials locally. Do not submit secrets or production row values.

## registry.public-metadata: Public package metadata

Modules: M1.

Metadata: registry origin; package name and resolved version; lockfile identity; request outcome and retrieval time.

Access: authorized registry metadata endpoint; respect rate limits.

Limit: Unavailable package metadata is an unresolved assessment, not a healthy package.

Falsifier: A bounded metadata request returns the exact locked package and version with usable provenance.

Next step: Confirm the intended registry and retry only the unresolved package metadata requests.

## registry.private-authorization: Private package metadata

Modules: M1.

Metadata: private registry origin and namespace; package scope; authorization availability; never its value.

Access: operator-configured read-only package metadata authorization.

Limit: A private, forbidden or missing package response does not establish package health or absence.

Falsifier: An authorized read returns metadata for the exact private package version.

Next step: Have the operator configure scoped read access locally; provide only non-secret authorization status to intake.

## database.client-binary: PostgreSQL client for the Supabase Advisor pass

Modules: M1.

Metadata: whether an executable `psql` is on the operator machine's PATH; the client version; never a connection string.

Access: a PostgreSQL client installed on the operator machine that runs `scan --supabase local`; it connects only to the local stack. It opens that connection read-only (as `supabase_read_only_user` by default, else `postgres`) and refuses to run when the database does not confirm `default_transaction_read_only=on`, for example through a pooler that drops startup parameters. The Supabase Advisor (Splinter) PostgreSQL client session confirms the same for itself, on the same server, database and role, before any Advisor query; when it does not, the deliverable carries SB-SPLINTER-FAIL-00 instead of Advisor findings. The scan's own database session and the Advisor (Splinter) PostgreSQL client session both read `PGSSLMODE` and `PGSSLROOTCERT`: each asks for the stricter of `PGSSLMODE` and the connection string's TLS, and a Unix-socket connection is left without TLS, as libpq leaves it. Under `require`, a root certificate file that exists (`PGSSLROOTCERT`, or `~/.postgresql/root.crt`) turns on a check of the server certificate chain against that file; under `verify-ca` or `verify-full` the same file is the one checked against, and the host name is checked only under `verify-full`. `PGSSLROOTCERT=system` means full verification whatever `PGSSLMODE` says; the scan's own session then checks against Node's built-in list of public certificate authorities, the nearest equivalent of the system store. Two differences from libpq remain. Under `verify-ca` or `verify-full` with no root file, libpq refuses, and the scan's own session checks against the public authorities instead. When the connection string itself asks for full verification (`sslmode=verify-full` or `ssl=true`), both sessions check against the public authorities and do not read `PGSSLROOTCERT`. A host written as a numeric IPv4 address in any form but four plain decimal numbers (`0127.0.0.1`, `127.1`, `0x7f.0.0.1`), or holding a space, a control character or a non-ASCII character, is refused before any connection, in the connection string or `PGHOST`, whatever TLS is asked for; write the address in dotted-decimal form, such as 127.0.0.1, and an international name in its xn-- form. A connection string that lists several hosts is refused where a certificate must be checked and at least one of the hosts is an IP address; name the one host, or list host names. A connection string that lists several hosts and holds more than one unencoded `@` before its path is refused as well; write each `@` in the password as %40. A server that resets, closes or stays silent before it answers the request for TLS is an ordinary connection error, not a TLS refusal. A root certificate file that is unreadable or holds no usable certificate, a refused host, or a server that does not complete the TLS the session must use stops the scan before any password is sent, and the deliverable carries SB-SESSION-TLS-00. To scan a local stack without TLS, set `PGSSLMODE` to `prefer` or unset it, unset `PGSSLROOTCERT`, and leave any `sslmode` that asks for TLS out of the connection string. Every other `PG*` variable on the operator machine is ignored by the Advisor session, which signs in where the scan's own session did; both sessions run every statement in one read-only transaction.

Limit: Without an executable `psql` the Supabase Advisor (Splinter) pass does not run; the scan prints a PREFLIGHT warning on stderr before starting and the deliverable carries SB-SPLINTER-FAIL-00, which discloses that the pass did not run and is not evidence that it found nothing.

Falsifier: `command -v psql` exits 0 on the operator machine.

Next step: Install a PostgreSQL client (or fix its permissions) on the operator machine and re-run the connected scan.

## database.schema-scope: Authorized product schema inventory

Modules: M10.

Metadata: explicit product schema allowlist; relation and column denominators; unqueried, inaccessible and missing-schema reasons.

Access: operator authorization for each selected schema; read-only pg_namespace, pg_class, pg_attribute and pg_type metadata.

Limit: Unselected or inaccessible schemas and their unknown denominators remain unassessed.

Falsifier: A complete catalog response accounts for every authorized schema, relation and column.

Next step: Confirm the product schema allowlist and grant catalog visibility, then rerun metadata-only classification.

## database.catalog: Protection catalog visibility

Modules: M10.

Metadata: catalog query outcomes; relation kinds; extension and security-label metadata.

Access: read-only visibility of catalog rows for the authorized schema allowlist.

Limit: Missing or unreadable metadata is unknown protection, not absent protection.

Falsifier: The required catalog queries complete for every selected object with a recorded denominator.

Next step: Provide catalog-only visibility or an attributable metadata export; do not provide production row values.

## database.api-configuration: API schema configuration

Modules: M10.

Metadata: actual API-exposed schema list; configuration source and revision.

Access: read-only effective API configuration or explicit operator-supplied configuration evidence.

Limit: An API schema setting alone proves neither a column grant nor readable rows.

Falsifier: The effective API schema list is known and the same column/principal read path is independently assessed.

Next step: Supply the API schema configuration with provenance and compare it to effective grants and RLS.

## database.authorization: Effective column authorization

Modules: M10.

Metadata: schema USAGE; table and column SELECT privileges; role inheritance and attributes; applicable RLS policies and FORCE/owner context.

Access: read-only pg_roles, pg_auth_members, pg_policy and ACL metadata.

Limit: On a connected run (a direct read-only database connection), direct column grants and row policies are read from catalog metadata, and views, callable functions and the caller checks inside row policies are read by the protection checks (database.protection-catalog). On a run with no database connection none of this is read. Roles the run does not enumerate, application and server connections, and whether a predicate isolates every row still need caller-specific review.

Falsifier: The exact column/principal path has complete effective grants and supported policy semantics, or a bounded authorized caller test resolves it.

Next step: Review the identified predicate or call boundary using synthetic allowed/denied callers; keep production values out of intake.

## database.protection-catalog: Protection checks read from the live catalog: views, callable functions, row policies, storage buckets

Modules: M10.

Metadata: views and materialized views in the authorized schemas: security mode, owner, client-role SELECT and the classified columns they read; functions callable as RPCs: SECURITY DEFINER flag, owner, client-role EXECUTE and the classified columns they reach; row policies on classified tables: whether each compares the signed-in user's id or e-mail (or an app_metadata claim); storage buckets with their public flag, and the storage object policies.

Access: a connected run: a direct, read-only database connection (the run reads these checks itself; the client supplies no file for them); a role that can read pg_catalog; for the storage check, the same role with BYPASSRLS, USAGE on schema storage and SELECT on storage.buckets (id, public), with no SELECT on application tables, and neither a superuser nor the table owner: the check reads storage.buckets with row security off and PostgreSQL refuses a role row security applies to, and BYPASSRLS lifts row security on every table the role can read, so keep its SELECT to the catalog and storage.buckets; the protection checks run in a transaction the database confirms read-only, whatever the role's rights; without these grants the storage check reads not run (the read of storage.buckets failed or was refused) and the other three checks are unaffected; value sampling (--value-sampling) uses the same connection, so do not give this role to a run that also samples values: under BYPASSRLS the sampling would read rows past row policies; use a separate role for sampling.

Limit: On a connected run each of the four checks reports its own result: examined with a count; not applicable where the catalog shows the layer is absent; partly read where some objects' text could not be fully read (those are counted); or not run where the read failed or was refused. A run with no database connection does not make these checks and the report does not certify views, functions, row-policy caller context or storage. Each result is a review question, not a conclusion: whether a comparison isolates every row is not judged.

Falsifier: On a connected run each check reads examined with a count of its objects, or not applicable from a measured absence (no view, no function, no policy on a classified table, no storage schema or bucket).

Next step: Run connected, on a direct connection, with one read-only role that can read the catalog and, for the storage check, has BYPASSRLS, USAGE on schema storage and SELECT on storage.buckets (id, public), with no SELECT on application tables, and neither a superuser nor the table owner, and rerun; do not combine that role with --value-sampling; review each flagged object with synthetic allowed and denied callers.

## database.encryption-boundaries: Encryption and masking boundaries

Modules: M10.

Metadata: schema-qualified encryption/masking configuration; source file and digest for the reviewed write/read boundary; which principals hold key access to the reviewed boundary (no access for Harvey), without key material.

Access: read-only encryption catalog/configuration; authorized source checkout and attributable boundary-review records.

Limit: Encryption metadata alone does not prove all writes are encrypted or that every exposed read path hides plaintext. Missing metadata proves neither absence nor adequacy.

Falsifier: A complete reviewed write/read boundary and its synthetic plaintext/ciphertext controls establish the stated protection for the exact column.

Next step: Review the named source/configuration boundary, key access and decrypting views/RPCs with synthetic data; on a connected run, backups and key management are read from the operator statement (database.protection-statement).

## database.protection-statement: Backups and key management, from an operator statement

Modules: M10.

Metadata: statement file (kind harvey-m10-protection-statement, schema version 1): who attests it, the date, and the deployment it covers; a backups section and a keyManagement section, each with a status (in place, not in place or not requested), a statement and evidence references; never key material.

Access: a connected run: the statement is read only on a run with a direct database connection, and a file given to a run with no connection is not read; an operator-supplied statement file of at most 64 KiB, passed with --protection-statement or PII_PROTECTION_STATEMENT.

Limit: Backups and key management are not in the database, so a connected run reads them only from the operator's statement and does not inspect the infrastructure or verify what it says. On a run with no database connection the statement is not opened and these checks are not made. On a connected run a stated control reads examined, and a control stated as not in place also produces a finding; a section marked not requested reads not requested; with no statement file the checks read not assessed in this run; a refused file, or a section it leaves out, reads not run.

Falsifier: On a connected run, a valid statement file with a section and evidence references for the control makes its check read examined, as stated.

Next step: Run connected, and have the infrastructure owner write the statement, attributed by name and date with evidence references (no key material), and pass it with --protection-statement or PII_PROTECTION_STATEMENT.

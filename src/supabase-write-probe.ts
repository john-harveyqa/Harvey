// Non-destructive write-attempt probe logic (Harvey #888), split out from page.tsx so it can be
// unit-tested offline against the exact PostgREST response shapes measured on a local stack.
//
// It lived in site/ until #1597 (2026-07-30) — not by design, but because site/ deployed alone and
// could not import from src/. Its only consumer is still the free RLS checker
// (site/app/supabase-security-checker/page.tsx), which now imports it from here across a boundary
// that no longer exists.
//
// SAFETY — why this never persists a row. The probe sends an INSERT that is GUARANTEED to fail
// validation: it omits every column, so any table with at least one NOT-NULL-without-default column
// (PostgREST lists these in `definitions[table].required`) raises 23502 (not-null violation) and the
// statement aborts — never a 2xx, never a stored row. MEASURED 2026-07-26 against
// postgres:16-alpine + postgrest:v14.12 (docs/design/postgrest-write-eval-order.md): Postgres
// evaluates the GRANT and the RLS `WITH CHECK` policy BEFORE the not-null constraint, so:
//   • permissive policy (WITH CHECK true) + grant  -> 400 / 23502  (the write WOULD have been allowed)
//   • restrictive policy denies the row            -> 401|403 / 42501 ("violates row-level security")
//   • no INSERT grant to the role                  -> 401|403 / 42501 ("permission denied for table")
// That ordering is the whole basis for distinguishing "would-be-permitted" from "denied" without
// ever writing. If the table has NO required column we CANNOT guarantee non-persistence, so the probe
// is skipped for that table (disclosed, never a silent gap) rather than risking a stored row.
//
// SAFETY — why there is no DELETE probe (GitLab #1070). The old record treated DELETE as inherently
// destructive (it has no payload to invalidate). That overstated it: a filter that matches no
// row (`DELETE /rest/v1/<table>?id=eq.<absent id>`) deletes nothing by construction. DELETE is still
// not sent, for three narrower reasons, MEASURED 2026-11-04 by the disposable harness
// tools/postgrest-delete-probe.mjs (postgres:16-alpine = PostgreSQL 16.15 + postgrest v14.12, both
// pinned by digest, all on 127.0.0.1; receipts in docs/design/postgrest-delete-probe-runs/):
//   • grant only, no policy verdict. No DELETE grant -> 401 / 42501 ("permission denied for table"),
//     a real but grant-level signal. With the grant, a zero-match DELETE on a permissive table
//     (USING true) and a DELETE NAMING AN EXISTING ROW that RLS `USING (false)` hides return the
//     identical 200 `[]` (204 empty under return=minimal): RLS filters the row out silently, so an
//     empty success says nothing about whether a policy would have allowed the delete.
//   • "matches nothing" is not "changes nothing". A zero-match DELETE on a table with an
//     AFTER DELETE ... FOR EACH STATEMENT trigger left the table's rows unchanged and wrote one
//     audit row, behind the same 200 `[]`. A client schema can attach that (or a rule, a view
//     rewrite, a NOTIFY) to any table, and the public OpenAPI description shows none of it. The
//     harness's absent id is fixture-known; a sentinel guaranteed to match no row for every shape
//     the tool meets (no primary key, composite or nullable keys, non-uuid types, a row created
//     concurrently) is condition (1) of the falsifier below, and no candidate has met it.
//   • no rollback net. A valid DELETE sent with `Prefer: tx=rollback` under default config returned
//     200 with the row and the row was gone (3 -> 2). It rolls back only on a server started with
//     db-tx-end=commit-allow-override (harness --control rollback-override: row kept). The Supabase
//     CLI 2.102.0 stack sets neither PGRST_DB_TX_END nor a pgrst.db_tx_end role setting (MEASURED
//     2026-11-04 on a local stack); that hosted projects match is ASSUMED.
// So the browser checker sends no DELETE (and no UPDATE); delete authorization is tested by the full
// M2 pentest on an isolated copy of the stack. A grant-only signal does not justify a request whose
// side effects on a stranger's production schema are unknowable from the public surface.
// The frozen falsifier (GitLab #1070): reopen only for a mechanism that (1) derives a predicate
// matching no row for every advertised table/view shape, (2) prevents every database side effect
// (row and statement triggers, rules, updatable views, notifications, audit writes) without a server
// option ordinary Supabase projects lack, (3) yields a response that distinguishes the
// authorization fact being reported, and (4) has its safety control exercised through the exact
// public PostgREST request and fails when the rollback or the false predicate is removed. A random
// uuid, a preflight SELECT, `Prefer: tx=rollback` under default configuration, an empty result, or a
// table-specific convention meets none of them.
// REASON: the free checker sends no DELETE because RLS USING hides denied rows behind the same empty success a zero-match delete returns (L1), and a zero-row DELETE still fires statement triggers (L2) with no default rollback to undo it (L3); the reason is gone only when L1 is false AND (L2 OR L3 is false), and L1 alone still holds it
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-04 (node tools/postgrest-delete-probe.mjs exits 1 with L1, L2 and L3 all observed; with --control no-statement-trigger --control restrictive-arm-permits it exits 0; with Docker unreachable it exits 127)
// FALSIFIER: node tools/postgrest-delete-probe.mjs
// FALSIFIER-TIER: m2-stack
// TOUCHES: site/app/supabase-security-checker/page.tsx, docs/design/postgrest-write-eval-order.md

type WriteVerdict =
  | "writable" // RLS/grant let the row through; only the deliberately-omitted column stopped it
  | "denied" // grant or RLS WITH CHECK rejected the row (the good outcome)
  | "persisted" // a 2xx came back — MUST NOT happen with an all-columns-omitted body; a default/trigger backfilled the column
  | "inconclusive"; // any other shape — cannot be read as either safe or unsafe

// A column that PostgREST reports as required (NOT NULL, no default). Omitting it guarantees the
// INSERT fails the not-null constraint. Generated/defaulted/nullable columns are absent from
// `required`, so a table whose `required` is empty has no such guarantee — the caller must skip it.
export function requiredColumns(def: unknown): string[] {
  if (!def || typeof def !== "object") return [];
  const req = (def as { required?: unknown }).required;
  return Array.isArray(req) ? req.filter((c): c is string => typeof c === "string") : [];
}

// Whether a non-destructive INSERT probe can be constructed for this table. Only true when omitting
// all columns is guaranteed to violate a not-null constraint.
export function canProbeWrite(def: unknown): boolean {
  return requiredColumns(def).length > 0;
}

// Classify a write-attempt response. The body is always an all-columns-omitted INSERT, so a 2xx is
// never expected; it is surfaced as `persisted` (a loud edge case), never treated as a pass.
export function classifyWriteResponse(status: number, pgCode: string | null): WriteVerdict {
  if (status >= 200 && status < 300) return "persisted";
  if (status === 400 && pgCode === "23502") return "writable"; // not-null fired => grant+RLS already passed
  if (status === 401 || status === 403) return "denied"; // 42501: grant or RLS WITH CHECK rejected the row
  return "inconclusive";
}

// PostgREST returns its DB error code in the JSON body's `code`. Pull it out defensively.
export function pgCodeOf(body: unknown): string | null {
  if (body && typeof body === "object") {
    const c = (body as { code?: unknown }).code;
    if (typeof c === "string") return c;
  }
  return null;
}

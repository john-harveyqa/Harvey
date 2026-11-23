// OWASP Multi-Tenant Application Security Cheat Sheet as an INDEPENDENT coverage corpus (#1190).
//
// PINNED SOURCE: cheatsheets/Multi_Tenant_Security_Cheat_Sheet.md at OWASP/CheatSheetSeries commit
// 46f8d0456686f4d1ef523c7cc65be58bd221ffed (the sheet is live; re-pin deliberately, never track HEAD).
//
// WHY THIS CORPUS EXISTS. Every other answer key in this directory traces to briefs/anti-patterns.md
// — a catalog we wrote, and then wrote detectors for. That measures internal consistency, not
// coverage: we cannot fail a check we authored to match what we already catch. This sheet is a
// third-party checklist we did not write and cannot quietly edit to match our detectors, which makes
// a miss here evidence rather than an oversight. Operator ruling 2026-07-26: the purpose is FINDING
// REAL GAPS to improve the product, NOT producing a coverage percentage.
//
// It also carries a forcing function. We filed OWASP/CheatSheetSeries#2309 proposing three additions
// to this sheet. #1190 asked that all three be checked and the answer stated plainly either way, so:
//
//   #2309 item 1 — FORCE ROW LEVEL SECURITY does not stop a BYPASSRLS/superuser connection.
//     DETECTED. P-OWASP-MT-BYPASSRLS below, at high tier. It was NOT detected before this corpus;
//     checkMigrationRlsBypass was written for it.
//   #2309 item 2 — a session-scoped tenant GUC can leak across a transaction-mode connection pool.
//     DETECTED. P-OWASP-MT-GUC-SESSION below, at review tier (the syntax is visible; whether the pool
//     is actually in transaction mode is not). Also NOT detected before this corpus; #1195 built it.
//   #2309 item 3 — the sheet gives no guidance on VERIFYING isolation.
//     NOT A DETECTION CLAIM, and it would be dishonest to score it as one. It is an argument about
//     what the sheet omits, not a defect a scanner can find in a target's source: there is no code
//     shape that means "this team never tested their isolation". Harvey's answer to item 3 is a
//     PRODUCT, not a rule — the M2 dynamic tier stands up two tenants and probes cross-tenant reads
//     for real, which is precisely the verification the sheet does not describe. Recorded here as
//     out-of-universe for the same reason as the eleven operational items below, and stated rather
//     than left as a silent two-of-three.
//
// So a regression in our own detection of what we publicly told OWASP mattered fails this gate for
// items 1 and 2, and item 3 is not gate-able by construction.
//
// TRANSLATION CAVEAT (per #1190). The sheet's examples are Python/SQLAlchemy; M1's rules are JS/TS
// only (that is what M1-LANG-00 exists for). Every recommendation below was translated to its JS/TS
// or Postgres-DDL equivalent, and each `note` records the translation so a later reader can dispute
// it. A recommendation that cannot be faithfully translated is recorded as out-of-universe in the
// census at the bottom of this header, NOT silently dropped.
//
// HOW THE BUCKETS WERE ASSIGNED — MEASURED, NOT INSPECTED (2026-07-26,
// `tools/harvey-tsx src/cli/quick-scan.ts --dir targets/calibration --findings-out …`, 467 findings):
// every fixture below was planted first and the scanner run second, so the tiers here record what
// Harvey actually did, not what it ought to do.
//
//   expectedTier "high"/"review" — measured CAUGHT.
//   expectedTier "none"          — measured NOT caught. Per types.ts this scores an INTENDED GAP
//                                  rather than a recall miss, AND FAILS THE GATE if any rule ever
//                                  fires on the class, forcing a re-tier. Used here for genuine
//                                  gaps, each naming its tracking issue — read "none" as "measured
//                                  gap, recorded so it cannot silently become a claimed catch",
//                                  not as "by design".
//
// THREE DETECTORS HAVE BEEN BUILT FROM THIS CORPUS. Two in src/scan/supabase-static.ts
// (checkMigrationRlsBypass): SB-RLS-BYPASSRLS-* and SB-RLS-NOFORCE-ROLLUP — before them, Harvey
// caught a table with NO row security and nothing about a table whose correct-looking policies are
// void for a privileged role. The third is src/scan/client-supplied-tenant.ts (#1194), which closed
// P-OWASP-MT-CLIENT-TENANT: a tenant predicate that is present and correct-looking but populated
// from the request. All three share a shape — Harvey checked whether a control EXISTED and not
// whether it was VOID — which is the kind of blind spot an answer key we wrote could not surface.
//
// OUT-OF-UNIVERSE recommendations (code-invisible; recorded, not dropped). These are deployment,
// process or operational controls with no static source signal, so they are not CorpusEntry rows at
// all rather than being scored as gaps: separate-database / separate-schema isolation strategy
// choice; per-tenant encryption keys; encrypt-files-at-rest; secure tenant provisioning; complete
// data deletion on offboarding (Harvey probes this DYNAMICALLY instead — M2 data-residue, #954);
// provisioning/deprovisioning audit trail; tenant data-export portability; monitor and alert on
// cross-tenant access attempts; alerts on isolation violations; per-tenant retention compliance;
// separate API keys per tenant. Eleven items. They are the sheet's operational half and belong in an
// engagement's interview, not in a scanner's answer key.

import type { CorpusEntry } from "./types.js";

export const owaspMultiTenantEntries: CorpusEntry[] = [
  // ---------------------------------------------------------------------------------------------
  // CAUGHT — sheet section 2 (Database Isolation Strategies)
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-MT-NO-RLS",
    kind: "positive",
    cls: "Tenant table created with no row-level security at all",
    location: "20260726000002_owasp_mt_isolation.sql",
    match: ["mt_invoices"],
    expectedTier: "high",
    expectedSeverity: "Critical",
    note: "Sheet section 2's first instruction ('Enable RLS on tenant tables'). public.mt_invoices carries a tenant_id and never gets `enable row level security`, so PostgREST exposes every tenant's rows to the anon key. Caught by the pre-existing checkMigrationRlsStatic at high tier — the one part of the sheet's row-level recipe Harvey already enforced. Critical is ground truth from the data exposure, not from what the code emits.",
  },
  {
    id: "P-OWASP-MT-BYPASSRLS",
    kind: "positive",
    cls: "Application role granted BYPASSRLS, voiding every policy in the schema",
    location: "20260726000002_owasp_mt_isolation.sql",
    match: ["BYPASSRLS", "bypassrls"],
    expectedTier: "high",
    expectedSeverity: "Critical",
    note: "The gap we proposed adding to the sheet upstream (OWASP/CheatSheetSeries#2309 item 1): the sheet documents `FORCE ROW LEVEL SECURITY` but not the bypass FORCE does not close. Postgres docs: 'Superusers and roles with the BYPASSRLS attribute always bypass the row security system when accessing a table.' `create role mt_app_worker login bypassrls` makes every policy in this migration decorative for that role. NOT CAUGHT before this corpus; checkMigrationRlsBypass was written for it and measured 1 hit with 0 false fires across the whole calibration corpus. A Supabase service-role key is this role, which is why it is Critical rather than a hardening note.",
  },
  {
    id: "P-OWASP-MT-NOFORCE",
    kind: "positive",
    cls: "RLS enabled with a correct tenant policy but never FORCEd, so the owning role bypasses it",
    location: "20260724000001_rls_drop_policy_broken.sql",
    match: ["force row level security", "NOFORCE"],
    expectedTier: "review",
    note: "Sheet section 2 flags this explicitly ('Force RLS for table owners too (important!)') and its own example gets it right. Harvey did not check it. Now SB-RLS-NOFORCE-ROLLUP — deliberately ONE rolled-up review-tier Low, not one High per table: written per-table at high tier it fired on 21 of this corpus's tables, and on stock hosted Supabase the public-schema owner is `postgres` while PostgREST serves requests as anon/authenticated, so the owner-bypass is not on the request path. Review tier because whether an owner-role connection reaches runtime is a deployment fact migration SQL cannot answer. Location is the rollup's anchor (first unforced table), not a per-table site.",
  },

  // ---------------------------------------------------------------------------------------------
  // MEASURED GAPS — planted, scanned, nothing fired. Each names its tracking issue.
  // ---------------------------------------------------------------------------------------------
  {
    id: "P-OWASP-MT-CLIENT-TENANT",
    kind: "positive",
    cls: "Tenant discriminator taken from the request body/query and used as the query scope",
    location: "src/owasp-mt/client-supplied-tenant.ts",
    match: ["scopes on `tenantId`"],
    expectedTier: "high",
    expectedSeverity: "High",
    note: "The sheet's single most important rule ('Never trust client-supplied tenant IDs' / 'Bind tenant context to authenticated user sessions', section 1) and arguably Harvey's core differentiator. WAS a measured gap (MEASURED 2026-07-26: zero findings) — the root cause was a SHAPE ASSUMPTION in the existing tenant-scope detectors (prisma-tenant-scope.ts #760, drizzle-tenant-scope.ts #901): they look for a query with NO tenant predicate, and here the predicate is PRESENT and correct-looking (`where: { tenantId: body.tenantId }`) while its VALUE is attacker-controlled, so both read it as properly scoped. CLOSED by #1194's client-supplied-tenant.ts, which asks where the predicate's value came from rather than whether it exists — both call sites in the fixture (a `req.json()` body and a `searchParams.get()` query param) now fire at high tier. High tier, unlike its two review-tier siblings, because the AST proves a PRESENCE (the request value reaches the predicate) rather than an ABSENCE that unseen middleware might fill in. Paired with N-OWASP-MT-SESSION-TENANT, which must stay silent. MATCH NARROWED 2026-07-27 (closed-issue audit): it was `[\"tenant\"]`, which SELF-MATCHED — a finding's id derives from its file path and the fixture is named client-supplied-`tenant`.ts, so any finding on this file satisfied the entry. Measured with scoreEntry: an unrelated XSS finding on this file scored `caught at high`, and the SUPABASE-idiom row alone scored a fully green `caught at high [severity High ✓]` — i.e. the Prisma/Drizzle detection this row exists to score could go silent with the gate green, the #1062 masking shape the sibling row's note claimed was avoided. The phrase now comes from the evidence sentence's sink-column vocabulary (`tenantId`, camelCase) which the Supabase row's `tenant_id` does not contain and the file path does not contain either.",
  },
  {
    id: "P-OWASP-MT-CLIENT-TENANT-SUPABASE",
    kind: "positive",
    cls: "Supabase/PostgREST .eq() tenant predicate populated from the request",
    location: "src/owasp-mt/client-supplied-tenant.ts",
    match: [".eq(\"tenant_id\""],
    expectedTier: "high",
    expectedSeverity: "High",
    note: "The #1194 remainder (#1210): the same defect as P-OWASP-MT-CLIENT-TENANT, through the PostgREST builder idiom `.eq(\"tenant_id\", body.tenant_id)` rather than a Prisma/Drizzle object key — a string-literal-first-argument sink the original detector did not cover. WAS a measured gap. CLOSED by extending client-supplied-tenant.ts with a supabaseHits matcher (also covers .in()/.match()/.filter()). match is scoped to the exact sink phrase (only present in THIS finding's evidence, not the Prisma-sourced ones sharing the file) so the two do not mask each other. Paired with the Supabase case added to N-OWASP-MT-SESSION-TENANT, which must stay silent.",
  },
  {
    id: "P-OWASP-MT-GUC-SESSION",
    kind: "positive",
    cls: "Tenant GUC set with SET rather than SET LOCAL, so it outlives its transaction under pooling",
    location: "src/owasp-mt/tenant-guc-session-scoped.ts",
    match: ["current_tenant"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "Our OWASP/CheatSheetSeries#2309 item 2. The sheet's own policy reads current_setting('app.current_tenant') and never mentions SET LOCAL or transaction-mode pooling. `SET app.current_tenant = …` on a pooled connection persists after release, so a later request is evaluated against the PREVIOUS tenant's id — a cross-tenant read in which policy, schema and application code all still look correct. WAS a measured gap (MEASURED 2026-07-26: zero findings). CLOSED by #1195's tenant-guc-scope.ts — a line-scoped grep for a query call whose SET/set_config text names a tenant/org GUC with no LOCAL / no third `true` argument. Review tier: it cannot see whether the pool is actually in transaction mode, only that the syntax is the risky one. Tracked in #1195. THE SECOND DEFECT ON THE SAME LINE, and the masking question #1195 asked but nobody recorded the answer to: `SET app.current_tenant = '${tenantId}'` also string-interpolates its argument into SQL, so does an injection rule fire here and stand in for the isolation defect? MEASURED 2026-07-27 (raw mechanical scan over targets/calibration, `quick-scan --dir targets/calibration --findings-out`): EXACTLY ONE finding lands on this file, TENANT-guc-set-not-local at line 13, and NO injection rule fires. So there is no masking — this row is satisfied by the defect it is testing. The reason the injection rules are silent is correct behaviour, not a second gap: they are taint-mode with REQUEST sources (req.query/body/params/cookies/headers, searchParams, await req.json()), and `tenantId` here is an ordinary function parameter with no request source in the file, so no taint path exists to report. An engagement where the same interpolation is fed straight from a request WOULD be reachable by them.",
  },
  {
    id: "P-OWASP-MT-CACHE-KEY",
    kind: "positive",
    cls: "Cache key derived from the resource id with no tenant discriminator",
    location: "src/owasp-mt/cache-key-no-tenant.ts",
    match: ["cache-tenant-scope"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet section 4 ('Prefix all cache keys with tenant identifier'). The first tenant to populate `dashboard:${boardId}` serves its rows to every other tenant requesting the same id. WAS a measured gap (MEASURED 2026-07-26: zero findings). CLOSED by #1196's cache-tenant-scope.ts, narrowed two ways to hold the FP risk down: only a function that ALREADY has a tenant/org-like parameter in scope is considered (a cache with no tenant context at all may be intentionally global), and only a .get/.set read-through PAIR sharing the identical key counts, not a bare write. Confirmed by running the scanner over the fixture (not by inspection) — the negative below is the pair's other half.",
  },
  {
    id: "P-OWASP-MT-RATE-LIMIT",
    kind: "positive",
    cls: "Rate limiter backed by a module-level Map, so it is per-instance and not per-tenant",
    location: "src/owasp-mt/rate-limit-not-per-tenant.ts",
    match: ["resets on cold start"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet section 5 ('per-tenant rate limiting and quotas') and the sheet's 'Noisy Neighbor' risk. This is ALSO briefs/anti-patterns.md D-091 item 19. WAS a measured gap (MEASURED 2026-07-26: zero findings) — but NOT because no detector existed: AUTH-inmemory-rate-limit (#1046, leftover-auth.ts) already covers exactly this class, and was silent here for an unrelated reason — its PROCESS_LOCAL_STORE regex required `new Map(` with no generic type argument, and the fixture's idiomatic `new Map<string, number>()` did not match. #1197 fixed the regex (`(?:<[^>]*>)?` after the class name); the D-091-coverage audit this issue also asked for is recorded separately (see docs note below). Confirmed by running the scanner over the fixture.",
  },
  {
    id: "P-OWASP-MT-STORAGE-PATH",
    kind: "positive",
    cls: "Storage object path is the caller-supplied filename, with no tenant prefix or ownership check",
    location: "src/owasp-mt/storage-path-no-tenant.ts",
    match: ["without a tenant prefix"],
    expectedTier: "review",
    expectedSeverity: "High",
    note: "Sheet section 6 ('tenant-prefixed paths', 'validate tenant ownership before serving files'). One tenant overwrites and reads another's objects in a shared bucket. WAS a measured gap (MEASURED 2026-07-26: zero findings FOR THIS CLASS — AUTH-upload-no-limit DID fire on this file at High, but for an unrelated defect, no size/MIME limit). CLOSED by #1198's storage-tenant-scope.ts, own taxonomy 'Storage object path without a tenant prefix (cross-tenant object read/overwrite)' — `match` is scoped to that exact phrase so this entry cannot be satisfied by AUTH-upload-no-limit's finding on the same file, which is the #1062 masking shape this corpus already warns about. Confirmed by running the scanner over the fixture.",
  },
  {
    id: "P-OWASP-MT-LOG-TENANT",
    kind: "positive",
    cls: "Audit log records actor and action but no tenant context",
    location: "src/owasp-mt/audit-log-no-tenant.ts",
    match: ["Audit log entry without a tenant discriminator"],
    expectedTier: "review",
    expectedSeverity: "Medium",
    note: "Sheet section 8 ('Include tenant context in all log entries'). WAS the corpus's last measured gap and the weakest candidate of the set — CLOSED by #1242's audit-log-tenant.ts. The doubt on file was that 'this log line omits a field' needs to know which fields matter for the app; the shippable narrowing turned out to be requiring the entry to be AUDIT-SHAPED (logger-like sink, an actor-id parameter that the entry names, a mutation verb, and no tenant token) rather than requiring a tenant already in scope the way #1196 could. `match` is the exact taxonomy phrase so this entry cannot be satisfied by another rule firing on the same file — the #1062 masking shape. Confirmed by running the scanner over the fixture.",
  },

  // ---------------------------------------------------------------------------------------------
  // NEGATIVES — the correct forms. Must stay silent, or the detectors above are blinding.
  // ---------------------------------------------------------------------------------------------
  {
    id: "N-OWASP-MT-FORCED",
    kind: "negative",
    cls: "RLS enabled, policy present, and FORCEd — the sheet's complete recipe",
    location: "20260726000002_owasp_mt_isolation.sql",
    match: ["mt_contracts"],
    note: "public.mt_contracts does all three: enable, tenant policy, force. Confirmed silent 2026-07-26 — it is absent from SB-RLS-NOFORCE-ROLLUP's table list while mt_ledger (same file, no force) is present, so the rollup is discriminating on the force statement and not merely counting tenant tables.",
  },
  {
    id: "N-OWASP-MT-SESSION-TENANT",
    kind: "negative",
    cls: "Tenant discriminator derived from the verified session, and the caller-supplied form guarded against it",
    location: "src/owasp-mt/session-derived-tenant.ts",
    knownFalseAlarm: {
      taxonomy: "Object-level authorization gap: tenant predicate populated from the request",
      location: "src/owasp-mt/session-derived-tenant.ts:21",
      ruling: "the operator ruling of 2026-11-19 (GitLab #2002, Option A)",
      clearedBy: "an identity-source issue that covers this fixture's session library (GitLab #2021 to #2028)",
    },
    note: "The correct form of P-OWASP-MT-CLIENT-TENANT, and the negative #1194's detector had to clear to ship. Four shapes: (1) `where: { tenantId: session.user.tenantId }` — never touches the request; (2) a caller-supplied tenantId COMPARED against the session's before the query, which is the sheet's own remedy for an account switcher; (3) `where: { id: body.id, tenantId: … }` — a primary key from the request is the ordinary IDOR class that prisma-tenant-scope.ts and bola-owner.ts already own, and this detector must not double-report it; (4) added by #1210, the Supabase `.eq(\"tenant_id\", session.user.tenantId)` builder form. Without (1)/(2)/(4) a rule for this class would flag every tenant-scoped query in every multi-tenant codebase, which is the failure mode that makes such a rule unshippable. GitLab #1983 / #2002 (2026-11-19): shape (2) is now REPORTED at line 21 and recorded as a known false alarm, not a defect. The detector used to clear it by matching words such as `session` in the printed source of the comparison, which a comment or an unrelated property name also satisfied; the operator ruled (Option A) that the word match goes and no replacement is built until an identity source for the login library exists, accepting this one false alarm and a clean-code score one lower on this target. Shapes (1), (3) and (4) still stay silent, and any other free-count finding here still fails the gate.",
  },
  {
    id: "N-OWASP-MT-CACHE-SCOPED",
    kind: "negative",
    cls: "Cache key carrying the tenant discriminator",
    location: "src/owasp-mt/cache-key-tenant-scoped.ts",
    note: "`t:${tenantId}:dashboard:${boardId}` — the correct form from sheet section 4. Confirmed silent by #1196's cache-tenant-scope.ts: the key mentions the in-scope tenantId parameter, so the read-through pair clears.",
  },
  {
    id: "N-OWASP-MT-GUC-LOCAL",
    kind: "negative",
    cls: "Tenant GUC set with SET LOCAL, scoped correctly to the current transaction",
    location: "src/owasp-mt/tenant-guc-session-scoped.ts",
    match: ["withTenantLocal"],
    note: "withTenantLocal's `SET LOCAL app.current_tenant = …`, the negative #1195's tenant-guc-scope.ts had to clear to ship. Confirmed silent: the SET_NOT_LOCAL regex's negative lookahead excludes LOCAL explicitly. match scoped to this function's name so the entry isn't spuriously satisfied by the sibling positive's finding sharing this file.",
  },
  {
    id: "N-OWASP-MT-GUC-SET-CONFIG-TRUE",
    kind: "negative",
    cls: "Tenant GUC set via set_config with is_local=true, scoped correctly to the current transaction",
    location: "src/owasp-mt/tenant-guc-session-scoped.ts",
    match: ["withTenantSetConfig"],
    note: "withTenantSetConfig's `set_config('app.current_tenant', $1, true)`, the function-form negative. Confirmed silent: SET_CONFIG_UNSAFE only matches a literal `false` third argument.",
  },
  {
    id: "N-OWASP-MT-STORAGE-PATH-SCOPED",
    kind: "negative",
    cls: "Storage object path prefixed with the tenant id off the verified session",
    location: "src/owasp-mt/storage-path-no-tenant.ts",
    match: ["uploadAttachmentScoped"],
    note: "uploadAttachmentScoped's `${session.user.tenantId}/${filename}` path, the negative #1198's storage-tenant-scope.ts had to clear to ship. Confirmed silent: the path resolves (through the local `path` binding) to the access chain `session.user.tenantId`, whose names carry `session`/`tenantId` and which is not request data, which clears the finding. Since GitLab #2009 only names are read, never source text, so a comment or a request key spelled `org` no longer clears a path.",
  },
  {
    id: "N-OWASP-MT-STORAGE-PATH-DB-DERIVED",
    kind: "negative",
    cls: "Storage object key read from a DB row the caller had to be entitled to fetch",
    location: "src/owasp-mt/storage-path-db-derived.ts",
    note: "#1198/#1344: `storage.from(\"exports\").download(job.storage_path)` where `job` came from `supabase.from(\"export_jobs\").select(...).eq(\"id\", jobId).single()` — the request supplies only a row id and never names a path. MEASURED 2026-07-27: fired High before #1344, because storage-tenant-scope judged the path by NAME and a DB-derived path never contains \"tenant\"/\"session\"/\"org\". Two detectors disagreed about one route: harvey-path-traversal was deliberately taught to stay silent on exactly this shape (#1220, N-STORAGE-DB-PATH) while this one reported it. Cleared by tracing the path expression's ROOT BINDING to a `.from(...).select(...)`/`.single()` chain in the same function — the same reasoning #1220 encoded as its `$Q.eq(...)` sanitizer, expressed for an AST detector: the entitlement lives in the query that produced the row, not in the path string. The scope control is P-OWASP-MT-STORAGE-PATH on storage-path-no-tenant.ts, whose key IS the caller-supplied filename and must keep firing.",
  },
  {
    id: "N-OWASP-MT-LOG-TENANT-PRESENT",
    kind: "negative",
    cls: "Audit entries carrying tenant context, plus the two lookalikes an audit-log rule must not fire on",
    location: "src/owasp-mt/audit-log-with-tenant.ts",
    note: "Three shapes, all silent, and #1242's detector does not ship without them: (1) the same deletion record logged with `{ tenantId, userId, action }` — the sheet's own remedy; (2) a diagnostic breadcrumb naming an actor but no state change, which is where an unnarrowed rule would fire on every log line in every codebase; (3) a state change with no actor, a weaker signal deliberately left alone. Confirmed silent by running the scanner over the fixture.",
  },
];

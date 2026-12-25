// #975: CWE (and OWASP Top-10-2021) enrichment for AST-detector findings, keyed on the detector's
// stable `taxonomy` string. The harvey-* semgrep rules carry their own `metadata.cwe` (flowed to
// the finding in src/scan/semgrep.ts); the TS/AST detectors do not, so this registry is where each
// AST detector DECLARES its CWE — centralized by taxonomy rather than scattered across ~15 detector
// files. It is a fixed lookup, not a report-time inference.
//
// #1661 made `metadata.cwe` genuinely multi-valued for a semgrep rule whose pattern determines
// several weaknesses at once. THIS registry stays single-valued per taxonomy ON PURPOSE, and that
// is a decision rather than an oversight: a semgrep rule's CWEs are determined by the PATTERN that
// matched, so one pattern can prove three; a taxonomy string is the detector's own name for one
// weakness, and giving it a second CWE would be a claim about findings the registry never saw. The
// enrichment path below already writes `f.cwe = c.cwe` as a LIST, so a taxonomy that one day
// genuinely determines two needs a longer array here and nothing else.
//
// The product principle it serves is the same as the coverage guard: a CWE-indexed consumer (GitHub
// code scanning, an ASPM platform, a CWE-scored benchmark) must not silently under-credit a real
// detection because it lacks a CWE tag. So EVERY taxonomy a detector emits is accounted for here —
// a security taxonomy gets its CWE, and a non-security one (a quality/perf/coverage signal) is
// recorded as no-clean-CWE WITH A REASON. `cwe-map.test.ts` parses the detector source, resolves
// every `taxonomy` property — literal, constant, conditional or template (#1362) — and fails loud
// on any left unclassified or unresolved without a registered decision, so a new detector
// cannot quietly ship without a CWE decision.

import type { Finding } from "./findings.js";
import { SUPABASE_ADVISOR_ID_PREFIX, supabaseAdvisorCweDecision } from "./scan/supabase-advisor-cwe.js";

const CWE: Record<string, string> = {
  "22": "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
  "78": "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
  "200": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
  "203": "CWE-203: Observable Discrepancy",
  "248": "CWE-248: Uncaught Exception",
  "294": "CWE-294: Authentication Bypass by Capture-replay",
  "347": "CWE-347: Improper Verification of Cryptographic Signature",
  "384": "CWE-384: Session Fixation",
  "459": "CWE-459: Incomplete Cleanup",
  "522": "CWE-522: Insufficiently Protected Credentials",
  "285": "CWE-285: Improper Authorization",
  "288": "CWE-288: Authentication Bypass Using an Alternate Path or Channel",
  "306": "CWE-306: Missing Authentication for Critical Function",
  "352": "CWE-352: Cross-Site Request Forgery (CSRF)",
  "524": "CWE-524: Use of Cache Containing Sensitive Information",
  "799": "CWE-799: Improper Control of Interaction Frequency",
  "915": "CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes",
  "250": "CWE-250: Execution with Unnecessary Privileges",
  "269": "CWE-269: Improper Privilege Management",
  "287": "CWE-287: Improper Authentication",
  "307": "CWE-307: Improper Restriction of Excessive Authentication Attempts",
  "345": "CWE-345: Insufficient Verification of Data Authenticity",
  "362": "CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
  "367": "CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition",
  "434": "CWE-434: Unrestricted Upload of File with Dangerous Type",
  "494": "CWE-494: Download of Code Without Integrity Check",
  "521": "CWE-521: Weak Password Requirements",
  "532": "CWE-532: Insertion of Sensitive Information into Log File",
  "538": "CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory",
  "601": "CWE-601: URL Redirection to Untrusted Site ('Open Redirect')",
  "602": "CWE-602: Client-Side Enforcement of Server-Side Security",
  "613": "CWE-613: Insufficient Session Expiration",
  "639": "CWE-639: Authorization Bypass Through User-Controlled Key",
  "640": "CWE-640: Weak Password Recovery Mechanism for Forgotten Password",
  "668": "CWE-668: Exposure of Resource to Wrong Sphere",
  "693": "CWE-693: Protection Mechanism Failure",
  "732": "CWE-732: Incorrect Permission Assignment for Critical Resource",
  "754": "CWE-754: Improper Check for Unusual or Exceptional Conditions",
  "770": "CWE-770: Allocation of Resources Without Limits or Throttling",
  "778": "CWE-778: Insufficient Logging",
  "798": "CWE-798: Use of Hard-coded Credentials",
  "807": "CWE-807: Reliance on Untrusted Inputs in a Security Decision",
  "837": "CWE-837: Improper Enforcement of a Single, Unique Action",
  "841": "CWE-841: Improper Enforcement of Behavioral Workflow",
  "829": "CWE-829: Inclusion of Functionality from Untrusted Control Sphere",
  "862": "CWE-862: Missing Authorization",
  "89": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
  "79": "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
  "918": "CWE-918: Server-Side Request Forgery (SSRF)",
  "1220": "CWE-1220: Insufficient Granularity of Access Control",
};

const OWASP: Record<string, string> = {
  A01: "A01:2021 - Broken Access Control",
  A02: "A02:2021 - Cryptographic Failures",
  A03: "A03:2021 - Injection",
  A04: "A04:2021 - Insecure Design",
  A07: "A07:2021 - Identification and Authentication Failures",
  A08: "A08:2021 - Software and Data Integrity Failures",
  A09: "A09:2021 - Security Logging and Monitoring Failures",
  A10: "A10:2021 - Server-Side Request Forgery (SSRF)",
};

// taxonomy string → [CWE short id, OWASP short id | null]. `null` = the CWE is not placed under any
// Top-10-2021 category by OWASP's official mapping (owasp is omitted, never forced to a wrong bucket).
const SECURITY: Record<string, [string, string | null]> = {
  "M1 — Swallowed exception at auth/security boundary": ["754", "A04"],
  "M1 — Swallowed exception at billing/payment boundary": ["754", "A04"],
  "M1 — Swallowed exception at request boundary": ["754", "A04"],
  // Object-level / tenant authorization (BOLA) — user-controlled key bypasses the ownership check.
  "Authz decision from client-controlled input": ["639", "A01"],
  "Object-level authorization gap: client-supplied id reaches a read-by-id repo function (pg-idor-repo-fn)": ["639", "A01"],
  "Object-level authorization gap: client-supplied owner id scopes the query": ["639", "A01"],
  // #1267: the cross-file complement of the row above — same weakness (a user-controlled key
  // selects the object), the query one module out. Same 639/A01 for that reason.
  "Object-level authorization gap across a module boundary": ["639", "A01"],
  "Object-level authorization gap: Drizzle query filtered by primary key with no tenant scope": ["639", "A01"],
  "Object-level authorization gap: Prisma query filtered by primary key with no tenant scope": ["639", "A01"],
  "Object-level authorization gap: tenant predicate populated from the request": ["639", "A01"],
  "Tenant GUC set with SET rather than SET LOCAL, leaking across a pooled connection": ["668", "A01"],
  "Cache key without a tenant discriminator (cross-tenant cache poisoning)": ["668", "A01"],
  "Storage object path without a tenant prefix (cross-tenant object read/overwrite)": ["639", "A01"],
  "Service-role query in a background-job path with no tenant predicate": ["639", "A01"],
  "Unscoped service-role UPDATE/DELETE (no WHERE)": ["639", "A01"],
  // #455's mapping is unambiguous: OWASP A10:2021 is literally titled "Server-Side Request Forgery
  // (SSRF)" — same CWE/OWASP pair harvey-ssrf-fetch's own semgrep metadata carries.
  "M1 — SSRF via an uncurated cross-file fetch wrapper": ["918", "A10"],
  // Server trusting client-side security enforcement.
  "Client-side authorization decision": ["602", "A04"],
  // #1679. Same weakness as the row above — the security decision is made where the attacker
  // stands — reached through the RSC boundary rather than through a client-side branch: the
  // privileged rows are serialized into the payload before the client component decides not to
  // render them, so the "check" never had anything to protect.
  "M1 — Authorization enforced only by a client-side conditional render": ["602", "A01"],
  // GitLab #1001. The route itself performs no authorization: the only gate is a middleware it
  // does not control, so a bypassed or narrowed middleware leaves the service-role read with none.
  "Middleware is the sole authorization layer for a privileged route": ["862", "A01"],
  "Client-supplied payment amount trusted by server": ["602", "A04"],
  // #135/#1366 — Host / X-Forwarded-Host used to build an absolute link. CWE-807 (Reliance on
  // Untrusted Inputs in a Security Decision) rather than CWE-601 (open redirect): nothing here
  // redirects the CALLER anywhere, the header decides where a password-reset token gets DELIVERED,
  // to a third party who never made the request. OWASP follows MITRE, not the earlier A01 reading:
  // cwe.mitre.org/data/definitions/807.html (re-measured 2026-11-04) lists only A04:2021 Insecure
  // Design, and the M2 twin "password-reset host-header poisoning" is A04 too (GitLab #1465).
  // Not A07: the recovery mechanism itself is not weak (CWE-640 would say that, and the fixed-origin
  // twin N-HOST-HEADER-FIXED-ORIGIN uses the identical recovery flow and is correct).
  "Host header trusted in URL construction": ["807", "A04"],
  // Missing authorization on a resource/route/channel.
  "Migration table without RLS (static)": ["862", "A01"],
  // #1425 — same outcome as the line above (no authorization on the table), reached by a later
  // migration turning row security off rather than by never turning it on. 862 like its sibling,
  // NOT 269: no privileged role is involved, the policies simply stop being consulted.
  "Migration disables RLS on a public table (static)": ["862", "A01"],
  // #1190: the two privileged-role bypasses of an otherwise-correct policy set. CWE-269 (Improper
  // Privilege Management) rather than 862 — the authorization check EXISTS and is right; the defect
  // is that the role it runs as is exempt from it. OWASP follows MITRE for every CWE-269 row
  // (cwe.mitre.org/data/definitions/269.html, re-measured 2026-11-04: A04:2021 Insecure Design only),
  // so these two moved from A01 and the SECURITY DEFINER rows below from null (GitLab #1465).
  "Role with BYPASSRLS defeats row-level security (static)": ["269", "A04"],
  "RLS enabled without FORCE — owner bypasses policies (static)": ["269", "A04"],
  // #1370: a command with no policy is DENIED, so this is not a missing check (862) — the finding is
  // that the read must therefore reach the table through a path the policies do not govern (service
  // role, SECURITY DEFINER, the owner), i.e. an enforcement mechanism that is not the documented one.
  // CWE-1220 (Insufficient Granularity of Access Control) names exactly that: the policy set does not
  // cover the operations the application performs.
  "RLS policy set grants a write with no read policy (static permission matrix)": ["1220", "A01"],
  "Middleware matcher excludes /api routes": ["862", "A01"],
  "Unauthenticated debug/admin route": ["862", "A01"],
  "Edge Function verify_jwt disabled": ["862", "A01"],
  "draftMode().enable() reachable with no secret": ["862", "A01"],
  "Realtime channel lacks authorization": ["862", "A01"],
  "Leftover-auth grep": ["862", "A01"],
  // Resource exposed to the wrong sphere (public role / anon / broadcast).
  "Auto-exposed public-schema table": ["668", "A01"],
  "PostgREST schema exposure wider than intended": ["668", "A01"],
  "Realtime publication broadcasts an unprotected table": ["668", "A01"],
  "Public bucket with no policies": ["668", "A01"],
  // #1280 — prod-vs-migration drift. RLS switched off on the deployed table is the same exposure as
  // the auto-exposed row above (every row reachable by anyone holding the anon key), so it carries the
  // same CWE; what differs is only how it was found. The two POLICY rows are access-control
  // configuration whose direction depends on the policy that drifted (a dropped permissive policy
  // closes a table, a dropped restrictive one opens it), so they take the permission-assignment class
  // rather than an exposure class that would assert a direction this pass did not establish.
  "Prod-vs-migration drift — RLS disabled in production": ["668", "A01"],
  "Prod-vs-migration drift — policy missing in production": ["732", "A01"],
  "Prod-vs-migration drift — policy not in migrations": ["732", "A01"],
  // #1182 — the static twins of the row above: the same exposure read from committed migration SQL
  // instead of a live storage.buckets/pg_policies pull, so they carry the same CWE.
  "Public storage bucket declared in migration SQL (static)": ["668", "A01"],
  "storage.objects read policy open to anon (static)": ["668", "A01"],
  // #1183 — a read policy that admits every row of a table M10 classified as personal data. The
  // policy EXISTS and is syntactically fine; what it exposes is the defect, so this is the
  // information-exposure CWE rather than a missing-authorization one.
  "USING(true) read policy on an M10-classified PII table (static)": ["200", "A01"],
  "pg_graphql introspection enabled in production": ["200", "A01"],
  "Sensitive file in public/ directory": ["538", "A01"],
  "Sensitive value logged to console": ["532", "A09"],
  // Hard-coded / mishandled credentials.
  "Committed credential": ["798", "A07"],
  // #934: still a hard-coded credential FACT (same CWE) — the doc/example-context taxonomy only
  // changes the exploitability prior and the grading route, not the weakness class.
  "Committed credential — docs/example context": ["798", "A07"],
  "Committed credential — unconfirmed pattern match, not tested": ["798", "A07"],
  // GitLab #1715: the same fact in test, dev-tooling or marked-placeholder context; same weakness class.
  "Committed credential — test, dev-tooling or marked-placeholder context": ["798", "A07"],
  "Supabase service_role key hardcoded as a JWT literal (service-role-literal)": ["798", "A07"],
  "pg_cron job embeds a secret-shaped literal": ["798", "A07"],
  "Edge function secret handling": ["798", "A07"],
  // Authentication configuration weaknesses.
  "Auth config: email confirmation disabled": ["287", "A07"],
  "Email confirmation disabled": ["287", "A07"],
  "Open signup enabled": ["287", "A07"],
  "Auth config: leaked-password protection off": ["521", "A07"],
  "Auth config: long OTP expiry": ["613", "A07"],
  "Auth config: wildcard redirect allowlist": ["601", "A01"],
  "Self-hosted GoTrue email-link poisoning": ["640", "A07"],
  "Self-hosted GoTrue OIDC issuer bypass": ["287", "A07"],
  "Missing rate limit on auth endpoint": ["307", "A07"],
  // #1046: a limiter that resets per serverless instance does not restrict attempts — the same
  // weakness as having none, which is why it shares CWE-307 with the check above.
  "In-memory rate limiter (per-instance, resets on cold start)": ["307", "A07"],
  // Unverified inbound data authenticity.
  "Inbound webhook with no signature verification": ["345", "A08"],
  "Unsigned/unverified webhook handler": ["345", "A08"],
  // Injection.
  "plpgsql dynamic SQL injection (static)": ["89", "A03"],
  "SQL injection": ["89", "A03"],
  // Unrestricted upload.
  "Upload to storage with no size/MIME limit": ["434", "A04"],
  // M9 boundary leaks that ARE security (the rest of M9 is rendering-correctness, no-CWE below).
  "M9 — Server→client data leak": ["200", "A01"],
  "M9 — Missing server-only guard": ["200", "A01"],
  // Generic missing-header protection (semgrep.ts synthetic rows) and CSP/sniff footguns.
  "Missing security headers": ["693", null],
  "missing security headers": ["693", null],
  // #1350 — the Express half of the same class. b5-headers only reads a next.config.js headers()
  // route, so this carries the identical weakness for an app class those rules cannot match.
  "Express app sets no security response headers": ["693", null],
  // Over-privileged database roles / grants — CWE is clean, OWASP does not categorize these.
  "Column-level grant to client role outside RLS model": ["732", null],
  "Default privileges grant future objects to client role": ["732", null],
  // #1212 — GITHUB_TOKEN scope. Same weakness as the two grants above (a critical resource handed
  // more permission than it needs), whether granted explicitly or inherited from a repository
  // default; OWASP does not place CWE-732 under a Top-10-2021 category.
  "GitHub Actions workflow grants write-all token permissions": ["732", null],
  "GitHub Actions workflow declares no token permissions": ["732", null],
  // GitLab #3500 — a build that runs an outside contributor's code with this repository's own token or secrets:
  // functionality included from an untrusted control sphere (CWE-829, which MITRE lists under A08:2021).
  "GitHub Actions job gives an outside pull request write access": ["829", "A08"],
  "GitHub Actions job runs an outside pull request with secrets in reach": ["829", "A08"],
  // CWE-269 follows MITRE's A04:2021 like the BYPASSRLS rows above (cwe.mitre.org, 2026-11-04; #1465).
  "SECURITY DEFINER granted to anon (static)": ["269", "A04"],
  "pg_cron job calls a SECURITY DEFINER function": ["269", "A04"],
  "pg_cron job runs as a superuser role": ["250", null],
  "Over-broad WebExtension permissions": ["250", null],
  // GitLab #3102 — Compose service misconfiguration. A container granted more privilege than it needs (privileged,
  // dangerous capabilities, the engine socket, root) is CWE-250 like the row above; a host namespace, a sensitive
  // host path or a data store published to every interface hands a resource to the wrong sphere (CWE-668, A01 as
  // the rows above); a disabled confinement layer is a protection mechanism switched off (CWE-693); a literal
  // credential is CWE-798 (A07, as "Committed credential"); an image pulled by a moving tag is code fetched with
  // no integrity check (CWE-494, which OWASP places under A08:2021).
  "Compose service runs a privileged container": ["250", null],
  "Compose service adds a dangerous Linux capability": ["250", null],
  "Compose service mounts the container engine socket": ["250", null],
  "Compose service runs as root": ["250", null],
  "Compose service disables container confinement": ["693", null],
  "Compose service shares a host namespace": ["668", "A01"],
  "Compose service mounts a sensitive host path": ["668", "A01"],
  "Compose service publishes a data-store or admin port on all interfaces": ["668", "A01"],
  "Compose service sets a credential inline in environment": ["798", "A07"],
  "Compose service image uses a mutable tag": ["494", "A08"],
  // Race condition — CWE clean, not in a Top-10-2021 category.
  "Non-atomic read-modify-write race condition": ["362", null],
  // #1202: an EventEmitter 'error' emit with no listener crashes the process — a remote DoS if
  // reachable from a request. MEASURED against MITRE's own CWE-248 page (cwe.mitre.org/data/
  // definitions/248.html, 2026-07-27): Memberships lists OWASP Top Ten 2004 A9 and 2025 A10:2025,
  // no 2021 category — clean CWE, OWASP omitted.
  "EventEmitter emits 'error' with no registered listener": ["248", null],
  // #1200: an unbounded request-body accumulator. Same weakness class as the missing
  // `express.json({ limit })` option the semgrep half of this issue already tags CWE-770; OWASP
  // does not place CWE-770 under a Top-10-2021 category.
  "Request body accumulated with no size limit": ["770", null],
  // #1239: a browser-only sanitizer on the server. CWE-79 rather than CWE-693 (Protection Mechanism
  // Failure): the mechanism does not merely fail, it never runs, and what ships is unsanitized HTML
  // rendered into the page — which is CWE-79's definition, and the class the OWASP sheet names.
  "Browser-only sanitizer in a server-rendered component": ["79", "A03"],
  // #1252: a whole object with a sensitive field handed to a component as one prop. CWE-200 rather
  // than CWE-359 (Exposure of Private Personal Information): the fields are not necessarily
  // personal, and what the weakness is about is the value crossing a boundary it did not need to
  // cross. A01 is where OWASP's own mapping places CWE-200.
  "Sensitive fields in props": ["200", "A01"],
  // #1242: an audit trail that cannot be scoped to a tenant is the A09 class — the detective
  // control exists but does not record enough to reconstruct the access. CWE-778 is A09:2021's
  // canonical member, the same basis as "Sensitive value logged to console" → 532/A09 above.
  "Audit log entry without a tenant discriminator": ["778", "A09"],
  // #1230 / D-091 item 12: the signature check is present and wrong, so it is the same weakness
  // class as a missing one — matching the 345/A08 mapping the two webhook rows above already use.
  "Webhook signature decoded with the wrong encoding": ["345", "A08"],
  // #1230 / D-091 items 6, 22, 24, 10 — retry/concurrency integrity. None is placed under a
  // Top-10-2021 category by OWASP's mapping, so owasp is omitted rather than forced.
  "Quota gate consumed across a loop without re-reading": ["367", null],
  "Batch send stamped after dispatch instead of claimed before": ["362", null],
  // #1257 / D-091 item 25: a check-then-act across two round trips with no lock between them, which
  // is CWE-362's definition rather than CWE-367's — TOCTOU (367) is about the state changing between
  // a check and a use of the SAME resource handle, and both concurrent callers here act on a
  // correct read. Same basis as the sibling row above. No OWASP Top-10-2021 category.
  "SELECT-then-INSERT dedup with no unique constraint": ["362", null],
  "External send without a deterministic idempotency key": ["837", null],
  "Idempotency row written before the dispatched handler": ["754", null],
  // #1352 / D-091 item 27. NOT a race (362): both deliveries are genuinely different events and
  // neither read is stale — what is missing is the enforcement that they be APPLIED in the order
  // the provider stamped them. MEASURED 2026-07-31 against MITRE's own CWE-841 page
  // (cwe.mitre.org/data/definitions/841.html): "does not properly ensure that the actor performs
  // the behaviors in the required sequence", with an extended description about invalid system
  // states from actions executed in unexpected orders. Its Memberships place it under OWASP Top
  // Ten 2021 A04:2021 - Insecure Design, so unlike its retry-safety siblings this one HAS a
  // category and carries it.
  "Webhook state applied without an ordering guard": ["841", "A04"],
  // #1204: X-Powered-By names the server framework to any caller. MEASURED against MITRE's own
  // CWE-200 page (cwe.mitre.org/data/definitions/200.html, 2026-07-27): Memberships lists "OWASP
  // Top Ten 2021 Category A01:2021 - Broken Access Control".
  "Framework version disclosed via X-Powered-By": ["200", "A01"],
  // #1362 (GitHub #2227): taxonomies built from a constant or a template, which the literal-only
  // harvester never saw. Each takes its literal sibling's class. The owner-id rows are the
  // client-supplied-key shape of "Object-level authorization gap: client-supplied owner id scopes the
  // query"; the missing-check row is a server mutation reachable with no authorization at all, the
  // 862 class of "Unauthenticated debug/admin route".
  "M1 — Client-supplied owner id trusted by authenticated action": ["639", "A01"],
  "M1 — Client-supplied owner id trusted by unauthenticated service-role action": ["639", "A01"],
  "M1 — Server Action missing authorization check": ["862", "A01"],
  // A tenant id fixed in code at a client/request boundary selects the tenant instead of the
  // authenticated principal: the key that decides which tenant's rows are touched is not one the
  // server derived, which is CWE-639's definition, not a hard-coded credential (798).
  "M1 — Hardcoded tenant identifier at client/request boundary": ["639", "A01"],
  // Same retry-integrity weakness as "External send without a deterministic idempotency key": a key
  // that does not identify one operation fails to enforce the single, unique action.
  "Idempotency key does not identify a stable scoped operation": ["837", null],
  // The lower-precision gitleaks lane. The weakness it asserts, if the match is real, is the same
  // hard-coded credential as "Committed credential"; the lower confidence is carried by severity and
  // precision tier, exactly as the docs/example-context row above keeps 798.
  "Possible committed credential": ["798", "A07"],
  // GitLab #1411 — the M2 live/dynamic pen-test producers (src/pentest/**, src/dynamic-validate.ts).
  // The CWE-decision guard only read src/detectors + src/scan before #1411, so these shipped to
  // SARIF with no CWE. Each is a confirmed dynamic weakness; its CWE matches the static sibling above
  // where one exists. Per-class app-route/seam replay rows are classified by APP_ROUTE_REPLAY_CWE
  // below; the disclosure taxonomies (scope, provisioning, read-failure, tenant-isolation summary) are
  // recorded in NO_CWE with a reason instead.
  // Active exploitation (active-exploit.ts).
  "M2 — Active exploitation / SSRF (out-of-band confirmed)": ["918", "A10"],
  "M2 — Active exploitation / reflected XSS (unsanitized reflection confirmed)": ["79", "A03"],
  "M2 — Active exploitation / stored XSS (unsanitized render confirmed)": ["79", "A03"],
  "M2 — Active exploitation / command injection (confirmed)": ["78", "A03"],
  "M2 — Active exploitation / SQL injection (confirmed)": ["89", "A03"],
  // Cross-tenant object access confirmed through an app route or ORM (BOLA) — the user-controlled-key
  // class, same as the static "Object-level authorization gap" rows.
  "M2 — App-route / cross-tenant (BOLA)": ["639", "A01"],
  // GitLab #3031 — a route that sent no response headers on two attempts: the resource-exhaustion class. The row states what was
  // measured (two attempts of one bound each), so it carries the class and no stronger claim.
  "M2 — App-route / availability (route sends no response)": ["770", null],
  "M2 — Guest / cross-org collaborator identity / cross-tenant": ["639", "A01"],
  "M2 — Non-role identity / invitation BOLA": ["639", "A01"],
  "M2 — Non-role identity / share-link BOLA": ["639", "A01"],
  "M2 — Storage / object authorization (BOLA)": ["639", "A01"],
  "M2 — Token-vs-session authorization reach": ["639", "A01"],
  // Service-account/API-token credential material readable by the wrong identity.
  // MEASURED 2026-10-21 against cwe.mitre.org/data/definitions/522.html: Memberships list A04:2021.
  "M2 — Non-role identity / service-account credential exposure": ["522", "A04"],
  // GitLab #3014 — the service credential presented as a session: another tenant's rows (the user-controlled-key class, as BOLA), a
  // role-gated route reached (as BFLA-ADMIN), and a rotated value still accepted (as the session-lifecycle row).
  "M2 — Non-role identity / service-credential cross-tenant access": ["639", "A01"],
  "M2 — Non-role identity / service-credential role bypass": ["285", "A01"],
  "M2 — Non-role identity / service-credential revocation": ["613", "A07"],
  // Auth attacks (auth-attack.ts, session-lifecycle.ts).
  "M2 — Auth attack / JWT signature bypass": ["347", "A02"],
  "M2 — Auth attack / account enumeration": ["203", null],
  "M2 — Auth attack / missing auth rate limit": ["307", "A07"],
  // MEASURED 2026-10-21 and again 2026-11-04 against cwe.mitre.org/data/definitions/807.html:
  // Memberships list only A04:2021. The static "Host header trusted in URL construction" row now
  // agrees (GitLab #1465).
  "M2 — Auth attack / password-reset host-header poisoning": ["807", "A04"],
  "M2 — Auth attack / password-reset token exposure": ["640", "A07"],
  "M2 — Auth attack / session fixation": ["384", "A07"],
  "M2 — Auth attack / session lifecycle": ["613", "A07"],
  // Business-logic abuse (business-logic.ts). CWE-840 is a MITRE Category, not a mappable weakness,
  // so each class takes the weakness it actually proves: a client-supplied value the server trusts is
  // the static "Client-supplied payment amount trusted by server" row's 602; a per-user cap or
  // coupon that can be exceeded/stacked fails to enforce a single, unique action (837, OWASP omitted
  // as for the static 837 rows). The workflow bypass matches the static 841 row; the
  // actor-from-a-business-field bypass is 639.
  "M2 — Business logic / value manipulation": ["602", "A04"],
  "M2 — Business logic / quantity & limit abuse": ["837", null],
  "M2 — Business logic / workflow state-machine bypass": ["841", "A04"],
  "M2 — Business logic / authorization-boundary bypass": ["639", "A01"],
  // Data residue (data-residue.ts). Soft-deleted rows still readable = exposure; a restored row
  // regaining non-owner visibility = authorization; orphaned rows surviving teardown = incomplete cleanup.
  "M2 — Data residue / soft delete": ["200", "A01"],
  "M2 — Data residue / restore": ["639", "A01"],
  "M2 — Data residue / tenant teardown": ["459", null],
  // File upload (upload-attack.ts).
  "M2 — File-upload / content-type & magic-byte bypass": ["434", "A04"],
  "M2 — File-upload / missing size limit": ["770", null],
  "M2 — File-upload / path traversal in filename": ["22", "A01"],
  "M2 — File-upload / stored XSS served inline": ["79", "A03"],
  // A bucket readable by anyone = resource exposed to the wrong sphere, same as the static public-bucket rows.
  "M2 — Storage / public bucket": ["668", "A01"],
  // Realtime channel with no authorization = missing authorization, same as the static realtime row.
  "M2 — Realtime channel authorization / cross-tenant": ["862", "A01"],
  // Cross-tenant PostgREST/GraphQL reads and writes = RLS not enforced = missing authorization.
  "Tenant isolation / RLS": ["862", "A01"],
  "Tenant isolation / RLS (write)": ["862", "A01"],
  "Tenant isolation / RLS (GraphQL)": ["862", "A01"],
  // Replayed signed webhook re-applying its effect = capture-replay authentication bypass.
  // MEASURED 2026-10-21 against cwe.mitre.org/data/definitions/294.html: Memberships list A07:2021.
  "M2 — Webhook replay / missing idempotency": ["294", "A07"],
  // Privileged key shipped in a client-only bundle = hard-coded credential, exposed to every visitor.
  "Client-only surface / embedded secret": ["798", "A07"],
};

// #1362: taxonomies whose text carries a per-finding value (a field name, a variable), so no exact
// key can name them. Matched on the producer's stable suffix. All three pg-response-exposure shapes
// return internal row/object fields the client never needed — the information-exposure class, the
// same 200/A01 basis as "Sensitive fields in props" (#1252): the fields are not necessarily personal,
// what matters is the value crossing a boundary it did not need to cross.
const SECURITY_PATTERNS: { match: RegExp; class: [string, string | null] }[] = [
  // A curated credential/PII field is named as a direct property of the response object.
  { match: /^Excessive data exposure: res\.json\(\.\.\.\) .+ \(pg-resjson-exposure-direct\)$/, class: ["200", "A01"] },
  // A same-function object literal naming such a field is spread into the response.
  { match: /^Excessive data exposure: res\.json\(\.\.\.\) .+ \(pg-resjson-exposure-spread\)$/, class: ["200", "A01"] },
  // A same-function `SELECT *` row is returned whole: every column, including ones never meant for
  // the client. No sensitive field is named, so the producer grades it Medium, but the weakness is
  // the same exposure of the unprojected row.
  { match: /^Excessive data exposure: res\.json\(\.\.\.\) .+ \(pg-resjson-exposure-select-star\)$/, class: ["200", "A01"] },
  // GitLab #1411 — race/TOCTOU label carries the concurrency bucket (double-spend, code-reuse, …),
  // all the same weakness as the static "Non-atomic read-modify-write race condition" (362). OWASP
  // omitted, as that static row does. (race-toctou.ts `taxonomyFor`.)
  { match: /^M2 — Race condition \/ TOCTOU \(.+\)$/, class: ["362", null] },
  // The realtime template carries the channel kind (Broadcast / Presence); either way the channel
  // layer performed no authorization — missing authorization, as the static realtime row.
  { match: /^M2 — Realtime .+ channel authorization \/ cross-identity$/, class: ["862", "A01"] },
];

// Non-security taxonomies: recorded as no-clean-CWE WITH A REASON rather than left unclassified.
// First matching rule wins; a taxonomy that matches none is unclassified and fails the enumeration
// test (fail loud — someone added a detector without a CWE decision).
const NO_CWE: { match: (t: string) => boolean; reason: string }[] = [
  { match: (t) => t === "Client-inlined secret — pattern candidate", reason: "Pattern-only candidate in captured client output; credential validity, intended visibility and deployment need review before assigning a common weakness" },
  { match: (t) => t === "RLS-disabled table inventory", reason: "RLS metadata inventory; effective caller grants and intended data visibility are separate evidence, so disabled RLS alone has no common weakness verdict" },
  { match: (t) => t === "Column-level privilege inventory", reason: "Column grants inventory; supported row policies still apply and an intentional grant is not an authorization bypass" },
  { match: (t) => t === "Effective database authorization", reason: "Mixed denied, conditional and unrestricted access inventory; the actual state and intended visibility require per-row review, so the taxonomy does not establish one shared weakness" },
  { match: (t) => t === "SECURITY DEFINER effective authorization context", reason: "Function owner and caller context inventory; actual statements and caller restrictions require review before identifying a weakness" },
  // GitLab #1411 — the quality/maintainability modules reached by widening the guard to every
  // producer. M3 (hotspot/vitals), M4 (duplication/diverged-clone) and M10 (data-classification)
  // are non-security signals, recorded as no-CWE-with-reason exactly as M5–M9 already are.
  { match: (t) => t.startsWith("M3 —"), reason: "M3 hotspot / knowledge-risk / churn maintainability signal — not a security weakness class" },
  { match: (t) => t.startsWith("M4 —"), reason: "M4 duplication / diverged-clone maintainability signal — not a security weakness class" },
  { match: (t) => t.startsWith("M10 —"), reason: "M10 data-classification / data-sensitivity label (PII/PHI/PCI inventory and escalation state) — a data-sensitivity row, not a vulnerability CWE" },
  // GitLab #1411 — src/hotspot-scan.ts emits these non-prefixed maintainability labels.
  { match: (t) => t === "AI provenance (AI-authored, high-churn)" || t === "Codebase health trend (degrading)" || t === "Coupling (co-change)" || t === "Knowledge risk (truck-factor-1)", reason: "hotspot maintainability/ownership signal (churn, coupling, truck-factor, AI provenance) — not a security weakness class" },
  // GitLab #1411 — src/perf-scan.ts Supabase-advisor performance rows (M7 overlap). Same basis as the
  // existing `auth_rls_initplan (static)` row; the `Advisor: <name>` fallback label is the same class.
  { match: (t) => ["Missing index", "Redundant index", "Index hygiene", "Redundant RLS policies", "auth_rls_initplan"].includes(t) || t.startsWith("Advisor:"), reason: "Supabase performance advisor row (M7 overlap: index/RLS-initplan hygiene) — a performance signal, not a vulnerability" },
  // GitLab #1411 — M2 disclosure taxonomies: the scope/provisioning/read-failure/suite-summary rows
  // state what the dynamic run covered, not weakness classes a caller exercises.
  { match: (t) => t === "M2 — Scope disclosure", reason: "M2 scope disclosure — states what the dynamic pass did or could not assess, not a weakness found (mirrors the Coverage — / M9 — scope rows)" },
  { match: (t) => t === "M2 — Provisioning / reproducibility", reason: "M2 stand-up provisioning/reproducibility disclosure — an operational record of how the target was stood up, not a weakness class" },
  { match: (t) => t === "M2 — Route discovery / read failure", reason: "M2 route-discovery read-failure disclosure — names source the probe could not read and therefore did not assess, not a weakness found" },
  { match: (t) => t === "M2 — Tenant isolation", reason: "M2 summary row for the client's own cross-tenant/security suite result — a roll-up of the client suite's own pass/fail, not a single weakness class this map can name" },
  { match: (t) => t === "Client-only surface / read failure", reason: "client-surface scan read/parse-failure disclosure — names files that could not be scanned for embedded secrets, not a weakness found" },
  { match: (t) => t.startsWith("M5 —"), reason: "M5 slop / dead-code signal — a maintainability issue, not a security weakness class" },
  { match: (t) => t.startsWith("M6 —"), reason: "M6 maintainability / hand-rolled-reinvention indicator — not a security weakness class" },
  { match: (t) => t.startsWith("M7 —"), reason: "M7 performance signal — not a security weakness class" },
  { match: (t) => t.startsWith("M8 —"), reason: "M8 test-quality signal — not a security weakness class" },
  { match: (t) => t.startsWith("M9 —"), reason: "M9 server/client boundary & rendering-correctness signal — not a security weakness class" },
  { match: (t) => t.startsWith("Architecture —"), reason: "architecture-disclosure row (ORM/RLS posture) — a not-assessed disclosure, not a CWE finding" },
  { match: (t) => t.startsWith("Coverage —"), reason: "coverage disclosure (a scope not assessed) — a not-assessed row, not a finding with a CWE" },
  { match: (t) => t === "Next.js/web footgun — not applicable", reason: "Semgrep applicability disclosure — the owned rule family had no independently applicable target population, not a weakness class a caller can exercise" },
  { match: (t) => t === "Corpus CI — deterministic secret-candidate provenance", reason: "corpus-CI reproducibility disclosure — records the deterministic provenance lane used by the gate, not a security weakness" },
  { match: (t) => t.startsWith("Env var"), reason: "environment-variable hygiene/completeness signal — configuration correctness, not a security weakness class" },
  // #1230 / D-091 item 13: the reader 500s because the schema moved under it. A deployment-ordering
  // correctness defect (expand-migrate-contract done out of order), not a weakness an attacker
  // reaches — forcing it into an availability CWE would overstate it.
  { match: (t) => t === "App code reads a column the migrations dropped", reason: "schema/app deployment-ordering correctness defect — the query breaks for everyone, not a weakness class an attacker exercises" },
  // #1280 — the two structural halves of prod-vs-migration drift. Neither is a weakness in itself: an
  // unmanaged table is a reproducibility/provenance defect (it vanishes on a rebuild from migrations),
  // and an unapplied migration is the deployment-ordering defect above reached from the other side.
  // GitLab #1346 — the column halves carry the same provenance defect one level down: a column (or its
  // NOT NULL) that differs between the deployed database and a rebuild from the migrations.
  { match: (t) => t === "Prod-vs-migration drift — column not in migrations" || t === "Prod-vs-migration drift — column migration not applied" || t === "Prod-vs-migration drift — column nullability differs", reason: "schema-provenance drift at column level — the deployed column set or NOT NULL state is not reproducible from the committed migrations; a version-control/deployment correctness defect, not a weakness class an attacker exercises" },
  { match: (t) => t === "Prod-vs-migration drift — table not in migrations" || t === "Prod-vs-migration drift — migration not applied", reason: "schema-provenance drift — the deployed schema is not reproducible from the committed migrations; a version-control/deployment correctness defect, not a weakness class an attacker exercises" },
  { match: (t) => t.endsWith("— coverage not assessed") || t.endsWith("— reachability not assessed"), reason: "coverage/reachability disclosure — a not-assessed row, not a finding with a CWE" },
  // #1078: both are scope statements about the secret sweep, not detections. The first counts
  // matches deliberately not graded (public-by-design keys, sample/template paths); the second
  // states that TruffleHog ran verified-only and gitleaks never walked history.
  { match: (t) => t.endsWith("— suppressed by allowlist") || t.endsWith("— scope of assessment"), reason: "suppression count / scope disclosure — states what was deliberately not graded, not a weakness found" },
  // GitLab #2898: the account of what a run sent out describes the run, not the target.
  { match: (t) => t === "Data handling — what left the scanning machine", reason: "account of what the scan sent from the scanning machine — states what the run did, not a weakness found" },
  // Supply-chain / dependency posture — the weakness lives in the third-party component; a per-CVE
  // CWE (when OSV provides one) travels on the individual finding, not this taxonomy label.
  { match: (t) => /^(Known-vulnerable|Known-malicious|Slopsquatted|Possible typosquat|Unpinned|Non-registry|Install lifecycle|Missing lockfile|Lockfile out of sync|Copyleft|Unknown\/missing dependency|EOL framework|EOL runtime interpreter)/.test(t), reason: "supply-chain / dependency-posture signal — a per-CVE CWE (when available from OSV) travels on the individual finding, not this taxonomy label" },
  { match: (t) => t === "auth_rls_initplan (static)", reason: "Supabase RLS init-plan PERFORMANCE advisor (M7 overlap) — not a vulnerability" },
  { match: (t) => t === "Static secret verified with no rotation-pair acceptance window", reason: "key-rotation operational hygiene — no single code-level CWE identifies it" },
  { match: (t) => t === "Dangerous extension enabled", reason: "database-extension posture (Supabase advisor) — no single code-level CWE identifies it" },
  { match: (t) => t === "M1 — Multi-tenant security", reason: "module-summary label, not a specific weakness" },
  // #1652. The M9 scope rows (`M9 — … — scope`) are already covered by the blanket `M9 —` rule
  // above; this is the first such disclosure under an `M1 —` taxonomy, and M1 is a security module,
  // so it needs its own decision rather than a prefix. Matched exactly, so a SECOND M1 scope row
  // fails loud here instead of inheriting this one's reason.
  { match: (t) => t === "M1 — Client-supplied owner id — scope", reason: "scope disclosure — counts the client-owner-id sites set aside by policy (auth called but nothing bound; RLS client with no auth). States what was NOT judged; the weakness class itself carries CWE-639 under its own taxonomy" },
  { match: (t) => t === "M1 — next-safe-action Server Actions — scope", reason: "scope disclosure — counts the next-safe-action Server Actions a check set aside or could not resolve (GitLab #2361). States what was NOT judged; the weakness classes carry their CWEs under their own taxonomies" },
  { match: (t) => t === "M10 — Data classification", reason: "data-classification (PII/PHI/PCI) label — a data-sensitivity row, not a vulnerability CWE" },
];

// GitLab #1411 (round 2) — a proven app-route/seam replay is emitted as its OWN deliverable row
// (verifyResultToFinding, src/pentest/live-standup.ts; externalFinding, src/pentest/external-target.ts)
// with the taxonomy `M2 — App-route / <CLASS>` or `M2 — External-target app-route / <CLASS>`. That
// row has no M1 sibling unless --findings-doc is passed, so it must carry the class's CWE itself.
// Keyed on every REPLAYS class in src/pentest/verify.ts; cwe-map.test.ts fails if a class is missing.
// OWASP pairs for the CWEs new in this table were read from each cwe.mitre.org definition page's
// Memberships section 2026-10-21 (285/352 A01, 288/306 A07, 799 A04, 915 A08, 524 none); the rest
// reuse the pairing this file already carries for the static sibling.
const APP_ROUTE_REPLAY_CWE: Record<string, [string, string | null]> = {
  // Anon reads a tenant table: no authorization on the rows, as the static RLS rows.
  "RLS-USING-TRUE": ["862", "A01"],
  "RLS-DISABLED": ["862", "A01"],
  // An authenticated tenant reads another tenant's rows: the tenant key is not enforced.
  "RLS-AUTH-ROLE": ["639", "A01"],
  "OPEN-REDIRECT": ["601", "A01"],
  "SQLI-SERVICE": ["89", "A03"],
  // Same class as the static "Unscoped service-role UPDATE/DELETE (no WHERE)" row.
  "UPDATE-UNSCOPED": ["639", "A01"],
  // Same class as the M2 webhook-replay suite row above.
  "WEBHOOK-REPLAY": ["294", "A07"],
  "COUNTER-RACE": ["362", null],
  // A deprecated route left live answers anon with data the current route gates: no authorization on it.
  "SHADOW-API-VERSION": ["862", "A01"],
  // A high-value flow repeated with no cap is the interaction-frequency weakness, not raw resource
  // allocation (770): the harm is the repeated business action, not exhausting the server.
  "NO-RATE-LIMIT": ["799", "A04"],
  // A per-user response stored under a shared-cache directive with no credential Vary.
  "CACHE-CROSS-USER": ["524", null],
  // Same class as the static "SECURITY DEFINER granted to anon (static)" row, and kept identical to it.
  // MITRE lists CWE-269 under A04:2021 (measured 2026-10-21, 2026-11-04); every static 269 row is
  // A04 now, so this twin follows (GitLab #1465).
  "ANON-PRIVILEGED-RPC": ["269", "A04"],
  // The internal service is reachable directly, bypassing the gateway that authenticates callers.
  "DIRECT-SERVICE-CALL": ["288", "A07"],
  // The service JWT is decoded with no signature check: same class as the M2 JWT-signature-bypass row.
  "SERVICE-JWT-UNVERIFIED": ["347", "A02"],
  // Same class as the static unsigned-webhook rows.
  "CROSS-SERVICE-WEBHOOK": ["345", "A08"],
  "IDOR-OBJECT": ["639", "A01"],
  "CSRF": ["352", "A01"],
  // A route that runs with no authentication check at all.
  "MISSING-AUTH-SWEEP": ["306", "A07"],
  "MASS-ASSIGNMENT": ["915", "A08"],
  // A member reaches an admin-only function: function-level authorization is wrong, not object-level.
  "BFLA-ADMIN": ["285", "A01"],
};
const APP_ROUTE_REPLAY_TAXONOMY = /^M2 — (?:App-route|External-target app-route) \/ ([A-Z][A-Z-]*)$/;

type CweClassification =
  | { kind: "cwe"; cwe: string[]; owasp?: string[] }
  | { kind: "none"; reason: string }
  | undefined;

// Classify a detector taxonomy. `{kind:"cwe"}` carries the CWE (+ OWASP when categorized);
// `{kind:"none"}` records a deliberate no-CWE with its reason; `undefined` means unclassified —
// a state the enumeration test forbids for any shipped detector taxonomy.
function classifyTaxonomyCwe(taxonomy: string): CweClassification {
  const replayClass = APP_ROUTE_REPLAY_TAXONOMY.exec(taxonomy)?.[1];
  const sec = SECURITY[taxonomy] ?? (replayClass ? APP_ROUTE_REPLAY_CWE[replayClass] : undefined) ?? SECURITY_PATTERNS.find((p) => p.match.test(taxonomy))?.class;
  if (sec) {
    const [cweId, owaspId] = sec;
    return { kind: "cwe", cwe: [CWE[cweId]!], ...(owaspId ? { owasp: [OWASP[owaspId]!] } : {}) };
  }
  const none = NO_CWE.find((r) => r.match(taxonomy));
  if (none) return { kind: "none", reason: none.reason };
  return undefined;
}

// #1364: a Supabase Advisor row's taxonomy is the upstream lint name, so it is classified by the
// adapter's own policy and never by the taxonomy map — a shared string must not turn the adapter's
// authorization inventory into a Missing Authorization claim, and an unreviewed future lint name
// gets no CWE rather than whatever the map happens to hold for that string.
export function classifyFindingCwe(finding: Pick<Finding, "id" | "taxonomy" | "category">): CweClassification | { kind: "unassessed"; reason: string } {
  return finding.id.startsWith(SUPABASE_ADVISOR_ID_PREFIX) ? supabaseAdvisorCweDecision(finding) : classifyTaxonomyCwe(finding.taxonomy);
}

// Fill cwe/owasp on findings whose taxonomy is a known security class and that don't already carry
// one (a semgrep-sourced or OSV-sourced finding keeps its own). Idempotent — safe to apply at more
// than one assembly seam.
export function enrichFindingsCwe(findings: Finding[]): Finding[] {
  for (const f of findings) {
    if (f.cwe && f.cwe.length > 0) continue;
    const c = classifyFindingCwe(f);
    if (c?.kind === "cwe") {
      f.cwe = c.cwe;
      if (c.owasp) f.owasp = c.owasp;
    }
  }
  return findings;
}

# ANSWER-KEY — Tideboard sample app

This app is **deliberately vulnerable and deliberately untidy**. Every defect below is planted on purpose so a Harvey
audit has something of each kind to find, across all ten modules (M1 to M10, equal weight: an M4 clone or an M8 weak test
is as much a part of the deliverable as an M1 authorization gap). It is the answer key for the public sample report
(GitLab #2984); the form follows `targets/calibration/GROUND-TRUTH.md`. All credentials, keys, hosts and addresses are
synthetic placeholders.

Tenants own projects, tasks, invoices, orders and subscriptions. Roles are `owner`, `admin` and `member`.

## How to read this key

The table lists each **kind** (the finding taxonomy the audit reports) and where it is planted (`file:line`, or a database
object). It was produced from a measured source-tier run (see "Measured source-tier run") and each row was checked
against the file it names. A kind marked *(incidental)* is something the app does by construction (an unpinned dependency
range, an environment read) and is not a planted defect. Line numbers are the source of truth for that run; when the app
changes, regenerate them with the run below.

## Planted kinds a source-tier run produces

| Module | Kind | Where |
|---|---|---|
| M1 | Audit log entry without a tenant discriminator | `lib/audit.ts:5` |
| M1 | auth_rls_initplan (static) | `supabase/migrations/20260801000002_rls.sql:29 (public.profiles.profiles_select_self)`, `supabase/migrations/20260801000002_rls.sql:43 (public.invoices.invoices_select_authenticated)` |
| M1 | Client-side authorization decision | `components/RoleGate.tsx`, `lib/auth/session.ts` |
| M1 | Client-supplied owner id trusted by unauthenticated service-role action | `app/actions.ts:17` |
| M1 | Client-supplied payment amount trusted by server | `pages/api/checkout.ts` |
| M1 | Committed credential | `[source] lib/config.ts:6`, `[source] lib/config.ts:9` |
| M1 | Committed credential — scope of assessment | `(repo-wide)` |
| M1 | Committed credential — test, dev-tooling or marked-placeholder context | `[source] scripts/materialize-history.mjs:111` |
| M1 | draftMode().enable() reachable with no secret | `pages/api/preview/enable.ts` |
| M1 | Edge Function verify_jwt disabled | `supabase/config.toml:30` |
| M1 | Email confirmation disabled | `supabase/config.toml:27` |
| M1 | Env var declared in env schema but never read | `lib/util/web.ts:1` |
| M1 | Env var read but not declared in env schema | `components/AdminPanel.tsx:6`, `lib/billing/provider-signature.ts:6`, `lib/security/tokens.ts:14`, `lib/security/tokens.ts:5` (+7 more) |
| M1 | Hardcoded tenant identifier at client/request boundary | `components/TenantBanner.tsx:4` |
| M1 | Host header trusted in URL construction | `lib/reset-link.ts` |
| M1 | Idempotency row written before the dispatched handler | `lib/billing/webhook-events.ts:13` |
| M1 | In-memory rate limiter (per-instance, resets on cold start) | `lib/rate-limit.ts` |
| M1 | Inbound webhook with no signature verification | `pages/api/webhooks/inbound.ts` |
| M1 | javascript.express.security.injection.raw-html-format.raw-html-format | `pages/api/echo.ts:7` |
| M1 | javascript.lang.security.audit.code-string-concat.code-string-concat | `pages/api/calc.ts:7` |
| M1 | Migration disables RLS on a public table (static) | `supabase/migrations/20260801000005_hotfix.sql:2` |
| M1 | Migration table without RLS (static) | `supabase/migrations/20260801000001_schema.sql:75`, `supabase/migrations/20260801000001_schema.sql:86`, `supabase/migrations/20260801000001_schema.sql:92`, `supabase/migrations/20260801000001_schema.sql:98` |
| M1 | Missing rate limit on auth endpoint | `pages/api/auth/login.ts` |
| M1 | Missing security headers | `next.config.js`, `public/_headers` |
| M1 | Multi-tenant security | `supabase/migrations/`, `supabase/migrations/20260801000002_rls.sql:29 (public.profiles.profiles_select_self)`, `supabase/migrations/20260801000002_rls.sql:38 (public.tasks.tasks_select_all)`, `supabase/migrations/20260801000002_rls.sql:43 (public.invoices.invoices_select_authenticated)` (+1 more) |
| M1 | Non-atomic read-modify-write race condition | `pages/api/projects/counter.ts:15` |
| M1 | Object-level authorization gap across a module boundary | `pages/api/orders.ts:9` |
| M1 | Object-level authorization gap: client-supplied owner id scopes the query | `pages/api/billing/invoice.ts:11` |
| M1 | Object-level authorization gap: tenant predicate populated from the request | `pages/api/billing/invoice.ts:11`, `pages/api/webhooks/inbound.ts:7` |
| M1 | Open signup enabled | `supabase/config.toml:22` |
| M1 | plpgsql dynamic SQL injection (static) | `supabase/migrations/20260801000003_functions.sql:4 (public.search_tickets)` |
| M1 | Possible committed credential | `[source] app/internal/page.tsx:49`, `[source] deploy/build-vars.txt:3`, `[source] lib/config.ts:13`, `[source] lib/config.ts:4` (+1 more) |
| M1 | problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification | `lib/security/network.ts:5` |
| M1 | Public storage bucket declared in migration SQL (static) | `supabase/migrations/20260801000004_storage.sql:3` |
| M1 | Quota gate consumed across a loop without re-reading | `lib/billing/monthly-batches.ts:12` |
| M1 | RLS enabled without FORCE — owner bypasses policies (static) | `supabase/migrations/20260801000002_rls.sql:15` |
| M1 | RLS policy set grants a write with no read policy (static permission matrix) | `supabase/migrations/20260801000002_rls.sql:75` |
| M1 | Role with BYPASSRLS defeats row-level security (static) | `supabase/migrations/20260801000003_functions.sql:28` |
| M1 | SECURITY DEFINER granted to anon (static) | `supabase/migrations/20260801000003_functions.sql:16 (public.get_ticket_by_email(p_email))` |
| M1 | SELECT-then-INSERT dedup with no unique constraint | `lib/contacts.ts:5` |
| M1 | Sensitive file in public/ directory | `public/backup.sql` |
| M1 | Server Action missing authorization check | `app/actions.ts:12` |
| M1 | Service-role query in a background-job path with no tenant predicate | `lib/jobs/import-inbound.ts:5` |
| M1 | semgrep harvey-code-injection-eval | `pages/api/calc.ts:7` |
| M1 | semgrep harvey-command-injection | `app/api/diagnostics/route.ts:7` |
| M1 | semgrep harvey-cookie-insecure | `pages/api/session.ts:7` |
| M1 | semgrep harvey-cors-reflected-origin-object | `app/api/public/route.ts:7` |
| M1 | semgrep harvey-crlf-header-injection | `pages/api/session.ts:7` |
| M1 | semgrep harvey-csrf-missing | `app/actions.ts:16`, `app/actions.ts:7` |
| M1 | semgrep harvey-dangerously-set-inner-html-prop | `app/posts/page.tsx:8` |
| M1 | semgrep harvey-dangerously-set-inner-html-stored | `app/posts/page.tsx:8` |
| M1 | semgrep harvey-db-error-disclosure | `pages/api/tasks-export.ts:8` |
| M1 | semgrep harvey-dynamic-dispatch | `pages/api/actions.ts:10` |
| M1 | semgrep harvey-edgefn-secret-fallback | `supabase/functions/send-digest/index.ts:3` |
| M1 | semgrep harvey-fail-open | `lib/rate-limit-store.ts:5` |
| M1 | semgrep harvey-hmac-hardcoded-key | `lib/security/tokens.ts:24` |
| M1 | semgrep harvey-html-template-literal | `pages/api/echo.ts:7` |
| M1 | semgrep harvey-idor-param | `app/api/orders/[id]/route.ts:6` |
| M1 | semgrep harvey-img-remotepatterns-wild | `next.config.js:14` |
| M1 | semgrep harvey-insecure-random-token | `lib/security/tokens.ts:19` |
| M1 | semgrep harvey-jwt-decode-noverify | `lib/security/claims.ts:5` |
| M1 | semgrep harvey-jwt-decode-render | `components/RoleBadge.tsx:7` |
| M1 | semgrep harvey-jwt-none-alg | `lib/security/tokens.ts:14` |
| M1 | semgrep harvey-jwt-sign-noexpiry | `lib/security/tokens.ts:9` |
| M1 | semgrep harvey-mass-assignment | `pages/api/profile/settings.ts:9` |
| M1 | semgrep harvey-missing-frame-options | `next.config.js:25` |
| M1 | semgrep harvey-missing-hsts | `next.config.js:25` |
| M1 | semgrep harvey-missing-nosniff | `next.config.js:25` |
| M1 | semgrep harvey-missing-server-only | `lib/billing/provider-signature.ts:6`, `lib/security/tokens.ts:5`, `lib/server/admin-client.ts:1`, `lib/supabase/admin.ts:6` (+5 more) |
| M1 | semgrep harvey-nextconfig-env-secret | `next.config.js:10` |
| M1 | semgrep harvey-node-secret-fallback | `components/AdminPanel.tsx:6`, `lib/security/tokens.ts:5`, `lib/supabase/admin.ts:6`, `lib/supabase/anon.ts:5` |
| M1 | semgrep harvey-open-redirect | `pages/api/redirect.ts:9` |
| M1 | semgrep harvey-path-traversal | `pages/api/files/download.ts:10`, `pages/api/upload.ts:8` |
| M1 | semgrep harvey-pg-ssl-disabled | `lib/security/network.ts:9` |
| M1 | semgrep harvey-postgrest-filter-injection | `pages/api/find.ts:8` |
| M1 | semgrep harvey-prod-sourcemaps | `next.config.js:2` |
| M1 | semgrep harvey-prototype-pollution | `pages/api/settings.ts:7` |
| M1 | semgrep harvey-route-noauth | `pages/api/session.ts:5`, `pages/api/webhooks/inbound.ts:5` |
| M1 | semgrep harvey-select-star-pii | `pages/api/billing/invoice.ts:12`, `pages/api/tasks-export.ts:10`, `pages/api/tasks-export.ts:8` |
| M1 | semgrep harvey-server-action-noauth | `app/actions.ts:16`, `app/actions.ts:7` |
| M1 | semgrep harvey-serveractions-origin-wild | `next.config.js:18` |
| M1 | semgrep harvey-service-role-in-client | `components/AdminPanel.tsx:6` |
| M1 | semgrep harvey-sql-injection-template | `pages/api/search.ts:9` |
| M1 | semgrep harvey-ssrf-fetch | `app/api/fanout/route.ts:5`, `app/api/import-url/route.ts:6`, `app/api/sync/route.ts:7` |
| M1 | semgrep harvey-static-iv | `lib/security/tokens.ts:29` |
| M1 | semgrep harvey-tls-verify-disabled | `lib/security/network.ts:5` |
| M1 | semgrep harvey-token-in-webstorage | `lib/security/tokens.ts:41` |
| M1 | semgrep harvey-unchecked-mutation | `app/actions.ts:12`, `app/actions.ts:17`, `lib/billing/monthly-batches.ts:4`, `lib/billing/webhook-events.ts:13` (+4 more) |
| M1 | semgrep harvey-verbose-error | `pages/api/projects/sync.ts:11` |
| M1 | semgrep harvey-weak-hash-security | `lib/security/tokens.ts:35` |
| M1 | Static secret verified with no rotation-pair acceptance window | `pages/api/revalidate.ts:5` |
| M1 | Storage object path without a tenant prefix (cross-tenant object read/overwrite) | `pages/api/upload.ts:8` |
| M1 | storage.objects read policy open to anon (static) | `supabase/migrations/20260801000004_storage.sql:10 (storage.objects.exports_read_anon)` |
| M1 | Swallowed exception at auth/security boundary | `lib/auth/require-session.ts:8` |
| M1 | Swallowed exception at billing/payment boundary | `lib/billing/collect.ts:10` |
| M1 | Swallowed exception at request boundary | `app/api/sync/route.ts:9` |
| M1 | Tenant GUC set with SET rather than SET LOCAL, leaking across a pooled connection | `lib/db/tenant-context.ts:7` |
| M1 | Unauthenticated debug/admin route | `app/api/admin/metrics/route.ts` |
| M1 | Unknown/missing dependency license | `package.json (caniuse-lite@1.0.30001833)` |
| M1 | Unpinned dependency | `package-lock.json (third-party declaration ranges)`, `package.json` |
| M1 | Unscoped service-role UPDATE/DELETE (no WHERE) | `pages/api/profile/update.ts` |
| M1 | Upload to storage with no size/MIME limit | `pages/api/upload.ts` |
| M1 | USING(true) read policy on an M10-classified PII table (static) | `supabase/migrations/20260801000002_rls.sql:71` |
| M1 | Webhook signature decoded with the wrong encoding | `lib/billing/provider-signature.ts:8` |
| M3 | Hotspot and co-change coupling (needs the generated history, see Git history) | `lib/reports/monthly.ts`, `lib/reports/weekly.ts`, `lib/util/web.ts`; coupling of `app/actions.ts` with `lib/billing/webhook-events.ts` and the report modules |
| M3 | Input scope | `(repository-wide)` |
| M3 | Signal availability | `(repository-wide)` |
| M4 | Diverged clone (whole-repo) | `(repo-wide)` |
| M4 | Diverged security-path clone | `lib/auth/revoke-token.ts` (`revokeTokenFromConsole` is the copy that lost the owner check; planted). `app/api/projects/route.ts` with `app/api/stats/route.ts`, and `app/api/projects/[id]/tasks/route.ts` with `app/api/users/[id]/route.ts`, also pair *(incidental)* |
| M4 | Duplication | `(repo-wide)`, `lib/reports/monthly.ts:7-74` |
| M5 | AI comment phrasing | `lib/legacy/display-name.ts:1` |
| M5 | Ambiguous exception success | `lib/legacy/exceptions.ts:26`, `lib/rate-limit-store.ts:8` |
| M5 | Decorative emoji | `lib/legacy/boot.ts:2`, `lib/legacy/boot.ts:3` |
| M5 | Elision placeholder | `lib/legacy/build-parts.ts:3` |
| M5 | Else after return | `lib/legacy/classify.ts:2` |
| M5 | Empty catch | `lib/legacy/exceptions.ts:7` |
| M5 | Hardcoded provider identifier | `lib/legacy/endpoints.ts:2` |
| M5 | Log-only catch | `lib/legacy/exceptions.ts:14` |
| M5 | Narrating comment | `lib/legacy/load-tasks.ts:5`, `lib/legacy/load-tasks.ts:7` |
| M5 | Orphan TODO | `lib/legacy/payments-stub.ts:6`, `lib/legacy/reminders.ts:4`, `lib/legacy/reminders.ts:5`, `lib/legacy/reminders.ts:6` (+1 more) |
| M5 | Placeholder stub | `lib/legacy/payments-stub.ts:2`, `lib/legacy/payments-stub.ts:6` |
| M5 | Redundant boolean | `lib/legacy/flags.ts:2`, `lib/legacy/flags.ts:5` |
| M5 | Redundant JSDoc | `lib/legacy/set-name.ts:3` |
| M5 | Rethrow catch | `lib/legacy/save-wrapper.ts:6` |
| M5 | Single-call wrapper | `lib/legacy/checkout-discount.ts:7`, `lib/legacy/display-date.ts:5`, `lib/legacy/get-user.ts:3` |
| M5 | Single-use helper | `lib/billing/collect.ts:2`, `lib/cache.ts:16`, `lib/legacy/checkout-discount.ts:1`, `lib/tokens/revoke.ts:15` (+1 more) |
| M5 | Slop / dead code | `(repo-wide)`, `app/actions.ts`, `components/TenantBanner.tsx`, `components/ThemeProvider.tsx` (+20 more) |
| M5 | Type escape (`as any`) | `lib/legacy/casts.ts:7` |
| M5 | Type escape (double assertion) | `app/api/public/route.ts:11`, `lib/legacy/casts.ts:8` |
| M5 | Unexplained @ts-ignore | `lib/legacy/casts.ts:10` |
| M5 | Unreachable branch | `lib/legacy/status.ts:2` |
| M5 | Unused CSS selector | `styles/board.css:5`, `styles/board.css:9` |
| M5 | Unused import | `lib/legacy/display-date.ts:1`, `lib/legacy/display-date.ts:2` |
| M5 | Unused parameter | `lib/legacy/format-user.ts:1`, `lib/legacy/payments-stub.ts:1`, `lib/legacy/payments-stub.ts:5` |
| M6 | Indicator: array-unique via filter | `lib/util/data.ts:18` |
| M6 | Indicator: base64url conversion | `lib/util/formatting.ts:2` |
| M6 | Indicator: class-string merge | `components/StatusButton.tsx:9` |
| M6 | Indicator: clipboard via execCommand | `lib/util/web.ts:57` |
| M6 | Indicator: composite timestamp-random id | `lib/util/data.ts:2` |
| M6 | Indicator: cookie parsing | `lib/util/web.ts:2` |
| M6 | Indicator: cookie serialization | `lib/util/web.ts:10` |
| M6 | Indicator: currency formatting | `lib/util/formatting.ts:6` |
| M6 | Indicator: email-shape regex | `lib/util/web.ts:61` |
| M6 | Indicator: env JSON parsing | `lib/util/web.ts:67` |
| M6 | Indicator: fetch timeout via Promise.race | `lib/util/web.ts:33` |
| M6 | Indicator: hand-rolled ErrorBoundary | `components/ErrorBoundary.tsx:5` |
| M6 | Indicator: JSON deep-equal | `lib/util/data.ts:30` |
| M6 | Indicator: JWT decode by hand | `lib/util/web.ts:70` |
| M6 | Indicator: manual date formatting | `lib/util/formatting.ts:16` |
| M6 | Indicator: manual pagination offset | `lib/util/data.ts:52` |
| M6 | Indicator: markdown-to-HTML by regex | `lib/util/formatting.ts:28` |
| M6 | Indicator: MIME-type lookup table | `lib/util/formatting.ts:34` |
| M6 | Indicator: month/day-name array | `lib/util/formatting.ts:25` |
| M6 | Indicator: nested-path get via split/reduce | `lib/util/data.ts:43` |
| M6 | Indicator: non-crypto string hash | `lib/util/data.ts:36` |
| M6 | Indicator: placeholder-template id | `lib/util/data.ts:10` |
| M6 | Indicator: query-string building | `lib/util/web.ts:23` |
| M6 | Indicator: query-string parsing | `lib/util/web.ts:15` |
| M6 | Indicator: random-comparator shuffle | `lib/util/data.ts:26` |
| M6 | Indicator: random-string id | `lib/security/tokens.ts:19`, `lib/util/data.ts:6` |
| M6 | Indicator: raw-millisecond date math | `lib/util/formatting.ts:12`, `lib/util/formatting.ts:9` |
| M6 | Indicator: retry/backoff loop | `lib/util/web.ts:41` |
| M6 | Indicator: storage object URL concat | `lib/util/web.ts:29` |
| M6 | Indicator: thousands-separator regex | `lib/util/formatting.ts:20` |
| M6 | Indicator: zero-pad via slice | `lib/util/formatting.ts:23` |
| M7 | Await in loop (N+1) | `lib/jobs/import-inbound.ts:7`, `lib/perf.ts:26` |
| M7 | Blocking sync I/O in request handler | `app/api/diagnostics/route.ts:7`, `pages/api/files/download.ts:10` |
| M7 | Client fetch in useEffect | `components/ProfileCard.tsx:9`, `components/StatsPanel.tsx:10` |
| M7 | Fetch in middleware hot path | `middleware.ts:18` |
| M7 | Heavy import in client bundle | `components/BurndownChart.tsx:3` |
| M7 | JSON deep-clone | `lib/perf.ts:41` |
| M7 | Missing hook dependencies | `components/ProfileCard.tsx:12` |
| M7 | Nested-loop join | `lib/perf.ts:36` |
| M7 | Raw <img> instead of next/image | `components/Hero.tsx:4` |
| M7 | Sort in render body | `components/Leaderboard.tsx:9` |
| M7 | State sprawl | `components/SettingsPanel.tsx:5` |
| M7 | Unbounded select | `lib/perf.ts:48`, `pages/api/billing/invoice.ts:11`, `pages/api/tasks-export.ts:6` |
| M7 | Whole-library import | `lib/perf.ts:1`, `lib/perf.ts:2` |
| M8 | Assertion-free test | `tests/weak/report.assertionfree.test.ts:5`, `tests/weak/report.assertionfree.test.ts:9` |
| M8 | Asserts response shape, not business values | `tests/weak/orders-route.shapeonly.test.ts:8` |
| M8 | Call-count-only test | `tests/weak/audit.callcount.test.ts:8` |
| M8 | Denial/boundary path untested | `components/RoleBadge.tsx`, `components/RoleGate.tsx`, `lib/auth/can-delete.ts`, `lib/auth/session.ts` (+3 more) |
| M8 | Mock of the subject under test | `tests/weak/get-user.mocksubject.test.ts:4` |
| M8 | Production-independent assertion | `tests/weak/smoke.vacuous.test.ts:6` |
| M8 | Snapshot-only test | `tests/weak/banner.snapshot.test.ts:5`, `tests/weak/banner.snapshot.test.ts:9` |
| M8 | Tautological assertion | `tests/weak/totals.tautological.test.ts:7` |
| M8 | Tenant-isolation test mocks the DB client | `tests/weak/tenant-isolation.test.ts:11`, `tests/weak/tenant-isolation.test.ts:16` |
| M8 | Unrestored vi.spyOn | `tests/weak/spy-and-hoist.test.ts:8` |
| M8 | Vacuous test (executes code, kills zero mutants) | `tests/weak/report.assertionfree.test.ts`, `tests/weak/smoke.vacuous.test.ts`, `tests/weak/totals.tautological.test.ts` |
| M8 | vi.hoisted misuse | `tests/weak/spy-and-hoist.test.ts:4` |
| M9 | Accidental dynamic rendering | `app/feed/page.tsx:5`, `app/search/page.tsx` |
| M9 | Conflicting route segment config | `app/reports/page.tsx:3` |
| M9 | Cross-user cache bleed | `app/api/invoices-export/route.ts` |
| M9 | Data-fetching waterfall | `app/api/admin/metrics/route.ts:9` |
| M9 | Data-fetching waterfall — scope | `(whole target)` |
| M9 | Missing server-only guard | `lib/server/admin-client.ts:1` |
| M9 | Missing Suspense boundary | `app/feed/page.tsx`, `app/search/page.tsx` |
| M9 | Server Action missing input validation | `app/actions.ts:16`, `app/actions.ts:7` |
| M9 | Server→client data leak | `app/dashboard/page.tsx:9` |
| M9 | SSR-only API misuse | `app/viewport/page.tsx:5` |
| M9 | Unbounded/self-calling route or edge fn | `app/api/spin/route.ts:6` |
| M9 | Uncapped retry/fan-out | `app/api/fanout/route.ts:5`, `app/api/sync/route.ts:5` |
| M9 | Uncapped retry/fan-out — scope | `(whole target)` |
| M9 | Unsafe/missing cache config | `app/admin/members/page.tsx`, `app/dashboard/page.tsx`, `app/posts/page.tsx` |
| M10 | Data classification (PII/PHI/PCI) | `comments`, `counters`, `device_pings`, `employee_health` (+6 more) |
| M10 | PII/PHI/PCI protection | `(engagement-wide)` |

Rows for `Known-vulnerable dependency` (pinned `lodash@4.17.11` and the end-of-life `next@14.2.35`), `Module has no mutation test coverage` (M8) and the coverage and scope rows are produced by the run too; they are counted, not listed.

## Planted kinds that need a live or paid tier

A source-tier run does not produce these, and the audit says so as `requires-live-run` or as a tier that did not run; phase B
runs them against the local Supabase stack (`supabase start -x vector,logflare`, then `dynamic-validate --execute`) or
through the paid review tier.

| Module | Kind | Where it is planted | Tier that produces it |
|---|---|---|---|
| M1 | Webhook replay (valid signature accepted again) | `pages/api/webhooks/billing.ts`, `lib/billing/webhook-events.ts` | M2 dynamic |
| M1 | Cross-tenant object read, confirmed (BOLA) | `pages/api/orders.ts`, `app/api/orders/[id]/route.ts`, `pages/api/billing/invoice.ts` | M2 dynamic |
| M1 | Counter race (lost updates under concurrency) | `pages/api/projects/counter.ts` | M2 dynamic |
| M1 | Client-chosen payment amount, confirmed | `pages/api/checkout.ts` | M2 dynamic |
| M1 | Upload with no size or type limit, confirmed | `pages/api/upload.ts` | M2 dynamic |
| M1 | SQL injection, command injection, SSRF and reflected XSS, exploited | `pages/api/search.ts`, `app/api/diagnostics/route.ts`, `app/api/import-url/route.ts`, `pages/api/echo.ts` | M2 dynamic |
| M1 | Missing auth rate limit, account enumeration, host-header reset poisoning, session lifecycle | `pages/api/auth/login.ts`, `pages/api/auth/magic-link.ts`, `lib/reset-link.ts`, `pages/api/session.ts` | M2 dynamic |
| M1 | Which routes the sole `/admin` middleware leaves open | `middleware.ts`, `app/admin/members/page.tsx` | semantic (LLM) tier; the source tier reports it as not judged (`M1-MWSOLE-01`) |
| M1 | Authorization and business-logic review of the remaining routes | `app/api/**`, `pages/api/**` | semantic (LLM) tier |
| M2 | Every M2 module | the running app | `requires-live-run` at source tier by design |
| M6 | Triage verdicts on each indicator (which are real reinventions, and the replacement) | `lib/util/*.ts`, `components/*.tsx` | paid M6 triage |
| M7 | Database advisors, Lighthouse and Core Web Vitals, capacity | `supabase/`, the running app | connected, local build and Lighthouse, and capacity tiers |
| M10 | Effective column grants and row policies, and whether masking holds | `supabase/migrations/*.sql` | connected catalog evidence |

## Not planted, with the reason

A kind Harvey can report that this app does not carry, so a reader does not mistake an absence for a miss.

| Kind | Why it is not planted |
|---|---|
| Known-malicious, typosquatted or copyleft dependencies | Planting one installs real malware or a hostile package into every checkout. |
| CI workflow kinds | `.github/**` is a supervised path, and a nested workflow file would never run. |
| `.env*` files | A `.env*` path is a supervised pattern. The committed credentials sit in `lib/config.ts` and `deploy/build-vars.txt` instead, and a history-only one comes from the history script. |
| Express-only kinds (X-Powered-By, the pg `res.json` exposure) | The app is not an Express server. |
| Prisma, Drizzle, Kysely, TypeORM, Sequelize, Knex and Mongoose kinds | The app uses Supabase and `pg`. |
| Vite-only and non-JavaScript language kinds | The app is TypeScript on Next.js only; the language-coverage rows report what a non-JS tree would. |
| M7 classes gated on React Compiler (context value, inline prop, index key) | They fire only with React Compiler enabled, and the app does not enable it. |
| Unoptimized barrel import | Fires only on Next versions below 13.5. |

## Measured source-tier run

```bash
node targets/sample-app/scripts/materialize-history.mjs "$TMPDIR/tideboard-history"
(cd "$TMPDIR/tideboard-history" && npm ci)
tools/harvey-tsx src/cli/run-audit.ts "$TMPDIR/tideboard-history" --findings-out findings.json
```

At source tier, on the generated history directory: M3, M4, M5, M8 and M9 report `ran`. M1, M6, M7 and M10 report
`partial`, each naming the tier that lifts it (semantic and live tiers for M1, paid triage for M6, connected, Lighthouse and
capacity tiers for M7, connected catalog evidence for M10). M2 reports `requires-live-run`. The table rows above come from
the same app run in place (`run-audit targets/sample-app`), where M3 sees only the repository's own recent commits.

## Git history

`scripts/materialize-history.mjs <dir> [--end YYYY-MM-DD]` writes the app into a fresh repository with 13 commits by three
fixed authors, six days apart, the last on the end date (today unless given). The hotspot analysis reads only the last 90
days of churn, so a history fixed in the past ranks nothing; the same end date always gives the same commit ids. It gives M3
hotspots and co-change coupling, and files with one author. It also commits a synthetic `.env.production` early and removes
it a few commits later, so `git log -S` finds it and the working tree does not. **The audit does not report that planted
secret:** the history pass runs TruffleHog with `--only-verified`, and a synthetic credential cannot verify against a
provider, which is the property that keeps it safe. A reported history-only secret would need a live, verifiable credential,
which this app will not carry.

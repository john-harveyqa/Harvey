# ANSWER-KEY — Tideboard sample app

This app is **deliberately vulnerable and deliberately untidy**. Every defect below is planted on purpose so a Harvey
audit has something of each kind to find, across all ten modules (M1 to M10, equal weight: an M4 clone or an M8 weak test
is as much a part of the deliverable as an M1 authorization gap). It is the answer key for the public sample report
(GitLab #2984); the form follows `targets/calibration/GROUND-TRUTH.md`. All credentials, keys, hosts and addresses are
synthetic placeholders.

Tenants own projects, tasks, invoices, orders and subscriptions. Roles are `owner`, `admin` and `member`.

## How to read this key

The tables below list every kind Harvey can produce, in groups: **produced** by a source-tier run at a place of the app (with
`file:line`), **reported at the repository level** (the finding names the repository, not a place of the app, so it
is a disclosure, not a located plant), needing a **live stack, a paid tier or a connected catalog**, **planted but not
produced** by a source-tier run (with the reason), and **not planted** (by family, with the reason). A last table lists
the labels of findings the registries do not enumerate (stock Semgrep rules, per-run rows), each with the file that
writes it. They are generated from a measured run of this head and from the registries
(`tools/harvey-tsx src/cli/sample-app-key.ts`), never typed by hand. A finding counts as an instance of a kind only when its
label equals the kind's identity (a template or wildcard kind is matched whole); a finding with no label matches nothing.
`src/sample-app-key.test.ts` fails when a `file:line` here does not exist, when a kind is in no table, when a finding label
no kind or reason accounts for is left over, when a produced row points at no place of the app, or when a source file
declares a plant that no row names. A kind marked as produced may include things the app does by construction (an unpinned
dependency range, an environment read) rather than a planted defect. Line numbers are the source of truth for the
recorded run; regenerate after changing the app.

## Kind tables

Every kind Harvey can produce (the Semgrep rules, the mechanical registry's taxonomies, the detectors' own taxonomies and the
M10 classifier rows) is in exactly one table below, and `src/sample-app-key.test.ts` fails when one is in none.

## Plants a connected run reports at the live object

A connected-tier run reads the database the migrations built, so it reports these plants at the object it found (`extension: pg_net`,
a realtime table) and not at the line of the migration that creates them. They are planted in
`supabase/migrations/20260802000001_ops_and_extensions.sql`: `pg_net` is enabled (line 50), `pg_graphql` is installed (line 49) and
row-level security on `realtime.messages` is switched off (line 53). The kinds are `M1|tax:Dangerous extension enabled`,
`M1|tax:pg_graphql introspection enabled in production` and `M1|tax:Realtime channel lacks authorization`.

## Compose plants (GitLab #3139)

`deploy/docker-compose.yml`, `deploy/docker-compose.data.yml` and `deploy/docker-compose.tools.yml` carry one planted example of each of the eleven kinds of
Harvey's Compose check (GitLab #3102), next to services that are written correctly, so the sample shows what the check
reports and what it leaves alone. Harvey only reads these files; nothing starts them (see the README). The kinds are keyed
in the tables below as planted, not produced: the recorded run predates the files, and the public sample is captured again
under GitLab #3033. Expected severities are the producer's, measured on a source-tier run of this tree on 2026-12-19.

| Kind | File and line | Severity | Clean twin beside it |
|---|---|---|---|
| Compose service runs as root (official image, no `user:`) | `deploy/docker-compose.yml:6` | Low | `db` and `cache` set `user: "999:999"` (`deploy/docker-compose.data.yml:6`, `deploy/docker-compose.data.yml:18`) |
| Compose service runs as root (`user: root`) | `deploy/docker-compose.data.yml:24` | Low | the same (`deploy/docker-compose.data.yml:6`) |
| Compose service sets a credential inline in environment | `deploy/docker-compose.data.yml:10` | Medium | `SMTP_PASSWORD: ${SMTP_PASSWORD}` at `deploy/docker-compose.data.yml:27` |
| Compose service publishes a data-store or admin port on all interfaces | `deploy/docker-compose.data.yml:12` | Medium | Redis on `127.0.0.1` at `deploy/docker-compose.data.yml:20` |
| Compose service image uses a mutable tag | `deploy/docker-compose.data.yml:23` | Low | `postgres:16.4` (`deploy/docker-compose.data.yml:5`) and `redis:7.4.1` (`deploy/docker-compose.data.yml:17`) are pinned |
| Compose service mounts the container engine socket | `deploy/docker-compose.tools.yml:11` | High | `/etc/localtime` read-only at `deploy/docker-compose.tools.yml:12` |
| Compose service shares a host namespace (network and PID) | `deploy/docker-compose.tools.yml:18` | High | none |
| Compose service mounts a sensitive host path (`/proc`, `/sys`, read-only) | `deploy/docker-compose.tools.yml:20` | Medium | none |
| Compose service runs a privileged container | `deploy/docker-compose.tools.yml:26` | High | the worker's `cap_drop: [ALL]` at `deploy/docker-compose.data.yml:28` |
| Compose service adds a dangerous Linux capability (`SYS_ADMIN`) | `deploy/docker-compose.tools.yml:28` | High | none |
| Compose service disables container confinement (`seccomp:unconfined`) | `deploy/docker-compose.tools.yml:30` | Medium | none |

The inline credential is an obviously synthetic literal on purpose. A source-tier run adds no secret-scan row for it, so the
plant is reported once, in the Compose category (not graded), and not twice. If a secret scanner ever reports it too, that
line is delivered twice, once graded as a secret and once as Compose (de-duplication is GitLab #3149). The same run also
writes `COMPOSE-SCOPE-00` (an Info row: three Compose files share the `deploy` directory, so values one file overrides in another
are judged where each is written) and `INFRA-SCOPE-00`, and adds no finding of any other module.

<!-- BEGIN GENERATED KEY TABLES -->
Generated by `tools/harvey-tsx src/cli/sample-app-key.ts` from a source-tier run measured on 2026-12-15 and from the registries; do not edit by hand.

### Produced by a source-tier run

| Module | Kind | Where |
|---|---|---|
| M1 | semgrep:harvey-aead-decipher-no-final | `lib/aead-nofinal.js:9` |
| M1 | semgrep:harvey-argument-injection | `pages/api/git-clone.js:9`, `pages/api/thumbnail.js:7` |
| M1 | semgrep:harvey-auth-admin-in-client | `components/AdminUsersClient.jsx:10` |
| M1 | semgrep:harvey-authed-no-role-check | `app/api/admin/revenue/route.ts:10` |
| M1 | semgrep:harvey-client-trusted-price | `pages/api/checkout.ts:16` |
| M1 | semgrep:harvey-code-injection-eval | `pages/api/calc.ts:7` |
| M1 | semgrep:harvey-code-injection-eval-client-url | `client-url-source/eval-client.ts:7` |
| M1 | semgrep:harvey-command-injection | `app/api/ar-attrib-cmd/route.ts:17`, `app/api/diagnostics/route.ts:7` |
| M1 | semgrep:harvey-cookie-insecure | `pages/api/session.ts:7` |
| M1 | semgrep:harvey-cookie-insecure-express | `pages/api/cookie-express-only-httponly.js:2`, `pages/api/cookie-express-only-samesite.js:2`, `pages/api/cookie-express.js:7` |
| M1 | semgrep:harvey-cookie-insecure-express-httponly | `pages/api/cookie-express-only-samesite.js:2`, `pages/api/cookie-express-only-secure.js:2`, `pages/api/cookie-express.js:7` |
| M1 | semgrep:harvey-cookie-insecure-express-samesite | `pages/api/cookie-express-only-httponly.js:2`, `pages/api/cookie-express-only-secure.js:2`, `pages/api/cookie-express.js:7` |
| M1 | semgrep:harvey-cors-reflected-origin | `pages/api/cors-echo.ts:6` |
| M1 | semgrep:harvey-cors-reflected-origin-object | `app/api/ar-cors-reflected/route.ts:11`, `app/api/public/route.ts:7` |
| M1 | semgrep:harvey-crlf-header-injection | `pages/api/cors-echo.ts:6`, `pages/api/session.ts:7` |
| M1 | semgrep:harvey-cron-no-secret | `pages/api/cron/rollup.ts:7` |
| M1 | semgrep:harvey-crypto-createcipher | `lib/cipher-noiv.js:9` |
| M1 | semgrep:harvey-crypto-pseudorandombytes | `lib/pseudorandom.js:8` |
| M1 | semgrep:harvey-csp-nonce-constant | `lib/csp/nonce.ts:4` |
| M1 | semgrep:harvey-csp-unsafe-inline | `lib/security-headers.js:9` |
| M1 | semgrep:harvey-csrf-missing | `app/actions.ts:16`, `app/actions.ts:7` |
| M1 | semgrep:harvey-csv-formula-injection | `pages/api/csv-export.js:9` |
| M1 | semgrep:harvey-csv-formula-injection-client-url | `client-url-source/csv-papaparse-client.ts:8` |
| M1 | semgrep:harvey-dangerously-allow-browser | `lib/openaiBrowser.ts:6` |
| M1 | semgrep:harvey-dangerously-set-inner-html | `pages/api/preview-html.tsx:6` |
| M1 | semgrep:harvey-dangerously-set-inner-html-prop | `app/posts/[id]/page.tsx:8`, `components/profile/ServerStateDocument.tsx:10`, `pages/api/preview-html.tsx:6` |
| M1 | semgrep:harvey-dangerously-set-inner-html-stored | `app/posts/[id]/page.tsx:8`, `components/profile/ServerStateDocument.tsx:10` |
| M1 | semgrep:harvey-db-error-disclosure | `pages/api/register.js:8`, `pages/api/tasks-export.ts:8` |
| M1 | semgrep:harvey-document-write | `components/Embed.jsx:9` |
| M1 | semgrep:harvey-dom-innerhtml | `components/Widget.jsx:11` |
| M1 | semgrep:harvey-dynamic-dispatch | `pages/api/actions.ts:10` |
| M1 | semgrep:harvey-dynamic-require | `pages/api/plugin.js:4` |
| M1 | semgrep:harvey-edgefn-secret-fallback | `supabase/functions/send-digest/index.ts:3` |
| M1 | semgrep:harvey-fail-open | `lib/rate-limit-store.ts:5` |
| M1 | semgrep:harvey-gcm-no-authtaglength | `lib/gcm-notag.js:8` |
| M1 | semgrep:harvey-hmac-hardcoded-key | `lib/security/tokens.ts:24` |
| M1 | semgrep:harvey-href-js-url | `components/AnchorLink.jsx:9` |
| M1 | semgrep:harvey-html-template-literal | `pages/api/echo.ts:7` |
| M1 | semgrep:harvey-idor-param | `app/api/orders/[id]/route.ts:6`, `app/documents/[id]/page.tsx:9` |
| M1 | semgrep:harvey-img-remotepatterns-wild | `next.config.js:14` |
| M1 | semgrep:harvey-incomplete-sanitize | `lib/sanitize-bad.js:5` |
| M1 | semgrep:harvey-insecure-random-token | `lib/security/tokens.ts:19` |
| M1 | semgrep:harvey-insecure-ws-url | `lib/ws-client.js:6` |
| M1 | semgrep:harvey-internal-state-response | `app/api/ar-debug-env/route.ts:15` |
| M1 | semgrep:harvey-isr-revalidate-nosecret | `pages/api/isr-rebuild.js:7` |
| M1 | semgrep:harvey-json-state-injection | `components/profile/ServerStateDocument.tsx:10` |
| M1 | semgrep:harvey-jsx-prop-allowlist-admits-type | `components/profile/InlineTypeField.tsx:12`, `components/profile/InlineTypeField.tsx:21` |
| M1 | semgrep:harvey-jsx-prop-spread-injection | `app/documents/[id]/page.tsx:10`, `components/profile/ProfileForm.tsx:11` |
| M1 | semgrep:harvey-jwt-decode-noverify | `lib/security/claims.ts:5` |
| M1 | semgrep:harvey-jwt-decode-render | `components/RoleBadge.tsx:7` |
| M1 | semgrep:harvey-jwt-ignore-exp | `lib/jwt-ignore-exp.js:8` |
| M1 | semgrep:harvey-jwt-none-alg | `lib/security/tokens.ts:14` |
| M1 | semgrep:harvey-jwt-sign-noexpiry | `lib/security/tokens.ts:9` |
| M1 | semgrep:harvey-jwt-verify-noalg | `lib/jwt-verify-noalg.js:8` |
| M1 | semgrep:harvey-ldap-injection | `pages/api/ldap-lookup.js:21` |
| M1 | semgrep:harvey-lib-code-injection | `lib/lib-exec-runner.js:13` |
| M1 | semgrep:harvey-lib-command-injection | `lib/lib-exec-runner.js:7` |
| M1 | semgrep:harvey-lib-path-traversal | `lib/unzip.js:11` |
| M1 | semgrep:harvey-log-injection | `app/api/ar-src-log/route.ts:5`, `pages/api/track.js:7` |
| M1 | semgrep:harvey-mass-assignment | `app/api/notes/route.ts:9`, `pages/api/profile/settings.ts:9` |
| M1 | semgrep:harvey-mass-assignment-bare | `app/api/ar-mass-bare/route.ts:13` |
| M1 | semgrep:harvey-missing-frame-options | `next.config.js:25` |
| M1 | semgrep:harvey-missing-hsts | `next.config.js:25` |
| M1 | semgrep:harvey-missing-nosniff | `next.config.js:25` |
| M1 | semgrep:harvey-missing-server-only | `lib/billing/provider-signature.ts:6`, `lib/security/tokens.ts:5`, `lib/server/admin-client.ts:1`, `lib/supabase/admin.ts:6` (+4 more) |
| M1 | semgrep:harvey-missing-sri | `components/CdnScript.jsx:6` |
| M1 | semgrep:harvey-next-dev-pm2-production | `deploy/ecosystem.config.js:8` |
| M1 | semgrep:harvey-next-dev-production-command | `deploy/docker-compose.yml:8` |
| M1 | semgrep:harvey-nextconfig-env-secret | `next.config.js:10` |
| M1 | semgrep:harvey-node-env-not-prod | `lib/env.js:4` |
| M1 | semgrep:harvey-node-secret-fallback | `components/AdminPanel.tsx:6`, `lib/security/tokens.ts:5`, `lib/signed-url-ttl.js:3`, `lib/supabase/admin.ts:6` (+1 more) |
| M1 | semgrep:harvey-nosql-injection | `pages/api/nosql-find.js:8` |
| M1 | semgrep:harvey-open-redirect | `pages/api/redirect.ts:9` |
| M1 | semgrep:harvey-open-url-sink | `components/LocationNav.jsx:10` |
| M1 | semgrep:harvey-path-traversal | `app/api/ar-src-path/route.ts:10`, `pages/api/files/download.ts:10`, `pages/api/upload.ts:8` |
| M1 | semgrep:harvey-permissive-cors | `pages/api/data.js:5` |
| M1 | semgrep:harvey-permissive-cors-bare | `pages/api/public-feed.ts:6` |
| M1 | semgrep:harvey-pg-ssl-disabled | `lib/security/network.ts:9` |
| M1 | semgrep:harvey-plaintext-password | `pages/api/register.js:7` |
| M1 | semgrep:harvey-postgrest-filter-injection | `pages/api/find.ts:8` |
| M1 | semgrep:harvey-postmessage-no-origin | `components/MessageListener.jsx:9` |
| M1 | semgrep:harvey-postmessage-wildcard | `components/PostMessageWild.jsx:6` |
| M1 | semgrep:harvey-prod-sourcemaps | `next.config.js:2` |
| M1 | semgrep:harvey-prototype-pollution | `pages/api/settings.ts:7` |
| M1 | semgrep:harvey-public-bucket | `lib/storage/seed-public-bucket.js:9` |
| M1 | semgrep:harvey-redos | `lib/parse.js:4` |
| M1 | semgrep:harvey-redos-literal | `lib/validation/email-pattern.ts:11`, `lib/validation/email-pattern.ts:4` |
| M1 | semgrep:harvey-route-noauth | `pages/api/admin/reset.js:6`, `pages/api/payouts/claim.js:6`, `pages/api/promote.js:5`, `pages/api/register.js:6` (+2 more) |
| M1 | semgrep:harvey-route-revalidate-no-caller-check | `app/api/revalidate-open/route.ts:11`, `app/api/revalidate-open/route.ts:12` |
| M1 | semgrep:harvey-secret-in-url-param | `lib/weather.js:5` |
| M1 | semgrep:harvey-select-star-pii | `pages/api/billing/invoice.ts:12`, `pages/api/tasks-export.ts:10`, `pages/api/tasks-export.ts:8` |
| M1 | semgrep:harvey-sensitive-response-cached | `pages/api/my-balance.ts:6` |
| M1 | semgrep:harvey-server-action-noauth | `app/actions.ts:16`, `app/actions.ts:7` |
| M1 | semgrep:harvey-server-client-leak | `app/documents/[id]/page.tsx:9` |
| M1 | semgrep:harvey-serveractions-origin-env | `deploy/server-actions-env.config.js:8` |
| M1 | semgrep:harvey-serveractions-origin-wild | `next.config.js:18` |
| M1 | semgrep:harvey-service-role-in-client | `components/AdminPanel.tsx:6` |
| M1 | semgrep:harvey-set-attribute-xss | `components/ImgAttr.jsx:12` |
| M1 | semgrep:harvey-signed-url-ttl | `lib/signed-url-ttl.js:11` |
| M1 | semgrep:harvey-spawn-shell-true | `pages/api/thumbnail.js:7` |
| M1 | semgrep:harvey-sql-injection-rpc | `pages/api/report.js:10` |
| M1 | semgrep:harvey-sql-injection-template | `pages/api/search.ts:9` |
| M1 | semgrep:harvey-ssrf-fetch | `app/api/fanout/route.ts:7`, `app/api/import-url/route.ts:7`, `app/api/sync/route.ts:7` |
| M1 | semgrep:harvey-static-iv | `lib/security/tokens.ts:29` |
| M1 | semgrep:harvey-template-autoescape-off | `lib/render-template.js:7` |
| M1 | semgrep:harvey-template-injection | `pages/api/render.js:7` |
| M1 | semgrep:harvey-tls-verify-disabled | `lib/security/network.ts:5` |
| M1 | semgrep:harvey-token-in-webstorage | `lib/security/tokens.ts:41` |
| M1 | semgrep:harvey-unchecked-mutation | `app/actions.ts:12`, `app/actions.ts:17`, `lib/billing/monthly-batches.ts:4`, `lib/billing/webhook-events.ts:14` (+7 more) |
| M1 | semgrep:harvey-unsafe-deserialization | `pages/api/import.js:7` |
| M1 | semgrep:harvey-unvalidated-resource-origin | `components/profile/WidgetFrame.tsx:20`, `components/profile/WidgetFrame.tsx:26` |
| M1 | semgrep:harvey-verbose-error | `app/api/ar-debug-env/route.ts:15`, `app/api/notes/route.ts:10`, `pages/api/projects/sync.ts:11` |
| M1 | semgrep:harvey-vm-unsafe-sandbox | `lib/rules/evaluate-rule.ts:7` |
| M1 | semgrep:harvey-void-async | `pages/api/receipt.js:12` |
| M1 | semgrep:harvey-weak-cipher | `lib/crypto.js:8` |
| M1 | semgrep:harvey-weak-hash-security | `lib/security/tokens.ts:35` |
| M1 | semgrep:harvey-xpath-injection | `pages/api/xpath-lookup.js:11` |
| M1 | semgrep:harvey-xxe | `pages/api/xml.js:6` |
| M1 | semgrep:harvey-xxe-parse | `pages/api/xxe-parse.js:8` |
| M1 | semgrep:harvey-zero-row-update | `pages/api/payouts/claim.js:7` |
| M1 | semgrep:harvey-zip-slip | `lib/unzip.js:11` |
| M1 | tax:App code reads a column the migrations dropped | `lib/quotes/list-quotes.ts:6` |
| M1 | tax:Audit log entry without a tenant discriminator | `lib/audit.ts:5` |
| M1 | tax:Authz decision from client-controlled input | `pages/api/promote.js` |
| M1 | tax:Batch send stamped after dispatch instead of claimed before | `lib/reminders/fire-reminders.ts:10` |
| M1 | tax:Browser-only sanitizer in a server-rendered component | `components/ArticleBody.tsx:10` |
| M1 | tax:Cache key without a tenant discriminator (cross-tenant cache poisoning) | `lib/cache.ts:13` |
| M1 | tax:Client-side authorization decision | `components/RoleGate.tsx`, `lib/auth/session.ts` |
| M1 | tax:Client-supplied payment amount trusted by server | `pages/api/checkout.ts` |
| M1 | tax:Committed credential* | `lib/config.ts:6`, `lib/config.ts:9`, `lib/serviceRoleKeyStore.ts:5` |
| M1 | tax:Coverage — * | `package.json` |
| M1 | tax:Coverage — dependency license not assessed | `package.json` |
| M1 | tax:Coverage — dependency metadata assessment | `package.json` |
| M1 | tax:Edge Function verify_jwt disabled | `supabase/config.toml:37` |
| M1 | tax:Email confirmation disabled | `supabase/config.toml:33` |
| M1 | tax:Env var declared in env schema but never read | `lib/util/web.ts:1` |
| M1 | tax:Env var read but not declared in env schema | `app/feed/page.tsx:9`, `components/AdminPanel.tsx:6`, `deploy/server-actions-env.config.js:8`, `lib/billing/provider-signature.ts:6` (+14 more) |
| M1 | tax:EventEmitter emits 'error' with no registered listener | `lib/jobs/job-events.ts:11` |
| M1 | tax:Excessive data exposure: res.json(...)* | `pages/api/my-balance.ts:9` |
| M1 | tax:External send without a deterministic idempotency key | `inngest/functions/charge-booking.ts:10`, `inngest/functions/charge-booking.ts:6` |
| M1 | tax:GitHub Actions workflow grants write-all token permissions | `.github/workflows/preview.yml:11` |
| M1 | tax:Host header trusted in URL construction | `lib/reset-link.ts` |
| M1 | tax:Idempotency row written before the dispatched handler | `lib/billing/webhook-events.ts:14` |
| M1 | tax:In-memory rate limiter (per-instance, resets on cold start) | `lib/rate-limit.ts` |
| M1 | tax:Inbound webhook with no signature verification | `pages/api/webhooks/inbound.ts` |
| M1 | tax:Install lifecycle script (dependency) | `package-lock.json (resolved tree)` |
| M1 | tax:Known-vulnerable dependency | `package-lock.json (@vitest/mocker@3.2.7)`, `package-lock.json (lodash@4.17.11)`, `package-lock.json (minimatch@10.2.6)`, `package-lock.json (next@14.2.35)` (+7 more) |
| M1 | tax:Leftover-auth grep | `pages/api/admin/reset.js` |
| M1 | tax:M1 — ${noun} missing authorization check | `app/actions.ts:12` |
| M1 | tax:M1 — Authorization enforced only by a client-side conditional render | `app/admin/page.tsx:14` |
| M1 | tax:M1 — Hardcoded tenant identifier at client/request boundary | `components/TenantBanner.tsx:4` |
| M1 | tax:M1 — Multi-tenant security | `supabase/migrations/`, `supabase/migrations/20260801000002_rls.sql:29 (public.profiles.profiles_select_self)`, `supabase/migrations/20260801000002_rls.sql:38 (public.tasks.tasks_select_all)`, `supabase/migrations/20260801000002_rls.sql:43 (public.invoices.invoices_select_authenticated)` (+1 more) |
| M1 | tax:M1 — SSRF via an uncurated cross-file fetch wrapper | `app/api/dl-ssrf/route.ts:10` |
| M1 | tax:M1 — Swallowed exception at auth/security boundary | `lib/auth/require-session.ts:8` |
| M1 | tax:M1 — Swallowed exception at billing/payment boundary | `lib/billing/collect.ts:10` |
| M1 | tax:M1 — Swallowed exception at request boundary | `app/api/sync/route.ts:9` |
| M1 | tax:Migration disables RLS on a public table (static) | `supabase/migrations/20260801000005_hotfix.sql:2` |
| M1 | tax:Migration table without RLS (static) | `supabase/migrations/20260801000001_schema.sql:100`, `supabase/migrations/20260801000001_schema.sql:77`, `supabase/migrations/20260801000001_schema.sql:88`, `supabase/migrations/20260801000001_schema.sql:94` |
| M1 | tax:Missing rate limit on auth endpoint | `pages/api/auth/login.ts`, `pages/api/register.js` |
| M1 | tax:Missing security headers | `next.config.js`, `public/_headers` |
| M1 | tax:Non-atomic read-modify-write race condition | `pages/api/projects/counter.ts:15` |
| M1 | tax:Object-level authorization gap across a module boundary | `pages/api/orders.ts:9` |
| M1 | tax:Object-level authorization gap: client-supplied owner id scopes the query | `pages/api/billing/invoice.ts:11` |
| M1 | tax:Object-level authorization gap: tenant predicate populated from the request | `pages/api/billing/invoice.ts:11`, `pages/api/webhooks/inbound.ts:7` |
| M1 | tax:Open signup enabled | `supabase/config.toml:26` |
| M1 | tax:Possible committed credential | `app/internal/page.tsx:49`, `deploy/build-vars.txt:3`, `lib/config.ts:13`, `lib/config.ts:4` (+2 more) |
| M1 | tax:Possible typosquat/slopsquat | `package-lock.json (vasync)` |
| M1 | tax:Public storage bucket declared in migration SQL (static) | `supabase/migrations/20260801000004_storage.sql:3` |
| M1 | tax:Quota gate consumed across a loop without re-reading | `lib/billing/monthly-batches.ts:12` |
| M1 | tax:RLS enabled without FORCE — owner bypasses policies (static) | `supabase/migrations/20260801000002_rls.sql:15` |
| M1 | tax:RLS policy set grants a write with no read policy (static permission matrix) | `supabase/migrations/20260801000002_rls.sql:75` |
| M1 | tax:Request body accumulated with no size limit | `pages/api/ops/ingest.ts:8` |
| M1 | tax:Role with BYPASSRLS defeats row-level security (static) | `supabase/migrations/20260801000003_functions.sql:28` |
| M1 | tax:SECURITY DEFINER granted to anon (static) | `supabase/migrations/20260801000003_functions.sql:16 (public.get_ticket_by_email(p_email))` |
| M1 | tax:SELECT-then-INSERT dedup with no unique constraint | `lib/contacts.ts:5` |
| M1 | tax:Sensitive fields in props | `components/profile/AccountHeader.tsx:13` |
| M1 | tax:Sensitive file in public/ directory | `public/backup.sql` |
| M1 | tax:Sensitive value logged to console | `lib/audit-login.js` |
| M1 | tax:Service-role query in a background-job path with no tenant predicate | `lib/jobs/import-inbound.ts:5` |
| M1 | tax:Static secret verified with no rotation-pair acceptance window | `pages/api/revalidate.ts:5` |
| M1 | tax:Storage object path without a tenant prefix (cross-tenant object read/overwrite) | `pages/api/upload.ts:8` |
| M1 | tax:Supabase service_role key hardcoded as a JWT literal (service-role-literal) | `lib/crossFileServiceClient.ts:5` |
| M1 | tax:Tenant GUC set with SET rather than SET LOCAL, leaking across a pooled connection | `lib/db/tenant-context.ts:7` |
| M1 | tax:USING(true) read policy on an M10-classified PII table (static) | `supabase/migrations/20260801000002_rls.sql:71` |
| M1 | tax:Unauthenticated debug/admin route | `app/api/admin/metrics/route.ts`, `pages/api/admin/reset.js` |
| M1 | tax:Unknown/missing dependency license | `package.json (caniuse-lite@1.0.30001833)`, `package.json (precond@0.2.3)` |
| M1 | tax:Unpinned dependency | `package-lock.json (third-party declaration ranges)`, `package.json` |
| M1 | tax:Unscoped service-role UPDATE/DELETE (no WHERE) | `pages/api/profile/update.ts` |
| M1 | tax:Upload to storage with no size/MIME limit | `pages/api/upload.ts` |
| M1 | tax:Webhook signature decoded with the wrong encoding | `lib/billing/provider-signature.ts:8` |
| M1 | tax:Webhook state applied without an ordering guard | `lib/billing/webhook-events.ts:34` |
| M1 | tax:auth_rls_initplan (static) | `supabase/migrations/20260801000002_rls.sql:29 (public.profiles.profiles_select_self)`, `supabase/migrations/20260801000002_rls.sql:43 (public.invoices.invoices_select_authenticated)` |
| M1 | tax:draftMode().enable() reachable with no secret | `pages/api/preview/enable.ts` |
| M1 | tax:plpgsql dynamic SQL injection (static) | `supabase/migrations/20260801000003_functions.sql:4 (public.search_tickets)`, `supabase/migrations/20260804000002_exec_sql.sql:3 (public.exec_sql)` |
| M1 | tax:storage.objects read policy open to anon (static) | `supabase/migrations/20260801000004_storage.sql:10 (storage.objects.exports_read_anon)` |
| M2 | tax:M2 — Scope disclosure | `.` |
| M3 | tax:Coupling (co-change) | `app/actions.ts <> lib/billing/webhook-events.ts`, `app/actions.ts <> lib/reports/monthly.ts`, `app/actions.ts <> lib/reports/weekly.ts`, `app/actions.ts <> lib/util/data.ts` (+1 more) |
| M4 | tax:M4 — Duplication | `lib/reports/monthly.ts:7-74` |
| M5 | tax:M5 — AI comment phrasing | `lib/legacy/display-name.ts:1` |
| M5 | tax:M5 — Ambiguous exception success | `lib/legacy/exceptions.ts:26`, `lib/rate-limit-store.ts:8` |
| M5 | tax:M5 — Decorative emoji | `lib/legacy/boot.ts:2`, `lib/legacy/boot.ts:3` |
| M5 | tax:M5 — Elision placeholder | `lib/legacy/build-parts.ts:3` |
| M5 | tax:M5 — Else after return | `lib/legacy/classify.ts:2` |
| M5 | tax:M5 — Empty catch | `lib/legacy/exceptions.ts:7` |
| M5 | tax:M5 — Hardcoded deployment endpoint | `components/board/TelemetryPanel.tsx:9` |
| M5 | tax:M5 — Hardcoded provider identifier | `lib/legacy/endpoints.ts:2` |
| M5 | tax:M5 — Log-only catch | `lib/legacy/exceptions.ts:14` |
| M5 | tax:M5 — Narrating comment | `lib/legacy/load-tasks.ts:5`, `lib/legacy/load-tasks.ts:7` |
| M5 | tax:M5 — Orphan TODO | `lib/legacy/payments-stub.ts:6`, `lib/legacy/reminders.ts:4`, `lib/legacy/reminders.ts:5`, `lib/legacy/reminders.ts:6` (+1 more) |
| M5 | tax:M5 — Placeholder stub | `lib/legacy/payments-stub.ts:2`, `lib/legacy/payments-stub.ts:6` |
| M5 | tax:M5 — Redundant JSDoc | `lib/legacy/set-name.ts:3` |
| M5 | tax:M5 — Redundant boolean | `lib/legacy/flags.ts:2`, `lib/legacy/flags.ts:5` |
| M5 | tax:M5 — Rethrow catch | `lib/legacy/save-wrapper.ts:6` |
| M5 | tax:M5 — Single-call wrapper | `lib/legacy/checkout-discount.ts:7`, `lib/legacy/display-date.ts:5`, `lib/legacy/get-user.ts:3`, `lib/lib-exec-runner.js:12` |
| M5 | tax:M5 — Single-use helper | `components/board/TelemetryPanel.tsx:3`, `lib/auth/revoke-token.ts:15`, `lib/billing/collect.ts:2`, `lib/billing/webhook-events.ts:18` (+5 more) |
| M5 | tax:M5 — Slop / dead code | `app/actions.ts`, `client-url-source/csv-papaparse-client.ts`, `client-url-source/eval-client.ts`, `components/AdminUsersClient.jsx` (+70 more) |
| M5 | tax:M5 — Type escape (`as any`) | `lib/legacy/casts.ts:7` |
| M5 | tax:M5 — Type escape (double assertion) | `app/api/public/route.ts:11`, `lib/legacy/casts.ts:8` |
| M5 | tax:M5 — Unexplained @ts-ignore | `lib/legacy/casts.ts:10` |
| M5 | tax:M5 — Unreachable branch | `lib/legacy/status.ts:2` |
| M5 | tax:M5 — Unused CSS selector | `styles/board.css:5`, `styles/board.css:9` |
| M5 | tax:M5 — Unused import | `lib/legacy/display-date.ts:1`, `lib/legacy/display-date.ts:2` |
| M5 | tax:M5 — Unused parameter | `lib/legacy/format-user.ts:1`, `lib/legacy/payments-stub.ts:1`, `lib/legacy/payments-stub.ts:5` |
| M7 | tax:M7 — Await in loop (N+1) | `lib/jobs/import-inbound.ts:7`, `lib/perf.ts:26`, `lib/reminders/fire-reminders.ts:9` |
| M7 | tax:M7 — Blocking sync I/O in request handler | `app/api/ar-src-path/route.ts:10`, `app/api/diagnostics/route.ts:7`, `lib/xml/dom-parser.js:16`, `pages/api/files/download.ts:10` |
| M7 | tax:M7 — Client fetch in useEffect | `components/ProfileCard.tsx:9`, `components/StatsPanel.tsx:10` |
| M7 | tax:M7 — Fetch in middleware hot path | `middleware.ts:11` |
| M7 | tax:M7 — Heavy import in client bundle | `components/BurndownChart.tsx:3` |
| M7 | tax:M7 — JSON deep-clone | `lib/perf.ts:41` |
| M7 | tax:M7 — Manual font stylesheet | `app/layout.tsx:10` |
| M7 | tax:M7 — Missing hook dependencies | `components/ProfileCard.tsx:12` |
| M7 | tax:M7 — Nested-loop join | `lib/perf.ts:36` |
| M7 | tax:M7 — Sort in render body | `components/Leaderboard.tsx:9` |
| M7 | tax:M7 — State sprawl | `components/SettingsPanel.tsx:5` |
| M7 | tax:M7 — Unbounded select | `app/admin/page.tsx:13`, `lib/perf.ts:48`, `pages/api/billing/invoice.ts:11`, `pages/api/tasks-export.ts:6` |
| M7 | tax:M7 — Whole-library import | `lib/perf.ts:1`, `lib/perf.ts:2` |
| M8 | tax:M8 — Assertion-free test | `tests/weak/report.assertionfree.test.ts:5`, `tests/weak/report.assertionfree.test.ts:9` |
| M8 | tax:M8 — Asserts response shape, not business values | `tests/weak/orders-route.shapeonly.test.ts:8` |
| M8 | tax:M8 — Call-count-only test | `tests/weak/audit.callcount.test.ts:8` |
| M8 | tax:M8 — Mock of the subject under test | `tests/weak/get-user.mocksubject.test.ts:4` |
| M8 | tax:M8 — Production-independent assertion | `tests/weak/smoke.vacuous.test.ts:6` |
| M8 | tax:M8 — Snapshot-only test | `tests/weak/banner.snapshot.test.ts:5`, `tests/weak/banner.snapshot.test.ts:9` |
| M8 | tax:M8 — Tautological assertion | `tests/weak/totals.tautological.test.ts:7` |
| M8 | tax:M8 — Tenant-isolation test mocks the DB client | `tests/weak/tenant-isolation.test.ts:11`, `tests/weak/tenant-isolation.test.ts:16` |
| M8 | tax:M8 — Unrestored vi.spyOn | `tests/weak/spy-and-hoist.test.ts:8` |
| M8 | tax:M8 — vi.hoisted misuse | `tests/weak/spy-and-hoist.test.ts:4` |
| M9 | tax:M9 — ${noun} missing input validation | `app/actions.ts:16`, `app/actions.ts:7` |
| M9 | tax:M9 — Accidental dynamic rendering | `app/account/page.tsx:7`, `app/admin/page.tsx:12`, `app/feed/page.tsx:6`, `app/search/page.tsx` |
| M9 | tax:M9 — Conflicting route segment config | `app/reports/page.tsx:3` |
| M9 | tax:M9 — Cross-user cache bleed | `app/api/invoices-export/route.ts` |
| M9 | tax:M9 — Data-fetching waterfall | `app/api/admin/metrics/route.ts:9` |
| M9 | tax:M9 — Missing Suspense boundary | `app/admin/page.tsx`, `app/feed/page.tsx`, `app/search/page.tsx` |
| M9 | tax:M9 — Missing server-only guard | `lib/server/admin-client.ts:1` |
| M9 | tax:M9 — SSR-only API misuse | `app/viewport/page.tsx:5`, `components/profile/WidgetFrame.tsx:13`, `components/profile/WidgetFrame.tsx:14`, `components/profile/WidgetFrame.tsx:19` (+1 more) |
| M9 | tax:M9 — Server→client data leak | `app/admin/page.tsx:14`, `app/dashboard/page.tsx:12`, `app/documents/[id]/page.tsx:10` |
| M9 | tax:M9 — Unbounded/self-calling route or edge fn | `app/api/spin/route.ts:6` |
| M9 | tax:M9 — Uncapped retry/fan-out | `app/api/fanout/route.ts:7`, `app/api/sync/route.ts:5` |
| M9 | tax:M9 — Unsafe route segment config | `app/account/page.tsx:3` |
| M9 | tax:M9 — Unsafe/missing cache config | `app/admin/members/page.tsx`, `app/dashboard/page.tsx`, `app/documents/[id]/page.tsx`, `app/posts/[id]/page.tsx` |

### Reported by a source-tier run at the repository level

A finding matched these kinds exactly, but its location is the repository or the engagement, not a file, folder or table of the app (a coverage or scope disclosure).

| Module | Kind | Location it names |
|---|---|---|
| M1 | tax:Client-inlined secret* | `(bundle)` |
| M1 | tax:Coverage — SQL outside the schema surfaces M1 reads | `(repo-wide)` |
| M1 | tax:Coverage — Supabase checks local mode could not run | `(supabase project config)` |
| M1 | tax:Coverage — files semgrep errored on or skipped | `(repo-wide)` |
| M1 | tax:Coverage — infrastructure/IaC out of scope | `(repo-wide)` |
| M1 | tax:Coverage — runtime interpreter version not assessed | `(repo-wide)` |
| M1 | tax:Coverage — sole-middleware authorization not judged (middleware not confirmed to block anonymous callers) | `(repo-wide)` |
| M1 | tax:Coverage — supply-chain check scope | `(repo-wide)` |
| M1 | tax:Dangerous extension enabled | `extension: pg_net (schema extensions)` |
| M1 | tax:Default privileges grant future objects to client role | `schema graphql: default privileges for anon`, `schema graphql: default privileges for authenticated`, `schema graphql_public: default privileges for anon` |
| M1 | tax:Framework version disclosed via X-Powered-By | `http://127.0.0.1:3000/` |
| M1 | tax:Known-vulnerable dependency — reachability review coverage | `(repo-wide)` |
| M1 | tax:Next.js/web footgun — coverage not assessed | `(repo-wide)` |
| M1 | tax:PostgREST schema exposure wider than intended | `exposed schema: internal_ops` |
| M1 | tax:Public bucket with no policies | `storage bucket: attachments`, `storage bucket: avatars` |
| M1 | tax:Realtime channel lacks authorization | `realtime.messages` |
| M1 | tax:pg_graphql introspection enabled in production | `graphql_public` |
| M2 | tax:Framework version disclosed via X-Powered-By | `http://127.0.0.1:3000/` |
| M2 | tax:M2 — App-route / ${r.findingId} | `http://127.0.0.1:3000/api/admin/metrics`, `http://127.0.0.1:3000/api/ar-mass-bare`, `http://127.0.0.1:3000/api/billing/invoice` |
| M2 | tax:M2 — Auth attack / JWT signature bypass | `http://127.0.0.1:58371/auth/v1/user` |
| M2 | tax:M2 — Auth attack / account enumeration | `http://127.0.0.1:58371/auth/v1/signup` |
| M2 | tax:M2 — Auth attack / missing auth rate limit | `http://127.0.0.1:58371/auth/v1/token?grant_type=password` |
| M2 | tax:M2 — Auth attack / session fixation | `auth provider session model` |
| M2 | tax:M2 — Data residue / soft delete | `PostgREST /rest/v1/projects — SELECT policy on public.projects`, `PostgREST /rest/v1/tasks — SELECT policy on public.tasks` |
| M2 | tax:M2 — File-upload / content-type & magic-byte bypass | `http://127.0.0.1:3000/api/upload` |
| M2 | tax:M2 — Guest / cross-org collaborator identity / cross-tenant | `PostgREST /rest/v1/billing_exports — SELECT policy on public.billing_exports`, `PostgREST /rest/v1/billing_exports — UPDATE policy on public.billing_exports`, `PostgREST /rest/v1/employee_health — SELECT policy on public.employee_health` |
| M2 | tax:M2 — Realtime ${kind} channel authorization / cross-identity | `Realtime broadcast on topic "harvey-channel-probe" — channel authorization (realtime.messages RLS)`, `Realtime presence on topic "harvey-channel-probe" — channel authorization (realtime.messages RLS)` |
| M2 | tax:M2 — Storage / object authorization (BOLA) | `Supabase Storage bucket "exports" — storage.objects SELECT policy` |
| M2 | tax:M2 — Storage / public bucket | `Supabase Storage bucket "attachments" — public flag / storage.buckets` |
| M2 | tax:Tenant isolation / RLS | `PostgREST /rest/v1/billing_exports — RLS policy on public.billing_exports`, `PostgREST /rest/v1/employee_health — RLS policy on public.employee_health`, `PostgREST /rest/v1/invoices — RLS policy on public.invoices` |
| M2 | tax:Tenant isolation / RLS (GraphQL) | `http://127.0.0.1:58371/graphql/v1 — billing_exportsCollection`, `http://127.0.0.1:58371/graphql/v1 — employee_healthCollection`, `http://127.0.0.1:58371/graphql/v1 — invoicesCollection` |
| M3 | tax:M3 — Input scope | `(repository-wide)` |
| M3 | tax:M3 — Knowledge risk coverage | `(repository-wide)` |
| M5 | tax:M5 — Unused CSS selector coverage bounded | `(repo-wide)` |
| M9 | tax:M9 — Data-fetching waterfall — scope | `(whole target)` |
| M9 | tax:M9 — Uncapped retry/fan-out — scope | `(whole target)` |
| M10 | pii:ADDRESS | `public.profiles` |
| M10 | pii:AGE | `public.member_records` |
| M10 | pii:API_KEY | `public.member_records` |
| M10 | pii:AUTH_TOKEN | `public.member_records` |
| M10 | pii:BANK_ACCT | `public.member_records` |
| M10 | pii:BIOMETRIC | `public.member_records` |
| M10 | pii:BLOOD_TYPE | `public.member_records` |
| M10 | pii:CARD | `public.payment_methods` |
| M10 | pii:CARD_EXPIRY | `public.payment_methods` |
| M10 | pii:COMPENSATION | `public.member_records` |
| M10 | pii:CRYPTO_WALLET | `public.member_records` |
| M10 | pii:CVV | `public.payment_methods` |
| M10 | pii:DEVICE_ID | `public.member_records` |
| M10 | pii:DOB | `public.profiles` |
| M10 | pii:DRIVERS_LICENSE | `public.member_records` |
| M10 | pii:EMAIL | `public.newsletter_subscribers`, `public.profiles`, `public.support_tickets` |
| M10 | pii:FAX | `public.member_records` |
| M10 | pii:GENETIC | `public.member_records` |
| M10 | pii:GEO | `public.member_records` |
| M10 | pii:HEALTH | `public.employee_health` |
| M10 | pii:HEALTH_PLAN_ID | `public.member_records` |
| M10 | pii:IP | `public.member_records` |
| M10 | pii:MAIDEN_NAME | `public.member_records` |
| M10 | pii:MEDICAL_RECORD_NUMBER | `public.member_records` |
| M10 | pii:NAME | `public.profiles` |
| M10 | pii:NATIONALITY | `public.member_records` |
| M10 | pii:NATIONAL_ID | `public.member_records` |
| M10 | pii:PASSPORT | `public.member_records` |
| M10 | pii:PAYMENT_REF | `public.profiles` |
| M10 | pii:PHONE | `public.profiles` |
| M10 | pii:PHOTO | `public.member_records` |
| M10 | pii:PIN | `public.member_records` |
| M10 | pii:POLITICAL_OR_UNION | `public.member_records` |
| M10 | pii:SECURITY_QA | `public.member_records` |
| M10 | pii:SPECIAL_CATEGORY | `public.member_records` |
| M10 | pii:STORED_PASSWORD | `public.profiles` |
| M10 | pii:TAX_ID | `public.member_records` |
| M10 | pii:TRACK_DATA | `public.member_records` |
| M10 | pii:USERNAME_HANDLE | `public.member_records` |
| M10 | pii:US_SSN | `public.support_tickets` |
| M10 | pii:VEHICLE_ID | `public.member_records` |
| M10 | tax:M10 — PII/PHI/PCI protection | `(engagement-wide)`, `public.counters.name`, `public.employee_health.diagnosis` |

### Needs a live stack, a paid tier or a connected catalog

| Module | Kinds | Why a source-tier run does not report them |
|---|---|---|
| M1 | tax:Column-level privilege inventory; tax:RLS-disabled table inventory; tax:Realtime publication broadcasts an unprotected table; tax:pg_cron job calls a SECURITY DEFINER function; tax:pg_cron job embeds a secret-shaped literal; tax:pg_cron job runs as a superuser role | Read from the live database's catalogs (grants, default privileges, publications, cron jobs), not from migration text. [MEASURED: the calibration corpus rows for the connected Supabase checks are marked expectedTier connected, src/scan/calibration/*.entries.ts] |
| M1 | tax:Copyleft license conflict; tax:Coverage — npm-registry existence check not assessed; tax:EOL framework version; tax:EOL runtime interpreter; tax:Known-malicious dependency; tax:Known-vulnerable runtime interpreter; tax:Slopsquatted/hallucinated dependency | Dependency intelligence: judged against the package registry, an advisory feed or a release-date table, none of which a source-tier run reads. [ASSUMED: the detectors live in src/scan/supply-chain.ts and src/scan/dependencies.ts and were not run against a feed in this pass] |
| M1 | tax:Coverage — GoTrue version probe did not complete; tax:Self-hosted GoTrue OIDC issuer bypass; tax:Self-hosted GoTrue email-link poisoning | Probes a self-hosted GoTrue server's version and settings over the network; this app uses hosted-style Supabase Auth. [ASSUMED: no self-hosted GoTrue in this app] |
| M2 | tax:Client-only surface / embedded secret; tax:Client-only surface / read failure; tax:M2 — Active exploitation / SSRF (out-of-band confirmed); tax:M2 — Active exploitation / reflected XSS (unsanitized reflection confirmed); tax:M2 — Active exploitation / stored XSS (unsanitized render confirmed); tax:M2 — App-route / availability (route sends no response); tax:M2 — App-route / cross-tenant (BOLA); tax:M2 — Auth attack / password-reset host-header poisoning; tax:M2 — Auth attack / password-reset token exposure; tax:M2 — Business logic / authorization-boundary bypass; tax:M2 — Business logic / quantity & limit abuse; tax:M2 — Business logic / value manipulation; tax:M2 — Business logic / workflow state-machine bypass; tax:M2 — Data residue / restore; tax:M2 — Data residue / tenant teardown; tax:M2 — External-target app-route / ${r.findingId}; tax:M2 — File-upload / missing size limit; tax:M2 — File-upload / path traversal in filename; tax:M2 — File-upload / stored XSS served inline; tax:M2 — Non-role identity / invitation BOLA; tax:M2 — Non-role identity / service-account credential exposure; tax:M2 — Non-role identity / service-credential cross-tenant access; tax:M2 — Non-role identity / service-credential revocation; tax:M2 — Non-role identity / service-credential role bypass; tax:M2 — Non-role identity / share-link BOLA; tax:M2 — Realtime channel authorization / cross-tenant; tax:M2 — Route discovery / read failure; tax:M2 — Token-vs-session authorization reach; tax:Tenant isolation / RLS (write) | M2 is the live tier: its probes drive a running copy of the app against a seeded two-tenant Supabase stack. A source-tier run reports requires-live-run for it. [MEASURED: `tools/harvey-tsx src/cli/dynamic-validate.ts targets/sample-app --execute` reached verdict GO (full) and wrote the M2 findings of the sample run, see Live stand-up] |
| M6 | tax:M6 — Indicator: JSON deep-equal; tax:M6 — Indicator: JWT decode by hand; tax:M6 — Indicator: MIME-type lookup table; tax:M6 — Indicator: Vite env coercion; tax:M6 — Indicator: array-unique via filter; tax:M6 — Indicator: base64url conversion; tax:M6 — Indicator: class-string merge; tax:M6 — Indicator: clipboard via execCommand; tax:M6 — Indicator: composite timestamp-random id; tax:M6 — Indicator: cookie parsing; tax:M6 — Indicator: cookie serialization; tax:M6 — Indicator: currency formatting; tax:M6 — Indicator: email-shape regex; tax:M6 — Indicator: env JSON parsing; tax:M6 — Indicator: fetch timeout via Promise.race; tax:M6 — Indicator: hand-rolled ErrorBoundary; tax:M6 — Indicator: manual date formatting; tax:M6 — Indicator: manual pagination offset; tax:M6 — Indicator: markdown-to-HTML by regex; tax:M6 — Indicator: month/day-name array; tax:M6 — Indicator: nested-path get via split/reduce; tax:M6 — Indicator: non-crypto string hash; tax:M6 — Indicator: placeholder-template id; tax:M6 — Indicator: query-string building; tax:M6 — Indicator: query-string parsing; tax:M6 — Indicator: random-comparator shuffle; tax:M6 — Indicator: random-string id; tax:M6 — Indicator: raw-millisecond date math; tax:M6 — Indicator: retry/backoff loop; tax:M6 — Indicator: storage object URL concat; tax:M6 — Indicator: thousands-separator regex; tax:M6 — Indicator: zero-pad via slice | M6's free indicator rows are written only by a source-tier run. When the paid reviewer layer runs (--llm), its verdict row replaces them: a full-tier run of this app produced one M6 verdict row and none of the indicators. [MEASURED: a full-tier run of this app, 2026-12-15, produced `M6/label:M6 — Verdict: hand-rolled reinvention` and no `M6 — Indicator` row; the source-tier run of the same app produced them] |
| M7 | tax:M7 — Bundle route attribution unavailable; tax:M7 — Dependency attribution over budget; tax:M7 — Duplicate modules across chunks; tax:M7 — First-load JS over budget; tax:M7 — First-load JS over budget (bundle-analyzer stats); tax:M7 — Shared bundle baseline over budget | Needs the bundle statistics of a production build; a source-tier run reads no build output. [ASSUMED: not run with a build's stats in this pass] |

### Planted, not produced by a source-tier run

| Module | Kind | Where | Why it is not reported |
|---|---|---|---|
| M1 | tax:Auth config: email confirmation disabled | `supabase/config.toml:33` | enable_confirmations is false in config.toml, which a source run reports as 'Email confirmation disabled'; this row is the hosted-settings twin (connected tier). |
| M1 | tax:Auth config: leaked-password protection off | `supabase/config.toml:28` | A six-character minimum and no leaked-password check in config.toml; the check reads the hosted project's auth settings (connected tier). |
| M1 | tax:Auth config: long OTP expiry | `supabase/config.toml:34` | otp_expiry is 86400 in config.toml; the check reads the hosted project's auth settings (connected tier). |
| M1 | tax:Auth config: wildcard redirect allowlist | `supabase/config.toml:27` | additional_redirect_urls holds a bare wildcard in config.toml; the check reads the hosted project's auth settings (connected tier). |
| M1 | tax:Compose service adds a dangerous Linux capability | `deploy/docker-compose.tools.yml:28` | The profiler service adds SYS_ADMIN with `cap_add`. High, high tier. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service disables container confinement | `deploy/docker-compose.tools.yml:30` | The profiler service sets `security_opt: seccomp:unconfined`. Medium, high tier. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service image uses a mutable tag | `deploy/docker-compose.data.yml:23` | The worker service's image carries the `latest` tag. Low, high tier. The pinned images (postgres:16.4, redis:7.4.1 and the tooling images) are the clean twins. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service mounts a sensitive host path | `deploy/docker-compose.tools.yml:20` | The metrics service mounts /proc and /sys read-only. Medium, high tier. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service mounts the container engine socket | `deploy/docker-compose.tools.yml:11` | The proxy service mounts the engine socket read-only, which does not narrow it. High, high tier. The proxy's other mount, /etc/localtime read-only, is the clean twin and is not reported. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service publishes a data-store or admin port on all interfaces | `deploy/docker-compose.data.yml:12` | The db service publishes PostgreSQL 5432 with no host address. Medium, high tier. The cache service publishes Redis 6379 on 127.0.0.1 only, the clean twin, and is not reported. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service runs a privileged container | `deploy/docker-compose.tools.yml:26` | The profiler service sets `privileged: true`. High, high tier. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service runs as root | `deploy/docker-compose.yml:6` | The web service starts the official node image, whose build sets no USER, and the file sets no `user:`, so it runs as root (Low, review tier). The worker service sets `user: root` at deploy/docker-compose.data.yml:24, the same kind in its `user:` form (Low, high tier). The Compose check (GitLab #3102) reports both; the recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports both, at these two lines.] |
| M1 | tax:Compose service sets a credential inline in environment | `deploy/docker-compose.data.yml:10` | The db service writes POSTGRES_PASSWORD as an obviously synthetic literal. Medium, review tier. The value is built so that no secret scanner of the source-tier run reports it: the run adds no secret row for this line, so the plant is reported once, in the Compose category, and not twice. The worker's `SMTP_PASSWORD: ${SMTP_PASSWORD}` is the clean twin. If a scanner starts to report the literal as well, the finding is delivered twice, once graded as a secret and once here (de-duplication is GitLab #3149). The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Compose service shares a host namespace | `deploy/docker-compose.tools.yml:18` | The metrics service shares the host network and PID namespaces (the PID one makes it High). High, high tier. The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: the producer over a source-tier run of this tree reports it at this line.] |
| M1 | tax:Coverage — Compose construct not evaluated | `repository level (no file)` | COMPOSE-SCOPE-00: 3 Compose files and 7 services were checked. Not evaluated: 1 directory holding more than one Compose file (deploy); each file is checked as written, and a value one file sets and another replaces is reported where it is written. The run writes it as an Info method note, not a defect, at the repository level. The recorded run predates the Compose check, so the key lists it here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: a source-tier run of this tree writes it.] |
| M1 | tax:Coverage — infrastructure as code checked; live infrastructure not probed | `repository level (no file)` | INFRA-SCOPE-00: 3 Compose files were checked for container and orchestration misconfiguration (what they hold is reported with the other M1 findings). Live infrastructure (the hosts, clusters and cloud accounts these files describe or deploy to) is not probed by this audit. The run writes it as an Info method note, not a defect, at the repository level. The recorded run predates the Compose check, so the key lists it here until the public sample is captured again (GitLab #3033). [MEASURED 2026-12-19: a source-tier run of this tree writes it.] |
| M1 | tax:GitHub Actions job gives an outside pull request write access | `.github/workflows/outsider-comment.yml:24` | The publish-preview job starts on a pull request comment, checks out the pull request's code, and holds `contents: write` beside a publishing secret. outsider-comment.yml was planted for it (operator's say, 2026-12-30). The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2027-01-01: checkOutsiderChain (src/scan/gha-outsider-chain.ts) over targets/sample-app reports it at this line, high tier.] |
| M1 | tax:GitHub Actions job runs an outside pull request with secrets in reach | `.github/workflows/outsider-comment.yml:36` | The smoke-test job starts on a pull request comment and runs the pull request's code with a read-only token and a deployment secret in reach. outsider-comment.yml was planted for it (operator's say, 2026-12-30). The recorded run predates the file, so the key lists the kind here until the public sample is captured again (GitLab #3033). [MEASURED 2027-01-01: checkOutsiderChain (src/scan/gha-outsider-chain.ts) over targets/sample-app reports it at this line, high tier.] |
| M1 | tax:Middleware is the sole authorization layer for a privileged route | `app/admin/members/page.tsx:5` | The member directory reads with the service role behind middleware.ts alone. The detector claims a route only when the middleware matches a narrow allowlist of gate shapes read literally from the code (src/scan/mw-sole-authz.ts), and this middleware asks the auth service over fetch, which is not one of them. A detector gap, tracked in GitLab #2992. |
| M1 | tax:Middleware matcher excludes /api routes | `middleware.ts:25` | The matcher gates /admin only and leaves /api open. src/scan/leftover-auth.ts reports it only for a gate it can read; same gap as the row above, GitLab #2992. |
| M3 | tax:AI provenance (AI-authored, high-churn) | `lib/mongo.ts:1` | The generated history gives lib/mongo.ts 13 changes in the 90-day window (more than 8 is high churn), 8 of them AI-attributed, by design (GitLab#3110), so a run of it reports this row for that file. The committed run record predates the fixture, so the key lists the kind here until the sample is captured again (GitLab#3033). |
| M6 | tax:M6 — Indicator: array flatten via reduce | `lib/util/data.ts:62` | Planted at lib/util/data.ts:62 and not reported by the run recorded here. The cause is not diagnosed; it is tracked in GitLab #2991. |
| M7 | tax:M7 — Context value recreated every render | `components/board/TaskTable.tsx:17` | The instance is planted. Harvey reports this kind only when the project's config turns the React Compiler on, and the app runs Next 14.2, which has no compiler support and ignores the flag, so the app does not set it and the check stays silent. Harvey's check reads the flag without checking the framework version (GitLab #2993). |
| M7 | tax:M7 — Index used as list key | `components/board/TaskTable.tsx:21` | The instance is planted. Harvey reports this kind only when the project's config turns the React Compiler on, and the app runs Next 14.2, which has no compiler support and ignores the flag, so the app does not set it and the check stays silent. Harvey's check reads the flag without checking the framework version (GitLab #2993). |
| M7 | tax:M7 — Inline literal prop | `components/board/TaskTable.tsx:21` | The instance is planted. Harvey reports this kind only when the project's config turns the React Compiler on, and the app runs Next 14.2, which has no compiler support and ignores the flag, so the app does not set it and the check stays silent. Harvey's check reads the flag without checking the framework version (GitLab #2993). |
| M8 | tax:M8 — Happy-path-only tests on security-critical code | `tests/weak/revoke-token.happypath.test.ts:10` | Planted: one success case for a security-critical function, and not reported by the run recorded here. The cause is not diagnosed; it is tracked in GitLab #2991. |

### Not planted, by family

| Module | Kinds | Why this app does not plant them |
|---|---|---|
| M1 | semgrep:harvey-body-parser-no-limit; semgrep:harvey-client-trusted-role; semgrep:harvey-hpp-query-cast; semgrep:harvey-pg-mass-assignment; tax:Express app sets no security response headers | Express-server shapes: this app is Next.js (App Router and Pages Router) and has no Express server. |
| M1 | semgrep:harvey-secret-in-router-state | React Router location state: Next.js's router takes no state argument, so there is no faithful instance in a Next.js app. |
| M1 | semgrep:harvey-vite-config-env-exposure; semgrep:harvey-vite-service-role-in-client | Vite shapes: this app is built by Next.js, not Vite. |
| M1 | tax:Architecture — *; tax:Corpus CI — deterministic secret-candidate provenance; tax:Coverage — Compose file not parsed; tax:Coverage — Compose include or extends inside the project not read; tax:Coverage — Compose include or extends outside the project; tax:Coverage — GitHub Actions outsider chain not resolved; tax:Coverage — Supabase Advisor lints not assessed; tax:Coverage — Supabase Advisor lints that could not be parsed; tax:Coverage — Supabase local-scan reads filtered by row-level security; tax:Coverage — YAML in a workflow subfolder not read as a workflow; tax:Coverage — background-job directories outside the job-tenant-scope path convention; tax:Coverage — browser-only sanitizer check not assessed (*; tax:Coverage — cache sites outside the tenant-scope heuristic's bounds; tax:Coverage — configuration in a folder with a build-output name not read by some M1 checks; tax:Coverage — directory wider than the per-directory enumeration bound not assessed; tax:Coverage — file or directory the audit could not read not assessed; tax:Coverage — file path outside the target-relative identity contract not assessed; tax:Coverage — findings suppressed by an in-repo marker; tax:Coverage — generated-looking source in a folder with a build-output name not read by some M1 checks; tax:Coverage — in-process detectors not assessed (file too deeply nested); tax:Coverage — local Supabase database not assessed; tax:Coverage — membership check credited with a platform-administrator exception; tax:Coverage — non-JS/TS source not analysed for tenant isolation; tax:Coverage — single-file-component (.svelte/.vue/.astro) source not analysed; tax:Coverage — sole-middleware authorization not judged (middleware coverage unresolved); tax:Coverage — sole-middleware authorization scope (recognized privileged reads only); tax:Coverage — source files not read by the static/AST passes; tax:Coverage — source files semgrep did not scan; tax:Coverage — source in a folder with a build-output name not read by some M1 checks; tax:Coverage — symbolic link outside the scanned tree not assessed; tax:Coverage — workflow file not read; tax:Env var completeness — framework convention not modelled; tax:Known-vulnerable dependency — coverage not assessed; tax:Known-vulnerable dependency — declared range not assessed; tax:Known-vulnerable dependency — reachability not assessed; tax:Lockfile out of sync with manifest — coverage not assessed; tax:M1 — Client-supplied owner id — scope; tax:M1 — next-safe-action Server Actions — scope; tax:Semgrep rule check_id/harveyTaxonomy from the resolved rule inputs; tax:input finding taxonomy preserved | Disclosure or template rows: written when a run could not assess something, or when a framework is outside the pass, not defect classes. The app is fully assessable, so none is the expected result. |
| M1 | tax:Coverage — Prisma tenant-scope not assessed (wrapper-gated); tax:Object-level authorization gap: Drizzle query filtered by primary key with no tenant scope; tax:Object-level authorization gap: Prisma query filtered by primary key with no tenant scope | ORM shapes: the app reaches its database through the Supabase client, with no Prisma or Drizzle. |
| M1 | tax:Edge function secret handling; tax:Idempotency key does not identify a stable scoped operation; tax:Object-level authorization gap: client-supplied id reaches a read-by-id repo function (pg-idor-repo-fn); tax:Unsigned/unverified webhook handler | Not planted yet in this pass; each has a faithful Next.js and Supabase instance and is tracked in GitLab #2991. |
| M1 | tax:GitHub Actions workflow declares no token permissions | Every workflow the app plants declares its token permissions, so the first kind has no instance; the second is planted and produced, by preview.yml. The operator's say of 2026-12-30 for a workflow under the app's .github folder covered the outsider-chain detector only. |
| M1 | tax:Install lifecycle script | The app's own package.json declares no preinstall, install or postinstall hook, on purpose: a hook would run at install, and the supported install passes --ignore-scripts. The dependency variant (`Install lifecycle script (dependency)`) is the one reported, for a package in the lockfile. |
| M1 | tax:Lockfile out of sync with manifest; tax:Missing lockfile; tax:Non-registry dependency source | Each would break the reproducible install every other measurement of this app depends on (`npm ci`), and a non-registry lockfile entry is rated High-risk by review-scope. |
| M1 | tax:Over-broad WebExtension permissions | Browser-extension manifests: the app ships none. |
| M3 | tax:Codebase health trend (degrading); tax:Knowledge risk (truck-factor-1) | History-derived rows: the generated history (tools/sample-app-history.mjs) has three authors by design and a flat trend; shaping it to one author or a degrading trend would remove the hotspot and coupling rows it exists for. |
| M5 | tax:M5 — Go library panic; tax:M5 — Python empty/pass exception handler; tax:M5 — Rust production stub or unsafe unwrap | Go, Python and Rust shapes: the app is TypeScript and JavaScript only (an operator constraint on this sample). |
| M5 | tax:M5 — Hardcoded deployment source coverage not-assessed; tax:M5 — Source coverage * | Source-coverage disclosure rows, written when a file shape or language is outside what the pass reads; the app is TypeScript and JavaScript throughout, so none of these shapes is planted. [MEASURED: none of these rows appears in the run recorded in answer-key.produced.json] |
| M5 | tax:M5 — Unused CSS selector not-assessed | Disclosure or template rows: written when a run could not assess something, or when a framework is outside the pass, not defect classes. The app is fully assessable, so none is the expected result. |
| M6 | tax:M6 — Source coverage * | Source-coverage disclosure rows, written when a file shape or language is outside what the pass reads; the app is TypeScript and JavaScript throughout, so none of these shapes is planted. [MEASURED: none of these rows appears in the run recorded in answer-key.produced.json] |
| M7 | tax:M7 — Barrel-import check next version unread; tax:M7 — Hook-dependency lint parse failure; tax:M7 — React Compiler flag unresolvable | Disclosure or template rows: written when a run could not assess something, or when a framework is outside the pass, not defect classes. The app is fully assessable, so none is the expected result. |
| M7 | tax:M7 — Eager import.meta.glob; tax:M7 — First-load JS over budget (Vite); tax:M7 — Vite first-load attribution unavailable | Vite shapes: this app is built by Next.js, not Vite. |
| M7 | tax:M7 — Prisma N+1 query pattern; tax:M7 — Prisma filter column without index; tax:M7 — Prisma unindexed foreign key | ORM shapes: the app reaches its database through the Supabase client, with no Prisma or Drizzle. |
| M7 | tax:M7 — Route not code-split; tax:M7 — Unoptimized barrel import | Not planted yet in this pass; the barrel module lib/ui/index.ts exists, the code-split class has no instance. Tracked in GitLab #2991. |
| M8 | tax:M8 — In-source testing coverage-crediting | Disclosure or template rows: written when a run could not assess something, or when a framework is outside the pass, not defect classes. The app is fully assessable, so none is the expected result. |
| M9 | tax:${taxonomy} — not assessed; tax:M9 — ${checkLabel} — not assessed (${label}); tax:M9 — Cross-user cache bleed — not assessed; tax:M9 — Not applicable (non-Next SPA); tax:M9 — Not assessed (framework unsupported); tax:M9 — SPA missing root error boundary | Disclosure or template rows: written when a run could not assess something, or when a framework is outside the pass, not defect classes. The app is fully assessable, so none is the expected result. |

### Findings the registries do not enumerate

| Label | Findings | Why no registry kind holds it |
|---|---|---|
| anon_security_definer_function_executable | 4 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| auth_rls_initplan | 3 | Rows of the database-advisor tier: lint names that src/perf-scan.ts (M7) and src/scan/supabase-advisors.ts (the connected checks) write. A row made from the sample's recorded input says so in its own evidence, and the provenance of each is counted below. [MEASURED: src/perf-scan.ts parseAdvisorFindings writes the M7 rows; src/scan/supabase-advisors.ts writes the connected ones] Provenance by row: 1 of 3 come from the recorded advisor input (report-template/sample-advisor-input.json, read by src/perf-scan.ts); the other 2 are written from the live local stack. |
| auth-bypass | 40 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| authenticated_security_definer_function_executable | 4 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| cache-poisoning | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| client-trusted-value | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| code-injection | 3 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| command-injection | 4 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| config | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| cors | 2 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| cross-tenant-cache | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| cross-tenant-data-exposure | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| crypto | 3 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| csrf | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| csv-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| data-exposure | 2 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| deserialization | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| double-send | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| Effective database authorization | 80 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| error-handling | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| fail-open | 2 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| function_search_path_mutable | 3 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| hardcoded-secret | 7 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| host-header-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| idor | 4 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| info-disclosure | 3 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| information-disclosure | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| insecure-cookie | 4 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| insecure-deployment | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| insecure-signed-url | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| insecure-transport | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| javascript.browser.security.open-redirect.js-open-redirect | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.browser.security.wildcard-postmessage-configuration.wildcard-postmessage-configuration | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.express.security.audit.res-render-injection.res-render-injection | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.express.security.cors-misconfiguration.cors-misconfiguration | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.express.security.injection.raw-html-format.raw-html-format | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.express.security.require-request.require-request | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.lang.security.audit.code-string-concat.code-string-concat | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.lang.security.detect-pseudorandombytes.detect-pseudoRandomBytes | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.node-crypto.security.aead-no-final.aead-no-final | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.node-crypto.security.create-de-cipher-no-iv.create-de-cipher-no-iv | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| javascript.node-crypto.security.gcm-no-tag-length.gcm-no-tag-length | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| ldap-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| log-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| M1 — Client-supplied owner id trusted by unauthenticated service-role action | 1 | Written by src/detectors/app-router.ts; no registry lists its label. |
| M10 — Data classification (PII/PHI/PCI) | 7 | A table-level classification row whose only candidates are an uncertain label (`NAME?`), a free-text column or a JSON column, none of which has a label kind of its own; the labelled columns are keyed one by one as pii kinds. |
| M2 — Auth attack / session lifecycle | 2 | A pen-test probe label the M2 taxonomy template does not enumerate: the session-lifecycle probe writes it per attack. [MEASURED: src/pentest writes the label; a full-tier run of this app produced it] |
| M3 — Signal availability | 1 | A disclosure written by src/vitals-history.ts; no registry lists its label. |
| M4 — Diverged clone (whole-repo) | 1 | A clone-divergence row written by src/diverged-clones.ts; no registry lists its label. |
| M4 — Diverged security-path clone | 3 | A clone-divergence row written by src/diverged-clones.ts; no registry lists its label. |
| M6 — Verdict: hand-rolled reinvention | 7 | The row written from the two-reviewer M6 verdict (src/m6-agreement.ts), a paid-tier finding that no source-tier run produces. [MEASURED: src/m6-agreement.ts writes the label; a full-tier run of this app produced it] |
| M7 — Capacity evidence scope | 1 | A disclosure written by src/capacity-findings.ts from the recorded capacity pass (what the engagement contract's load run measured and what it could not assess); no registry lists its label. |
| M7 — Capacity not assessed | 5 | A disclosure written by src/capacity-findings.ts from the recorded capacity pass (what the engagement contract's load run measured and what it could not assess); no registry lists its label. |
| M7 — Lighthouse categories out of scope | 1 | A disclosure written by src/lighthouse.ts that the Lighthouse pass scored performance only; no registry lists its label. |
| M7 — Lighthouse opportunity: Unused JavaScript | 1 | A measured result of src/cli/lighthouse-scan.ts on the built app (the opportunity Lighthouse reports for a page); it is a measurement, not a planted defect, and no registry lists its label. |
| M7 — Raw <img> instead of next/image | 3 | Written by src/detectors/perf-code.ts; no registry lists its label. |
| M8 — Denial/boundary path untested | 11 | A mutation-pass row written by src/mutation-scan.ts; no registry lists its label. |
| M8 — Module has no mutation test coverage | 57 | A mutation-pass row written by src/mutation-scan.ts; no registry lists its label. |
| M8 — Vacuous test (executes code, kills zero mutants) | 3 | A mutation-pass row written by src/mutation-scan.ts; no registry lists its label. |
| mass-assignment | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| Missing index | 1 | Rows of the database-advisor tier: lint names that src/perf-scan.ts (M7) and src/scan/supabase-advisors.ts (the connected checks) write. A row made from the sample's recorded input says so in its own evidence, and the provenance of each is counted below. [MEASURED: src/perf-scan.ts parseAdvisorFindings writes the M7 rows; src/scan/supabase-advisors.ts writes the connected ones] Provenance by row: 1 of 1 come from the recorded advisor input (report-template/sample-advisor-input.json, read by src/perf-scan.ts). |
| missing-headers | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| missing-idempotency | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| Next.js/web footgun — not applicable | 2 | A disclosure written by src/scan/semgrep.ts when a rule family does not apply; no registry lists its label. |
| nosql-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| open-redirect | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| path-traversal | 2 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| pg_graphql_anon_table_exposed | 27 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| pg_graphql_authenticated_table_exposed | 27 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| policy_exists_rls_disabled | 1 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| postgrest-filter-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| prototype-pollution | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| race-condition | 3 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| rate-limit | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| rate-limit-bypass | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| redos | 2 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| resource-exhaustion | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| rls_disabled_in_public | 5 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| rls_enabled_no_policy | 1 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| secret-in-url | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| SECURITY DEFINER effective authorization context | 11 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| sensitive-data | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| sensitive-data-exposure | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| sensitive-data-in-logs | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| server-client-leak | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| service-role-exposure | 3 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| sql-injection | 4 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| ssrf | 5 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| ssrf-unsafe-url | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| supply-chain | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| template-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| tls-validation | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| typescript.react.security.audit.react-dangerouslysetinnerhtml.react-dangerouslysetinnerhtml | 1 | A rule of the stock Semgrep registry packs, applied by the run, not a Harvey-authored rule. The kind registries list Harvey's own rules, so the rule has no kind id; the run reports it at the places the findings name. |
| unbounded-loop | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| unchecked-async | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| unindexed_foreign_keys | 16 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| unused_index | 4 | Rows of the connected Supabase tier: the database advisor's lint names and Harvey's effective-authorization inventory, read from the live database, not registry kinds. [MEASURED: src/scan/supabase-advisors.ts and src/scan/supabase-splinter.ts write these labels; a full-tier run of this app produced each] |
| weak-crypto | 5 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| webhook-replay | 2 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| xpath-injection | 1 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| xss | 12 | The category an AI security reviewer gave a candidate it read in the code (the semantic tier, for example command-injection), kept as the finding's label after triage. A free-text category is not a registry kind. [MEASURED: src/triage-findings.ts keeps the reviewer's category as the taxonomy; a full-tier run of this app produced these] |
| yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell | 1 | Rules of Semgrep's registry GitHub Actions pack, run on the workflow file this app plants under `.github/workflows/preview.yml`; they are registry rules, not Harvey registry kinds. [MEASURED: a full-tier run of this app produced mutable-action-tag, pull-request-target-code-checkout, run-shell-injection and curl-pipe-shell rows at that file] |
| yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag | 1 | Rules of Semgrep's registry GitHub Actions pack, run on the workflow file this app plants under `.github/workflows/preview.yml`; they are registry rules, not Harvey registry kinds. [MEASURED: a full-tier run of this app produced mutable-action-tag, pull-request-target-code-checkout, run-shell-injection and curl-pipe-shell rows at that file] |
| yaml.github-actions.security.pull-request-target-code-checkout.pull-request-target-code-checkout | 1 | Rules of Semgrep's registry GitHub Actions pack, run on the workflow file this app plants under `.github/workflows/preview.yml`; they are registry rules, not Harvey registry kinds. [MEASURED: a full-tier run of this app produced mutable-action-tag, pull-request-target-code-checkout, run-shell-injection and curl-pipe-shell rows at that file] |
| yaml.github-actions.security.run-shell-injection.run-shell-injection | 1 | Rules of Semgrep's registry GitHub Actions pack, run on the workflow file this app plants under `.github/workflows/preview.yml`; they are registry rules, not Harvey registry kinds. [MEASURED: a full-tier run of this app produced mutable-action-tag, pull-request-target-code-checkout, run-shell-injection and curl-pipe-shell rows at that file] |
<!-- END GENERATED KEY TABLES -->

## Measured source-tier run

```bash
node tools/sample-app-history.mjs "$TMPDIR/tideboard-history"
(cd "$TMPDIR/tideboard-history" && env -i PATH="$PATH" HOME="$TMPDIR/h" npm ci --ignore-scripts)
tools/harvey-tsx src/cli/run-audit.ts "$TMPDIR/tideboard-history" --findings-out findings.json
tools/harvey-tsx src/cli/sample-app-key.ts --findings findings.json --measured-on <the day of the run>
```

The run reads tracked files only, so the history generator copies exactly the tracked files. Without the install step M5
(knip) and M8 (Stryker) report `partial` for want of the packages. On the recorded run M3, M4, M5, M8 and
M9 report `ran`; M1, M6, M7 and M10 report `partial`, each naming what lifts it; M2 reports `requires-live-run`.

## Live stand-up

`tools/harvey-tsx src/cli/dynamic-validate.ts targets/sample-app --execute --out <dir> --service-credential-contract
targets/sample-app/harvey-service-credential-contract.json` installs with `--ignore-scripts`, applies the
migrations to a Harvey-owned local Supabase stack, builds the app (in the client-code sandbox where Harvey has one, in the app's own directory where it has not) and probes it. It needs Docker
(`colima start default`, stopped afterwards). Measured on this head: verdict GO (full) with the business-logic, race and
active-exploit suites run. The stand-up reports findings, not a table of routes and callers, so "every listed route answers a
seeded caller with a non-5xx status" is checked in the light suite only for what it can read (no route calls a literal
host, and every route that fetches does so inside a try block); a measured per-route table needs the stand-up to report one.

### Service-credential session (M2, GitLab #3014)

`pages/api/integrations/projects/[id].ts` is the app's integration API: a tenant's integration sends the `api_key` of one of
its `member_records` rows in the `x-api-key` header. `harvey-service-credential-contract.json` (a calibration input) is the
reviewed contract that names this path: the header, `member_records.api_key` with its tenant column, the route with its methods,
and the role-gated routes `/api/admin/revenue` and `/api/promote`. Given the contract, the stand-up checks the route's code reads
that header into that column, writes one fresh key per tenant into `member_records.api_key` on its local stack and presents them.
Without the contract nothing is seeded or presented. Expected on a live run with the contract:

| Check | Expected | Why |
|---|---|---|
| GET with tenant A's key on tenant B's project | `M2-SVCCRED-XTENANT-READ:/api/integrations/projects/:id` (`M2 — Non-role identity / service-credential cross-tenant access`) | Planted: the key is resolved to its tenant, then the project is read by its id alone (line 20). |
| PATCH with tenant A's key on tenant B's project | not vulnerable | The clean control: the update is scoped to the key's tenant (line 28). |
| tenant A's key after the stand-up rotated it | not vulnerable | The key is looked up on every request, so a replaced value is refused with 401. |
| tenant B's key on the contract's role-gated routes | not vulnerable: both answer 401 or 403 with no credential and to tenant B's key, which first reads tenant B's own project | No role-gated route reads the key. |

The `M2-SVCCRED-SCOPE` row carries each check's verdict, and the ledger's `identity: service account / API token` row reads
probed. The generated tables above come from the source-tier run they name, which predates this file, so any row a source-tier
run gives at this file is not in them until the run is measured again.

## Git history

`tools/sample-app-history.mjs <dir> [--end YYYY-MM-DD]` writes the tracked files of the app into a fresh repository with 26
commits by fixed authors (13 by three, three days apart, the last on the end date, today unless given, and 13 fixture commits for the
AI-authorship read below). The hotspot analysis reads
only the last 90 days of churn, so a history fixed in the past ranks nothing; the same end date always gives the same commit
ids. It gives M3 hotspots and co-change coupling, and files with one author. It also writes a synthetic `.env.production`
into the generated history only (the literal lives in the generator, not in this folder or in a generated working tree) and
removes it a few commits later, so `git log -S` finds it. **The audit does not report it:** the history pass runs TruffleHog
with `--only-verified`, and a synthetic credential cannot verify against a provider, which is the property that keeps it safe.

### AI authorship from the history (GitLab#3110)

M3 reads AI authorship from the history itself (`src/ai-authorship-history.ts`, row `M3-AIAUTHOR-00`). Thirteen of the 26 commits are a
fixture for it: they grow one small source file, `lib/mongo.ts` (the in-memory document-store helper of the NoSQL route fixture), in
steps, each dated a day after one of the 13 commits. They touch no other file, so the three hotspot files keep their changes and no
co-change pair is added. Every identity is a fictional person or bot at the reserved `example.test` domain, or an address the reader's own pattern tests pin as a tool's (Claude's no-reply address, the Cursor agent, the Copilot agent and co-author addresses); none is a real person's account. On a run of the
generated directory the expected result is:

| Commits | What they carry | Counted |
|---|---|---|
| 8 | AI attribution: a Claude co-author trailer with its session trailer and generated-with footer (one commit, one tool); `Made-with: Cursor`; the Cursor assistance footer; a `Copilot <copilot@github.com>` co-author; a Copilot bot as author; a Cursor agent as committer; a plain Claude co-author trailer; a Claude session trailer alone | yes: Claude 3, Cursor 3, GitHub Copilot 2 |
| 1 | `example-ci[bot]` as author (a CI bot that is no AI tool) | no: reported as automation |
| 1 | a person named Claude Devereaux at an `example.test` address | no: a name alone is no attribution |
| 16 | people only: the 13 commits of the three fixed authors and three commits by Dana Whitfield and the fixed authors that carry nothing | no |

Read in full (not a shallow clone), the row `M3-AIAUTHOR-00` reads "M3 AI authorship: 8 of 26 examined commit(s) carry AI attribution",
class `method-limit`, with 26 commits in the 90-day window of which 8 are attributed, one file (`lib/mongo.ts`, 8 of its 13 changes) at
or above the 50% share, and 1 commit of automation not counted.

**Why the AI-authored high-churn row appears, by design.** Vitals scores a file only when it has two or more changes in 90 days and its
indentation nests deeper than two levels (`lib/mongo.ts` nests four, complexity 49), and labels its churn HIGH above 8 changes. The
fixture gives the file 13 changes, 8 of them attributed (62%, against the 50% share), so `M3-AIPROV-lib/mongo.ts` ("AI-authored
high-churn file", Watch) is produced by the history. `README.md` is not touched by the fixture and keeps its one change: a file with
a single change never reaches the table, so an ordinary edit to the README cannot change M3's results.

**The margins, measured.** The row survives dropping any three fixture commits and is lost at four AI commits (it needs more than 8
changes and a 50% share). File health, which Vitals rolls into the overall figure, holds for 11 to 15 changes (7.2) and moves at 10 or
16. The overall health of 5.8 is 5.792 before Vitals rounds it, 0.042 above one rounding edge (5.75) and 0.058 below the other (5.85).
The complexity of 49 sits 1.8 below the point where the file's health band changes (a total of 50.5 before rounding): one more deeply
nested line would move it, so an edit to `lib/mongo.ts` itself is an edit to the sample's M3 result. The file ranks fourth, 15.1 risk
points (36.4 against 51.5) below third place. Truck factor is 3: it would be 1 only if one author wrote more than half of the file's
commits (7 of 13; the most any author has is 3). The nearer edge: giving one plain fixture commit to a different author drops the factor
from 3 to 2 and moves the file to health 6.7, risk 42.9 and the overall health to 5.7 (the pin test catches it).

What a run of the generated history gives M3 beyond the AI rows (measured with the Vitals plugin): the hotspot table has four rows
(`lib/reports/monthly.ts`, `lib/reports/weekly.ts` and `lib/util/web.ts` as before, and `lib/mongo.ts` fourth, risk 36.4, health 7.2, HIGH, 13
changes, complexity 49), overall health 5.8, the same five co-change pairs, no truck-factor-1 file, and knowledge risk read across 4 files where
it was 3. `tools/sample-app-history.test.ts` pins these figures (where Vitals is installed) and the counts above.

**The window follows the capture date.** The reader's and Vitals' 90-day windows end at the run's own date, so the history's dates are
counted back from `--end` (today unless given): build it on the day of the audit, and run the audit within 54 days of it. The base
commits are three days apart, so the oldest commit is 36 days before the end, the newest fixture commit 2 and the newest AI-attributed commit 5; every figure above holds
until a run 54 days after `--end` (the count of commits in the window then drops from 26), and the Vitals figures alone until 60 days
(the helper's first commit then leaves the window: 12 changes, risk 33.6). A test builds a history ending 45 days back, 9 days inside
the stated limit, and reads the same counts. After 85 days no AI commit is in the window (the whole-history count of 8 does not move).

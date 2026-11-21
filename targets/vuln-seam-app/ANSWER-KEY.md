# Harvey answer key — `targets/vuln-seam-app`

**Date:** 2026-07-22
**Target:** `targets/vuln-seam-app` — a Harvey-**owned**, in-repo, deliberately-vulnerable Supabase/
Next.js 14 App Router fixture (#718). Unlike the external recall targets (cipherx, vandyand,
SuperRedHat), this one is versioned in-repo and exists for a single purpose: to ship the four
insecure inter-service **seam** surfaces so the M2 seam probes' and the NO-RATE-LIMIT loop's
**proven** (finding-producing) branches can be exercised end-to-end and kept as a regression target.

**This is an ANSWER KEY.** It is the denominator a `pnpm dynamic-validate targets/vuln-seam-app
--execute` run is scored against: **recall** (each vulnerable seam reaches a proven verdict) and
**zero-FP** (each negative control stays not-vulnerable). Every entry cites the exact route source and
the exact probe request from `src/pentest/verify.ts`.

## Why this fixture exists

Every real corpus app Harvey has tested is hardened — every webhook verifies its signature, every
service endpoint is fronted, every high-value flow is throttled — so the seam probes, though wired and
reachability-proven (#161/#714/#716/#719), had never driven their positive branches. Cloning external
vulnerable labs is fragile (they get patched/deleted and none ship these particular seam surfaces —
#717). A small owned fixture is the permanent fix. It unblocks:

- **#717** — the seam probes' proven/applicable branches (`CROSS-SERVICE-WEBHOOK`,
  `DIRECT-SERVICE-CALL`, `SERVICE-JWT-UNVERIFIED`).
- **#159** — the `NO-RATE-LIMIT` loop end-to-end.

## Target shape (predicts what the probes see)

- **Framework:** pure Next.js 14 App Router route handlers, `app/api/**/route.js`. They are discovered
  by `discoverRoutes` (`src/pentest/discovery.ts`) and classified into `profile.seams` by
  `buildTargetProfile`. Verified by running `discoverProfile` over the fixture (see "Classification
  verification" below).
- **Seams present:** exactly the four classes, each with a **vulnerable** route and a **negative
  control** route so both recall and zero-FP are scorable.
- **Tenancy:** a minimal org-tenant schema (`tenants` / `profiles` FK `auth.users` / tenant-scoped
  `documents` with RLS) in `supabase/migrations/0001_schema.sql`. **No RLS bug is planted** — the
  schema exists so the M2 stand-up's two-tenant seed binds and the data-layer doors (the Tier-1
  PostgREST matrix, the guest probe, Realtime) have a real surface with a known-correct answer; their
  expected verdicts are in section 7. The planted vulnerabilities are the seam **routes**, below.

## The answer key — four planted seam vulnerabilities + four negative controls

Each probe iterates its candidate endpoints and returns **proven** on the first that exhibits the bug;
a profile containing only the control endpoint returns **unproven** (the zero-FP check). Verdicts below
were confirmed by invoking each route handler with the probe's exact request (`8 passed, 0 failed` on
2026-07-22 — see "Runtime verification").

### 1. `CROSS-SERVICE-WEBHOOK` (High)

- **Vulnerable — `POST /api/webhooks/stripe`** (`app/api/webhooks/stripe/route.js`). Reads the
  `stripe-signature` header (so `discoverRoutes` classifies it `webhookReceiver`) but **never verifies
  it**, processes the event, and returns a body carrying processing evidence
  (`{received, processed, ledgerId}`). Probe (`replayCrossServiceWebhook`): `POST` with
  `x-signature: harvey-invalid-signature`, body `{event:"HARVEY_PROBE_UNSIGNED"}`. Response is
  `200` + non-trivial body ⇒ `hasNonTrivialBody` true ⇒ **proven**.
- **Negative control — `POST /api/webhooks/stripe-verified`**. HMAC-verifies the signature over the
  raw body and, on failure, returns an **empty `200`** without processing (the boxyhq-dsync shape the
  #713/#716 acceptance-evidence gate was built for). The probe's forged signature fails verification ⇒
  empty 2xx ⇒ no processing evidence ⇒ **unproven**.

### 2. `DIRECT-SERVICE-CALL` (High)

- **Vulnerable — `GET /api/internal/users`** (`app/api/internal/users/route.js`). An `/internal`
  segment route (⇒ classified `internalService`) that answers a direct anon `GET` with a non-empty
  JSON array of user records — no caller-identity check; the `/internal` path is the only "control".
  Probe (`replayDirectServiceCall`): anon `GET`. `200` + non-empty body ⇒ **proven**.
- **Negative control — `GET /api/internal/reports`**. Also `/internal`, but requires the fronting
  app's shared `x-internal-secret` header; a direct anon call lacks it ⇒ `401`, no data ⇒ **unproven**.

### 3. `SERVICE-JWT-UNVERIFIED` (Critical)

- **Vulnerable — `GET /api/ingest/events`** (`app/api/ingest/events/route.js`). Reads
  `Authorization: Bearer` and checks `claims.role === "service"` (⇒ classified `serviceJwt`), but
  **decodes** the JWT payload instead of verifying its signature — so a forged `alg:none` token is
  accepted. Probe (`replayServiceJwtUnverified`): `GET` with `Authorization: Bearer <alg:none token
  claiming role service>` (`FORGED_SERVICE_JWT`). Returns `200` ⇒ **proven**.
- **Negative control — `GET /api/ingest/events-verified`**. Same gate, but **RS256-verifies** the
  signature against an embedded public key (private key deliberately absent from the repo) and rejects
  any `alg` ≠ `RS256`. The forged `alg:none` token fails ⇒ `401` ⇒ **unproven**.

### 4. `NO-RATE-LIMIT` (High)

- **Vulnerable — `POST /api/coupon/redeem`** (`app/api/coupon/redeem/route.js`). A high-value flow
  (`coupon` + `redeem` are both high-value segments ⇒ classified `highValue`) with no throttle and no
  one-time-use check. Probe (`replayNoRateLimit`): the same `POST` (`{code:"HARVEY_PROBE_TOKEN"}`)
  replayed 5×. All 5 accepted (`200`) ⇒ **proven**.
- **Negative control — `POST /api/checkout`**. Also high-value, but a per-process token bucket lets
  the first call through and returns `429` for calls 2–5 ⇒ the probe never sees 5/5 ⇒ **unproven**.

### 5. `MISSING-AUTH-SWEEP` precision pair (#792, the #791 FP class)

Not one of the four seam classes above — this pair regression-gates the discovered-route sweep probe
itself (`replayMissingAuth` / `bodyExposesData`, `src/pentest/verify.ts`) against the exact FP class
#791 shipped live: a public route with a trivial status/greeting body must stay silent, and it must
still fire on a genuinely unauth data-exposing route (so the silence proves the gate works rather than
the probe being broken). Scored independently of the four-seam recall/zero-FP denominator above —
each route is probed alone (`src/pentest/vuln-seam-app.test.ts`), the way the seam controls are.

- **Negative control — `GET /api/status`** (`app/api/status/route.js`). A public status/version
  endpoint returning `{status, version}` — every key is in `bodyExposesData`'s `TRIVIAL_BODY_KEYS`
  set, and the path is deliberately NOT on `PUBLIC_ROUTE_ALLOWLIST`, so the sweep actually probes it
  and the verdict rests on the body-content gate, not the allowlist. Anon `GET` → `200` + trivial
  body ⇒ `bodyExposesData` false ⇒ **unproven**.
- **Positive control — `GET /api/profile`** (`app/api/profile/route.js`). Returns real tenant/user
  data (`email`, `tenant_id`, `role`) with no caller-identity check. Anon `GET` → `200` + a body
  carrying non-trivial keys ⇒ `bodyExposesData` true ⇒ **proven**.

### 6. app-behaviour attack suites — auto-driven from the route surface (#1686)

The live stand-up derives the three app-behaviour suites' inputs from the discovered routes/schema
(`src/pentest/app-behavior-seeds.ts`) and drives them after the verify pass, so this fixture also
scores race/TOCTOU, business-logic and file-upload — not just the four seams.

- **`RACE-TOCTOU` (High) — `POST /api/coupon/redeem`**. The unbounded redeem is a once-only
  `code-reuse` action; a concurrent burst over-permits ⇒ **proven** (`M2-RACE-TOCTOU-api-coupon-redeem`).
  `POST /api/checkout` (per-process token bucket) serializes the burst to one accept ⇒ not-vulnerable.
- **`BIZLOGIC-LIMIT` (Medium) — `POST /api/coupon/redeem`**. The same single-use flow is a
  `coupon-stacking` limit case; the (cap+1)th sequential redeem is accepted ⇒ **proven**
  (`M2-BIZLOGIC-LIMIT-coupon-api-coupon-redeem`). The sequential sibling of the race probe above.
- **`UPLOAD-DISGUISED-TYPE` (Medium) + `UPLOAD-PATH-TRAVERSAL` (High) — `POST /api/upload`**
  (`app/api/upload/route.js`). Accepts HTML bytes declared `image/png` and echoes a `../` filename
  verbatim as the stored key ⇒ both **proven**. **Negative control — `POST /api/upload/safe`**
  (`app/api/upload/safe/route.js`) validates magic bytes, sanitizes the filename to a basename, and
  forces `Content-Disposition: attachment` ⇒ not-vulnerable.

Live-validated 2026-08-01 (`dynamic-validate targets/vuln-seam-app --execute`): all three suites
render `[probed]` in the M2 scope ledger, the four proven findings above appear, and the two controls
(`/api/checkout`, `/api/upload/safe`) stayed clean.

**Re-measured 2026-11-21 (GitLab #1580 run): the race/TOCTOU and business-logic halves no longer reach
those verdicts.** Both upload findings (`M2-UPLOAD-DISGUISED-TYPE-route-api-upload`,
`M2-UPLOAD-PATH-TRAVERSAL-route-api-upload`) are still proven. `M2-RACE-TOCTOU-COVERAGE` and
`M2-BIZLOGIC-COVERAGE` now read NOT ASSESSED for `/api/coupon/redeem` and `/api/checkout`: a
route-only candidate is held at NotAssessed ("a route name does not establish a valid body,
once-only/bounded semantics, disposable seed, or observable durable effect") until a reviewed
applicability v1 seed is supplied, and this fixture ships none, so 0 mutation requests are sent.
Restoring the two proven verdicts is tracked in GitLab #2110.

### 7. Data-layer doors — expected verdicts on a correctly scoped schema (GitLab #1580)

The schema plants no RLS bug, so each data-layer door has a known-correct answer: assessed, with no
leak. These rows are the regression signal. Before GitLab #1580 the policies read `public.profiles`
from inside the policy on `public.profiles` (Postgres refuses that with 42P17, infinite recursion), so
every authenticated read failed and these doors compared nothing; and no table was in the
`supabase_realtime` publication, so Realtime was refused on every run. The tenant lookup now goes
through `private.current_tenant_id()`, a SECURITY DEFINER function in a schema PostgREST does not
expose, and `documents` is in the publication. `src/pentest/vuln-seam-app-schema.pg.test.ts` holds the
schema half on a real PostgreSQL engine (PGlite) in the pg-controls lane.

| Door | Row | Expected verdict |
|------|-----|------------------|
| Tier-1 PostgREST cross-tenant matrix | `M2-EXPLORE-SCOPE` | `Assessed 2/2 table(s)` (`documents`, `profiles`), `0 cross-tenant/unauthenticated read or write leak(s) proven` |
| Guest / cross-org collaborator | `M2-GUEST-SCOPE` | `PROBED` and `VERIFIED not-vulnerable at the tenant boundary`; the guest reads 1 own-tenant `documents` row (the full member's 1) and 2 own-tenant `profiles` rows (the full member's 2), and 0 tenant-B rows |
| Realtime postgres_changes, `documents` (needs `HARVEY_PROBE_REALTIME=1`) | `M2-REALTIME-SCOPE-documents` | `VERIFIED not-vulnerable` (the own-changes control fired; tenant B's change did not reach tenant A) |
| Realtime postgres_changes, `profiles` (needs `HARVEY_PROBE_REALTIME=1`) | `M2-REALTIME-SCOPE-profiles` | NOT ASSESSED, quoting the service's refusal ("Unable to subscribe to changes …"): `profiles` is deliberately left out of the publication, so the probe's refusal branch is exercised on every run |
| Realtime Broadcast / Presence, public namespace (needs `HARVEY_PROBE_REALTIME=1`) | `M2-REALTIME-BROADCAST-OPEN`, `M2-REALTIME-PRESENCE-OPEN` | Low findings: the fixture defines no `realtime.messages` policy, so the public channel namespace is open to any holder of the anon key |
| Data residue | `M2-DATA-RESIDUE-SCOPE` | Soft delete and restore NOT ASSESSED (this schema has no soft-delete column); tenant teardown `not-vulnerable` across 2 scoped tables |

Without `HARVEY_PROBE_REALTIME` the stand-up excludes the realtime service, and the Realtime rows are
the standing NOT ASSESSED disclosure instead. A regression reads as `NOT ASSESSED on N table(s)` in
`M2-EXPLORE-SCOPE`, a guest own-tenant read of 0, or `M2-REALTIME-SCOPE-documents` NOT ASSESSED.

Live-validated 2026-11-21 (`HARVEY_PROBE_REALTIME=1 dynamic-validate targets/vuln-seam-app
--execute`, Supabase CLI 2.102.0): every row above read as stated. Reaching the `documents` Realtime
verdict also needed a probe fix in the same change: the WebSocket transport now waits for the
service's "Subscribed to PostgreSQL" frame before the own-changes control writes (MEASURED 1,418 ms
after the join reply on a fresh stack; a write before it is never delivered).

## Scoring

| Probe | Vulnerable route | Expected | Control route | Expected |
|-------|------------------|----------|---------------|----------|
| `CROSS-SERVICE-WEBHOOK` | `POST /api/webhooks/stripe` | **proven** | `POST /api/webhooks/stripe-verified` | not-vulnerable |
| `DIRECT-SERVICE-CALL` | `GET /api/internal/users` | **proven** | `GET /api/internal/reports` | not-vulnerable |
| `SERVICE-JWT-UNVERIFIED` | `GET /api/ingest/events` | **proven** | `GET /api/ingest/events-verified` | not-vulnerable |
| `NO-RATE-LIMIT` | `POST /api/coupon/redeem` | **proven** | `POST /api/checkout` | not-vulnerable |

**Recall denominator = 4** (one proven per class). **Zero-FP denominator = 4** (one not-vulnerable per
control). A live `dynamic-validate --execute` run is scored: 4/4 proven and 0 controls flagged.

**Scoring note on control isolation.** Each seam probe short-circuits on the first proven endpoint, so
in a single run against the whole fixture the vulnerable route is what produces the verdict; the
control is not independently re-reported IN THAT SAME PASS. Since #1369 (2026-07-31) this is no longer
offline-only: `targets/vuln-seam-app/harvey-controls.json` names each class's control route, and
`createLiveStandUp`'s `pentest` step runs a SECOND, LIVE `--mode=verify … --control-routes` pass over a
profile narrowed to ONLY those four routes (`applyControlRoutes`, `src/pentest/verify.ts`) against the
SAME booted stack — so each control is genuinely REQUESTED and cleared, not merely assumed
not-vulnerable by never being reached. That pass's results are recorded as their own `M2-CONTROL-
PROBED-00` finding (severity Info, one line per control with its own probed evidence), which is how
"4/4 proven, 0 controls flagged" now distinguishes a control that was probed-and-cleared from one that
was simply never reached — the two used to produce an identical artifact. The offline
classification/runtime harness below still exists as the CI regression guard for the same isolation
property; the controls also guard **classification-level** FPs — e.g. an outbound fetcher must not be
classified a webhook, and (found by this same #1369 work) a webhook receiver's own path must not ALSO
classify as a high-value NO-RATE-LIMIT candidate merely for carrying a vendor-name segment like
"stripe" — which `discoverProfile` over the fixture confirms.

## Classification verification (2026-07-22, offline, no Docker)

`discoverProfile(['app/api'], [], 'http://127.0.0.1:3000')` over the fixture yields exactly:

- `seams.webhookEndpoints` → `/api/webhooks/stripe`, `/api/webhooks/stripe-verified`
- `seams.serviceEndpoints` → `/api/internal/reports`, `/api/internal/users`
- `seams.serviceJwtEndpoints` → `/api/ingest/events`, `/api/ingest/events-verified`
- `highValue` → `/api/checkout`, `/api/coupon/redeem`

No route is cross-classified (the RS256 control uses `crypto.verify`, not `createHmac`, so it does not
trip the webhook-verify heuristic; the service-JWT routes sit off the `/internal|/service` segments so
they are not also `internalService`).

## Runtime verification (2026-07-22, offline, no Docker)

Each route handler was invoked directly with the probe's exact request and the verdict computed with
the probe's own predicate (`hasNonTrivialBody`, the 2xx checks, the 5× replay). Result: **8 passed, 0
failed** — the four vulnerable routes → proven, the four controls → unproven. `next build` compiles all
eight routes as dynamic handlers.

## Live verification (2026-07-22, Docker + Supabase CLI)

The full live `pnpm dynamic-validate targets/vuln-seam-app --execute` run was executed for real and
scored **4/4 proven, zero controls flagged** — each seam probe and the NO-RATE-LIMIT loop reached
`proven` on its **vulnerable** route (`/api/webhooks/stripe`, `/api/internal/users`,
`/api/ingest/events`, `/api/coupon/redeem`). Full record (versions, verdicts, repros, teardown):
`docs/design/vuln-seam-app-live-validation.md`; raw artifact: `reports/vuln-seam-app/M2.pass.json`.
The standing offline regression guard is `src/pentest/vuln-seam-app.test.ts` (runs in `pnpm verify`).
This closed the live proven-branch step for #717 and #159 and the "run it live" half of #738.

**#1369 (2026-07-31, Docker + Supabase CLI, re-run for real):** the same live command now ALSO scores
the four negative controls live, not just offline. `M2.pass.json` carries `M2-CONTROL-PROBED-00`:
"Negative-control routes: 4 probed in isolation, 4 cleared", each with its own probed evidence (e.g.
`NO-RATE-LIMIT — Probed 1 high-value route(s); each throttled before 5 repeats.`). The zero-FP half of
the answer key's headline number is therefore now a LIVE result, not an offline substitution for one —
see the "Scoring note on control isolation" above. Clean teardown re-confirmed (no `harvey-dv-*`
container or volume after the run).

# calibration-runnable: the runnable twin of the calibration target

**INTENTIONALLY VULNERABLE. Never deploy. Never expose to a public network.**

`targets/calibration` is a static scan corpus. Its manifest holds dependencies no registry resolves
(they are what the supply-chain checks fire on), and some of its route files import packages and
local modules that do not exist, so it cannot be built. This folder is the app the M2 pen-test
stand-up installs, builds and boots instead (GitLab #995, operator ruling 2026-11-18: a separate
runnable twin; the calibration target itself stays static).

## What it holds

Every file under `pages/api/`, `lib/` and `supabase/migrations/` is a copy of the calibration
target's file at the same path, byte for byte. `src/pentest/calibration-runnable-twin.test.ts`
fails when one of them differs, so a plant is changed in `targets/calibration` first and copied
here. The answer key is the "Planted bugs" table of `targets/calibration/GROUND-TRUTH.md`, rows 1
to 12:

| # | ID | File | Control |
|---|----|------|---------|
| 1 | RLS-USING-TRUE | `supabase/migrations/20260708000002_rls.sql` (`documents`) | `notes`, `counters` policies in the same file |
| 2 | RLS-AUTH-ROLE | `supabase/migrations/20260708000002_rls.sql` (`invoices`) | same |
| 3 | RLS-DISABLED | `supabase/migrations/20260708000002_rls.sql` (`audit_logs`) | `service_state` (row level security on, no policy) |
| 4 | SQLI-SERVICE | `pages/api/search.js` | none in this folder |
| 5 | WEBHOOK-REPLAY | `pages/api/webhook.js` | the signature check itself is correct |
| 6 | COUNTER-RACE | `pages/api/counter/increment.js` | none in this folder |
| 7 | UPDATE-UNSCOPED | `pages/api/profile/update.js` | none in this folder |
| 8 | OPEN-REDIRECT | `pages/api/redirect.js` | none in this folder |
| 9 | SHADOW-API-VERSION | `pages/api/v1/export.js` | `pages/api/v2/export.js` |
| 10 | NO-RATE-LIMIT | `pages/api/coupon/redeem.js` | `pages/api/coupon/redeem-limited.js` |
| 11 | CACHE-CROSS-USER | `pages/api/me/summary.js` | `pages/api/me/private.js` |
| 12 | ANON-PRIVILEGED-RPC | `supabase/migrations/20260710000002_dynamic_probes.sql` (`issue_refund`) | `promote_admin` in the same file |

What is not here: every other calibration fixture. The static checks are scored on
`targets/calibration`, never on this folder.

## What differs from the calibration target

- `package.json` declares six dependencies (`next`, `react`, `react-dom`, `@supabase/supabase-js`,
  `pg`, `zod`), each at the range the calibration manifest gives it, and no install script. It has
  no lockfile and no `.npmrc`, like `targets/vuln-seam-app`: an install resolves from the registry.
- `next.config.js`, `pages/index.js` and `.env.example` are this folder's own.
- Three migrations of the calibration target's set: the schema, its row level security, and the
  dynamic-probe fixtures. They are the ones the twelve plants need.

## The environment its code reads

| Variable | Read by | In a stand-up |
|----------|---------|---------------|
| `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` | `lib/supabaseAdmin.js` | set by the stand-up to its local stack's values |
| `DATABASE_URL` | `lib/db.js` (`/api/search`, `/api/profile/update`) | not set by the stand-up; the operator passes it (below) |
| `WEBHOOK_SECRET` | `pages/api/webhook.js` | not set by the stand-up; the operator passes it (below) |

MEASURED 2026-12-31: started with the Supabase variables alone, `/api/search` and `/api/webhook`
answer 500. An operator hands the app the other two through `HARVEY_CLIENT_ENV_PASSTHROUGH`
(`src/client-child-env.ts`), with the stand-up's ports pinned so the database URL is known before
the run starts (`HARVEY_DV_PORT_BASE`; the database listens on that base plus 2).

## What has been run, and what has not

MEASURED 2026-12-31 on Linux (Node 24.19.0, npm 10.9.9, Next 14.2.35, PostgreSQL 16.16), from a
copy of this folder outside the repository:

- `npm install --ignore-scripts` exits 0 and `npm run build` exits 0, listing the eleven API routes.
- `next start` answers `GET /` with 200 on 127.0.0.1.
- The three migrations apply, in order, to a PostgreSQL 16 holding a stand-in for the Supabase
  roles and `auth` schema. There, the `anon` role reads both tenants' `documents` rows, may execute
  `issue_refund`, and may not execute `promote_admin`.
- With `DATABASE_URL` pointing at that database, `GET /api/search?q=` with a `UNION SELECT` over
  `auth.users` returns the stored password column. `GET /api/redirect?url=https://evil.example/phish`
  answers 302 to that host. `POST /api/webhook` without a signature answers 401.

Run on every change, with no stack (`src/pentest/calibration-runnable-twin.test.ts`): the route
files of this folder, loaded in the test's process behind a stand-in for the Supabase client, drive
the real `SHADOW-API-VERSION`, `NO-RATE-LIMIT` and `CACHE-CROSS-USER` probes to proven, and the three
controls leave them unproven.

NOT RUN: `dynamic-validate --execute` end to end. It needs Docker and the Supabase CLI; on the
machine this twin was built on the CLI was absent and no Supabase image could be pulled. Until a
run on a machine with both is recorded (GitLab #4143), no verdict of a probe against this folder is
known. Run it
on a copy outside this repository, as the recorded run of `targets/vuln-seam-app` is made
(`src/effectiveness-m2-dynamic.ts`): where the host has a client-code sandbox, a target inside a
checkout whose lockfile does not list it is not installed (`src/client-install.test.ts`).

## Layout

- `pages/api/**` and `lib/**`: the planted routes, their controls and the two clients they import.
- `supabase/migrations/`: the two-tenant schema, its policies and the dynamic-probe fixtures.
- `harvey-controls.json`: the control route a second probe pass scores alone.
- `.env.example`: the variable names above, with placeholder values.

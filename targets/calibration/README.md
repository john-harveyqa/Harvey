# Calibration target

> **INTENTIONALLY VULNERABLE — do not deploy, host, or expose this app.**
> It exists only as controlled ground truth for the Harvey audit scanner. Run it on a
> local, throwaway Supabase stack and nothing else. See `GROUND-TRUTH.md` for the
> complete list of planted bugs.

A tiny two-tenant Next.js + Supabase app with a known set of deliberately-planted
security bugs — one per severity tier and then some — so the scanner's precision/recall
can be measured against a fixed answer key.

## Layout

```
targets/calibration/
  supabase/
    config.toml          # local stack config (from `supabase init`)
    migrations/
      20260708000001_schema.sql   # tables + current_tenant_id() helper
      20260708000002_rls.sql      # RLS policies (contains planted bugs)
    seed.sql             # 2 tenants, 2 users, per-tenant data
  pages/                 # Next.js pages-router routes (contain planted bugs)
    api/...
  lib/                   # supabase service client + pg pool
  GROUND-TRUTH.md        # the answer key
```

## Stand it up locally

Requires Docker and the Supabase CLI.

```bash
cd targets/calibration

# 1. Start the local Supabase stack (Postgres, Auth, PostgREST, Studio).
supabase start

# 2. Apply migrations + run seed.sql from scratch.
supabase db reset
```

`supabase start` prints the local API URL, anon key, and service-role key. Studio is at
http://localhost:54323.

### The Next.js app is not run from this folder

The RLS bugs (#1–#3) are exercised directly against PostgREST / the DB and need no app.

The database is the local one that `supabase start` brings up, with the Supabase CLI's standard
local login:

```
postgresql://postgres:postgres@127.0.0.1:54322/postgres
```

This target is a static scan corpus and is not stood up as an app (operator ruling 2026-11-18,
GitLab #995). Its `package.json` depends on fixtures no registry resolves, so `npm install` fails
here. The API-route bugs (#4 and up) are exercised on the runnable twin,
`targets/calibration-runnable`, whose `pages/api`, `lib` and `supabase/migrations` are byte-for-byte
copies of this folder's; its README says how to run it and what has been run on it.

## Seeded logins (local only)

| User | Email | Password | Tenant |
|------|-------|----------|--------|
| Alice | `alice@tenant-a.test` | `password123` | A |
| Bob | `bob@tenant-b.test` | `password123` | B |

## Out of scope (follow-ups)

- Running the scanner / `/vuln-scan` against this target and recording precision/recall —
  depends on tooling from sibling issues.
- Any secondary external sanity-check target.

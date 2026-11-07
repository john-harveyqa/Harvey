# Harvey answer key — `targets/ssr-cookie-app`

**Target:** a Harvey-owned, in-repo, deliberately-vulnerable Next.js 14 App Router fixture whose
route handler authenticates through **@supabase/ssr cookies** (GitLab #1540). Clean dependencies, so
it boots under the M2 live stand-up (`dynamic-validate --execute`).

**This is an ANSWER KEY** for one question: does the authenticated app-route probe reach a handler
that reads its session from cookies and ignores the `Authorization` header?

## Planted vulnerability

### NO-RATE-LIMIT (High) behind a cookie-session gate

- **`GET|POST /api/checkout`** (`app/api/checkout/route.js`). Builds `createServerClient` over the
  request's cookies and calls `auth.getUser()`, which validates the session against the local
  Supabase Auth server. No session ⇒ 401. A valid session ⇒ 200, every time: the flow carries no
  throttle.
- **Expected with the cookie transport:** the NO-RATE-LIMIT replay presents Tenant A's session as an
  `sb-<ref>-auth-token` cookie alongside the Bearer header, reaches the handler, and is accepted 5/5
  ⇒ **proven**.
- **Expected with a Bearer-only probe (the pre-#1540 behaviour):** every repeat answers 401 at the
  gate ⇒ the class is **NOT ASSESSED**, and its evidence names the transport it presented
  (`an Authorization: Bearer header`). A `cleared` verdict here would be the defect.

## Not planted

No RLS bug. `tenants` / `profiles` / tenant-scoped `documents` with same-tenant RLS exist only so the
two-tenant seed binds and the PostgREST cross-tenant matrix has a surface.

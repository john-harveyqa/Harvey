# `targets/ssr-cookie-app`

A Harvey-**owned**, in-repo, deliberately-vulnerable Supabase/Next.js 14 App Router fixture
(GitLab #1540). Its one API route authenticates the way most Next + Supabase apps do: through
`@supabase/ssr`'s `createServerClient`, which reads the session from cookies and never looks at an
`Authorization` header. It exists to prove the M2 live stand-up's authenticated app-route probes
reach such a handler instead of measuring their own credential transport.

## How to run the live proof

```bash
# needs Docker + the Supabase CLI
tools/harvey-tsx src/cli/dynamic-validate.ts targets/ssr-cookie-app --execute \
  --out /tmp/ssr-cookie-app
```

Read `M2-APP-ROUTE-COVERAGE` and `M2-APP-NO-RATE-LIMIT` in `/tmp/ssr-cookie-app/M2.pass.json`
against [ANSWER-KEY.md](ANSWER-KEY.md).

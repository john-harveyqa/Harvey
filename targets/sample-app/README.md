# Tideboard (sample app)

Tideboard is a small multi-tenant work tracker (Next.js 14, Supabase, TypeScript): tenants own projects, tasks,
invoices, orders and subscriptions, files go to Supabase Storage, and a payment provider calls back over webhooks.

**It is deliberately vulnerable.** Harvey builds its public sample report from this app (GitLab #2984, phase A is
#2986). Every defect is planted on purpose and listed in [`ANSWER-KEY.md`](ANSWER-KEY.md). Never deploy it. All
credentials, keys, hosts and e-mail addresses in it are synthetic placeholders; none is live.

Unlike `targets/calibration`, which is a detector answer key and not an app, this one is built to be run:

- it installs from the public registry with a committed lockfile (`package-lock.json`),
- `next build` succeeds,
- it boots against a local Supabase stack (`supabase/`, migrations and seed),
- it has a real test suite under one runner (vitest) and a Stryker config that mutates all of its source,
- it is written in TypeScript only, so no module has to report a language it cannot read.

## Prove it works

```bash
cd targets/sample-app
npm ci                  # installs from package-lock.json
npx next build          # must exit 0
npx vitest run          # the app's own tests
npx tsc --noEmit        # type check
```

`src/sample-app-imports.test.ts` (Harvey's light suite) keeps every import in the app pointing at a file, an exported
binding and a declared package, so a deleted file, a renamed export or a missing dependency fails there before it
fails a build.

## Live stack

```bash
colima start default --memory 4 --cpu 4      # macOS
cd targets/sample-app
supabase start -x vector,logflare            # the default start fails on the vector container under colima
tools/harvey-tsx src/cli/dynamic-validate.ts targets/sample-app --execute
```

`npm start` binds to 127.0.0.1 on purpose: `/api/diagnostics` runs a shell command built from the request.

## Git history of its own

The app is a sub-folder of Harvey's repository, so a scan of it has no history for the git-history secret scan or the
churn and knowledge-risk analysis. `scripts/materialize-history.mjs <dir>` copies the app into a fresh directory with a
deterministic history (fixed authors and messages, dates counted back from an end date: the same input and end date give the same commit ids; the hotspot analysis reads only the last 90 days, so build it close to the audit date). A scan of that
directory reads it like a client repository, and it also removes the sub-folder path-base problem of GitLab #2982. The
synthetic credential the history carries exists only in the generated directory.

```bash
node targets/sample-app/scripts/materialize-history.mjs "$TMPDIR/tideboard-history"
(cd "$TMPDIR/tideboard-history" && npm ci)
tools/harvey-tsx src/cli/run-audit.ts "$TMPDIR/tideboard-history" --findings-out findings.json
```

## Outside Harvey's own measurements

`targets/**` is excluded from Harvey's lint, vitest and coverage census, and nothing in `src/scan/calibration*` reads
this folder, so `validate-calibration` is unchanged by it.

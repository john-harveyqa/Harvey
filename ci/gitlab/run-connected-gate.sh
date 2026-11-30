#!/usr/bin/env bash
set -euo pipefail

# The live-tier corpus gate's venue (GitLab #887): stand up the calibration fixture's Supabase stack,
# score src/cli/validate-connected.ts against it, then prove the gate goes red (exit 2, nothing
# scored) with the stack unreachable. Run by the heavy:connected job after install-docker-cli.sh
# and install-supabase-cli.sh.
#
# HARVEY_CONNECTED_DB_HOST is where the stack publishes its ports: 127.0.0.1 for a local Docker
# daemon, the dind service alias (`docker`) in CI, where the daemon is another container. The CLI
# publishes on 0.0.0.0, so the service alias reaches it.
#
# Only what the gate scores is started. The local venue is Postgres; the connected venue is
# PostgREST (`rest`) behind Kong; gotrue stays because Kong routes to it; storage-api stays because
# `supabase start` seeds the [storage.buckets.*] of config.toml through it and P-STORAGE-PUBLIC is
# the `avatars` bucket declared there (MEASURED 2026-10-28 on 2.102.0: with storage-api excluded the
# stand-up still exits 0 and the migration's INSERTs into storage.buckets apply, but `avatars` never
# exists and the gate reports `Scored 20/24; 1 failing` on P-STORAGE-PUBLIC; with it kept, 20/24 and
# 0 failing). Everything else is excluded, and edge-runtime deliberately so:
# targets/calibration/supabase/config.toml declares [functions.admin-refund] and
# [functions.user-profile] with no handler directory (the P-EDGEFN-VERIFY-JWT-OFF plant reads
# config.toml only), and the CLI aborts at the edge-runtime step with `failed to read file: open
# .../functions/admin-refund/index.ts` (MEASURED 2026-07-31 on supabase/setup-cli latest, and again
# on 2.122.0 on 2026-10-27). Not starting the one service the fixture was never written for is the
# fix its design implies.
#
# The exclusion names are the pinned CLI's. 2.102.0 accepts exactly: edge-runtime, gotrue, imgproxy,
# kong, logflare, mailpit, postgres-meta, postgrest, realtime, storage-api, studio, supavisor,
# vector. Any other name is NOT an error: the CLI prints `WARNING: The following container names are
# not valid to exclude: ...` and starts that service anyway (MEASURED 2026-10-28: a list naming
# inbucket, analytics, storage, meta started Mailpit and Storage and pulled logflare). A version bump
# in install-supabase-cli.sh must re-run this stand-up and read that warning line, because a renamed
# service silently rejoins the stack.
# MEASURED 2026-10-28 on an isolated copy of the fixture: this exact stand-up exits 0 under 2.102.0
# with db, auth, kong, rest and storage running, and the gate then scores 20 of 24 live rows, all
# held.

host="${HARVEY_CONNECTED_DB_HOST:-127.0.0.1}"
db_url="postgresql://postgres:postgres@${host}:54322/postgres"
rest_url="http://${host}:54321/rest/v1"
# psql is the product's Advisor pass (runSplinter shells out to it): without it the scan discloses
# SB-SPLINTER-FAIL-00 and 12 advisor-backed rows miss (MEASURED 2026-10-28, job 17558989927 and the
# same locally with psql hidden), so its absence is a setup failure here, not a red score later.
for binary in docker supabase psql; do
  command -v "$binary" >/dev/null || { printf '%s is not on PATH; the live stack cannot be stood up or scored\n' "$binary" >&2; exit 1; }
done

supabase start --workdir targets/calibration \
  -x edge-runtime,studio,imgproxy,mailpit,logflare,vector,postgres-meta,realtime

# Two independent gates (GitLab #1042): a red score must not skip the control that proves the gate
# can go red, and the control must not hide a red score.
# GitLab #2272: the connection string, password included, goes to the gate in SUPABASE_LOCAL_DB_URL, never in argv,
# which every user on the runner can read and the job log keeps; validate-connected refuses --db with a password.
# The assignment prefixes the `gate` call, so bash exports it to that one gate's command and to nothing after it,
# and no process (not even `env`) carries it in its argv.
source ci/gitlab/independent-gates.sh
SUPABASE_LOCAL_DB_URL="$db_url" gate connected-gate pnpm validate:connected --rest-url "$rest_url"
SUPABASE_LOCAL_DB_URL=postgresql://postgres:postgres@127.0.0.1:1/postgres gate connected-stack-down ci/gitlab/expect-failure.sh --exit 2 "connected gate with the stack unreachable scores nothing and exits 2" pnpm validate:connected --rest-url http://127.0.0.1:1/rest/v1
gates_verdict connected-gate connected-stack-down

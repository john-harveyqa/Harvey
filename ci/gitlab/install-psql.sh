#!/usr/bin/env bash
set -euo pipefail

# `psql` for heavy:connected (GitLab #887). The product's Supabase Advisor pass
# (src/scan/supabase-splinter.ts#runSplinter) shells out to psql; without it the pass returns
# `psql not found on PATH`, the scan discloses SB-SPLINTER-FAIL-00 and every advisor-backed corpus
# row misses. MEASURED 2026-10-28: the third hosted run (job 17558989927) scored 20/24 with 12
# failing on exactly that; the same 12 rows fail locally with psql hidden from PATH and pass with
# it present. The node:24.19.0-bookworm image ships no psql; Debian bookworm's postgresql-client-15
# (15.19-0+deb12u1 on 2026-10-28) runs src/scan/rules/splinter.sql against the stack's Postgres 17
# with output identical to psql 18.4 (203 rows, sorted diff empty).
#
# Runs as ROOT, before the job drops to the unprivileged user: apt needs it, and this is the one
# install in the job that is a distribution package rather than a hash-pinned download. The pin is
# the major version; the exact Debian revision is printed so the job log records what ran.
test "$(id -u)" = 0 || { printf 'install-psql.sh must run as root (apt); got uid %s\n' "$(id -u)" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends postgresql-client-15
rm -rf /var/lib/apt/lists/*
psql --version
dpkg-query --show --showformat='psql package ${Package} ${Version}\n' postgresql-client-15

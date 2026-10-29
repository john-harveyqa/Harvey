#!/usr/bin/env bash
set -euo pipefail

# The Supabase CLI for heavy:connected (GitLab #887), hash-pinned the way install-docker-cli.sh pins
# the Docker client. The pin is load-bearing and MEASURED, not chosen for convenience:
#   - 2.102.0 (released 2026-05-29) pulls supabase/postgres 17.6.1.131, under which every calibration
#     migration applies and the gate scores 20 of 24 live rows (fresh isolated stack, 2026-10-28).
#   - 2.122.0 (current on 2026-10-27) pulls supabase/postgres 17.11.0.006, under which migration
#     20260728000001_connected_postgrest_realtime.sql, the P-REALTIME-NO-AUTHZ plant, fails with
#     `must be owner of table messages (SQLSTATE 42501)`: `postgres` can no longer alter
#     realtime.messages there. The stand-up stops before the stack the gate scores exists.
# Whether to adapt that plant to the newer image or keep this pin is an operator decision tracked on
# #887's remainder; bump the version only with a measured stand-up on the new image.
readonly supabase_version=2.102.0
# Sourced into the same shell as install-docker-cli.sh, which already holds `bin_dir` readonly, so
# this file's copy has its own name (MEASURED: job 17557747229 died at `bin_dir: readonly variable`).
readonly supabase_bin_dir="${HARVEY_TOOL_BIN:-$CI_PROJECT_DIR/.harvey-tools/bin}"
case "$(uname -m)" in
  x86_64) supabase_arch=amd64; supabase_sha256=9c0421ba8089ff2ade90654a05441ac04de4a430f852591323319542ec101872 ;;
  aarch64|arm64) supabase_arch=arm64; supabase_sha256=9352315ddeeff701a348909a767dee3e19e798a551906482c7ac27012a403607 ;;
  *) printf 'Unsupported Linux architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "$supabase_bin_dir"
archive="$supabase_bin_dir/supabase-$supabase_version.tar.gz"
curl --fail --silent --show-error --location --output "$archive" \
  "https://github.com/supabase/cli/releases/download/v${supabase_version}/supabase_${supabase_version}_linux_${supabase_arch}.tar.gz"
printf '%s  %s\n' "$supabase_sha256" "$archive" | sha256sum --check --strict
# The 2.102.0 Linux tarballs (arm64 and amd64, MEASURED 2026-10-28 by listing both) hold exactly two
# members, `supabase` and `supabase-go`: the first is a shim that execs the second from its own
# directory and dies `Could not find the supabase-go binary` without it (job 17558368754). Extract
# both, side by side, and say so before the first call.
tar -xzf "$archive" -C "$supabase_bin_dir" supabase supabase-go
rm -f "$archive"
for member in supabase supabase-go; do
  test -x "$supabase_bin_dir/$member" || { printf '%s was not extracted next to the shim in %s\n' "$member" "$supabase_bin_dir" >&2; exit 1; }
done
export PATH="$supabase_bin_dir:$PATH"
test "$(supabase --version)" = "$supabase_version"
printf 'Supabase CLI %s installed in %s\n' "$supabase_version" "$supabase_bin_dir"

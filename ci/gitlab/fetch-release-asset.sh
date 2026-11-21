#!/usr/bin/env bash
# Sourced, never run: fetch_asset, the one way a CI helper takes a pinned release asset from the
# network (GitLab #1809). Sourced by ci/gitlab/install-mechanical-binaries.sh, which sets the pins.
#
# Why: a single 504 from github.com on two nights running ended every heavy job before its first
# test, on a download with no retry and no cache. The rules below are what the installer now holds:
#
#   - An asset already in the download directory is used only if its SHA-256 matches the pin. A cache
#     entry that is stale, truncated or tampered with is discarded and downloaded again; it never runs
#     and never fails the job by itself.
#   - A download that fails (curl exits non-zero, a 5xx included) is repeated after a doubling pause
#     (5, 10, 20, 40 s) while attempts remain and the budget shared by every asset in the shell has not
#     run out. The last failure ends the job loud and names the URL, so a truly missing asset still fails.
#   - A complete download whose SHA-256 differs from the pin fails at once and is never repeated: a
#     complete file that is the wrong file is not a transient fault.
#   - Worst case added to a job, reached only when every attempt hangs to its time limit: the budget,
#     plus the longest pause, plus one last attempt for each of three assets = 240 + 40 + 3 x 120 = 640 s,
#     against the 20 minute (heavy:render-fidelity, heavy:dry-run-drift) to 30 minute job limits.
#     A 504 answers at once, so a bad minute at the host costs the 75 s of pauses.
#
# The names are prefixed `fetch_` because several installers are sourced into one shell and a name two
# of them declare readonly ends the job at the second declaration (job 17557747229).
readonly fetch_attempts="${HARVEY_DOWNLOAD_ATTEMPTS:-5}"
readonly fetch_retry_delay="${HARVEY_DOWNLOAD_RETRY_DELAY:-5}"
readonly fetch_budget="${HARVEY_DOWNLOAD_BUDGET:-240}"
readonly fetch_max_time="${HARVEY_DOWNLOAD_MAX_TIME:-120}"
fetch_deadline=""

# Compares the first field of `sha256sum <file>` with the pin, so it does not depend on the GNU-only
# `--check --strict` flags: the same function runs in the job's Debian image and on a developer's Mac.
fetch_sha256_matches() { local actual; actual=$(sha256sum -- "$1") || return 1; [[ ${actual%% *} == "$2" ]]; }

# fetch_asset <url> <file> <sha256> leaves a copy of the asset at <file> whose SHA-256 is <sha256>:
# the cached copy when it still matches, otherwise a fresh download that does.
fetch_asset() {
  local url=$1 file=$2 sha256=$3 attempt=1 factor=1 pause
  if [[ -f $file ]]; then
    if fetch_sha256_matches "$file" "$sha256"; then
      printf 'Using the cached %s (checksum matches)\n' "${file##*/}"
      return 0
    fi
    printf 'The cached %s fails its checksum; discarding it and downloading again\n' "${file##*/}" >&2
    rm -f -- "$file"
  fi
  # One budget for the whole shell, started at the first download that is actually needed.
  : "${fetch_deadline:=$((SECONDS + fetch_budget))}"
  while :; do
    rm -f -- "$file.partial"
    if curl --fail --silent --show-error --location --connect-timeout 20 --max-time "$fetch_max_time" \
         --output "$file.partial" "$url"; then
      if fetch_sha256_matches "$file.partial" "$sha256"; then
        mv -f -- "$file.partial" "$file"
        return 0
      fi
      rm -f -- "$file.partial"
      printf 'Checksum mismatch for %s: the download is complete but is not the pinned release asset\n' "${file##*/}" >&2
      return 1
    fi
    if (( attempt >= fetch_attempts || SECONDS >= fetch_deadline )); then
      printf 'Download of %s failed after %s attempt(s): %s\n' "${file##*/}" "$attempt" "$url" >&2
      rm -f -- "$file.partial"
      return 1
    fi
    pause=$((fetch_retry_delay * factor))
    factor=$((factor * 2))
    printf 'Download of %s failed (attempt %s of %s); retrying in %s s\n' "${file##*/}" "$attempt" "$fetch_attempts" "$pause" >&2
    sleep "$pause"
    attempt=$((attempt + 1))
  done
}

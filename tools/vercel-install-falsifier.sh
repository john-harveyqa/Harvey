#!/bin/bash
# Falsifier for GitLab #1902: does the site's deploy upload install with no credentials?
# Usage: tools/vercel-install-falsifier.sh [--vercel-build] [<git revision>]   (default HEAD)
#
# A Vercel build machine receives only what .vercelignore lets `vercel deploy` upload, has an empty
# pnpm store and holds no git credentials. This replays that install: it exports the allowlisted
# top-level entries of the revision into a fresh directory, gives pnpm a fresh HOME, an empty store
# and a git that reads no credential helper and may not prompt, and runs the frozen install from
# site/, the project's Root Directory. Network is not cut: the registry is reachable, as it is on
# Vercel, so a public dependency passes and one that needs a credential (the private git dependency
# GitLab #1902 found) fails here as it did there.
#
# --vercel-build runs Vercel's own builder instead (`vercel build`, with a `vercel` CLI on PATH), in
# the same isolation: its default install, then `next build`. The project settings it is given are
# the ones GitLab #1902 measured with (framework nextjs, Root Directory site), not read from the
# real Vercel project, so a custom install command or environment there is not reproduced.
#
# Exit 0 when the install (or the build) finished, 1 when it failed, 127 when the replay could not
# be set up (git, pnpm, vercel or the revision missing, or a .vercelignore that is not an allowlist).
mode=install
[ "${1:-}" = --vercel-build ] && { mode=vercel-build; shift; }
command -v git >/dev/null || { echo "NOT-CHECKED: PATH has no git" >&2; exit 127; }
command -v pnpm >/dev/null || { echo "NOT-CHECKED: PATH has no pnpm" >&2; exit 127; }
[ "$mode" = install ] || command -v vercel >/dev/null || { echo "NOT-CHECKED: PATH has no vercel CLI" >&2; exit 127; }
root=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel) || exit 127
rev=${1:-HEAD}
git -C "$root" rev-parse --verify -q "$rev^{commit}" >/dev/null || { echo "NOT-CHECKED: $rev is not a commit" >&2; exit 127; }

ignore=$(git -C "$root" show "$rev:.vercelignore") || { echo "NOT-CHECKED: $rev has no .vercelignore" >&2; exit 127; }
grep -qx '/\*' <<<"$ignore" || { echo "NOT-CHECKED: .vercelignore at $rev does not exclude every top-level entry (/*)" >&2; exit 127; }
mapfile -t allowed < <(sed -n 's|^!/\([^/*][^/*]*\)/*$|\1|p' <<<"$ignore")
[ "${#allowed[@]}" -gt 0 ] || { echo "NOT-CHECKED: .vercelignore at $rev allows nothing" >&2; exit 127; }
mapfile -t present < <(git -C "$root" ls-tree --name-only "$rev" -- "${allowed[@]}")

d=$(mktemp -d) || exit 127
trap 'chmod -R u+w "$d" 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/upload" "$d/home" || exit 127
git -C "$root" archive "$rev" -- "${present[@]}" | tar -x -C "$d/upload" || { echo "NOT-CHECKED: could not export $rev" >&2; exit 127; }
echo "upload of $rev: ${present[*]}"
[ -d "$d/upload/site" ] || { echo "NOT-CHECKED: the upload has no site/ directory" >&2; exit 127; }

if [ "$mode" = install ]; then
  run=(pnpm install --frozen-lockfile --store-dir "$d/store")
  dir=$d/upload/site
else
  mkdir -p "$d/upload/.vercel" || exit 127
  printf '%s\n' '{"projectId":"prj_offline_replay","orgId":"team_offline_replay","settings":{"framework":"nextjs","rootDirectory":"site","installCommand":null,"buildCommand":null,"outputDirectory":null}}' >"$d/upload/.vercel/project.json"
  run=("$(command -v vercel)" build --yes)
  dir=$d/upload
fi

# Only the variables that route the registry through a proxy pass in; none of them carries a git credential.
pass=()
for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy NODE_EXTRA_CA_CERTS SSL_CERT_FILE; do
  [ -n "${!name:-}" ] && pass+=("$name=${!name}")
done
(cd "$dir" && env -i "${pass[@]}" PATH="$PATH" HOME="$d/home" XDG_CONFIG_HOME="$d/home/.config" \
  XDG_CACHE_HOME="$d/home/.cache" XDG_DATA_HOME="$d/home/.local/share" CI=1 \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/false SSH_ASKPASS=/bin/false \
  GIT_SSH_COMMAND="ssh -F /dev/null -o IdentityAgent=none -o IdentitiesOnly=yes -o IdentityFile=/dev/null -o BatchMode=yes" \
  VERCEL_TELEMETRY_DISABLED=1 NEXT_TELEMETRY_DISABLED=1 "${run[@]}" 2>&1)
rc=$?
echo "RESULT rev=$(git -C "$root" rev-parse --short "$rev") mode=$mode exit=$rc"
[ "$rc" -eq 0 ] && exit 0
exit 1

#!/usr/bin/env bash
set -euo pipefail

test "${CI_PIPELINE_SOURCE:-}" = "web" -o "${CI_PIPELINE_SOURCE:-}" = "api"
test "${CI_COMMIT_BRANCH:-}" = "${CI_DEFAULT_BRANCH:-}"
test "$(/usr/bin/uname -s)" = "Darwin"
test "$(/usr/bin/uname -m)" = "arm64"
test -x /usr/bin/sandbox-exec
python=$(/usr/bin/xcrun --find python3)
test -x "$python"

profile=$(mktemp)
trap 'rm -f "$profile"' EXIT
printf '%s\n' '(version 1)' '(allow default)' '(deny network*)' > "$profile"
if /usr/bin/sandbox-exec -f "$profile" /usr/bin/curl --max-time 2 https://example.com >/dev/null 2>&1; then
  printf 'Seatbelt network denial did not fire\n' >&2
  exit 1
fi
"$python" -I -S -c 'import subprocess; subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,pgid=,stat="], check=True, stdout=subprocess.DEVNULL)'
printf 'GitLab macOS ARM64 runner exposes xcrun Python, Seatbelt denial, and process census\n'

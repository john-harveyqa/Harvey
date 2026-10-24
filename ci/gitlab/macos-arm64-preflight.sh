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
# A denial probe that merely "fails" proves nothing: it fails the same way on an offline runner, an
# unreachable host or a profile that denies nothing. So the probe targets a loopback listener this
# script owns, must succeed outside Seatbelt (the positive control), and inside Seatbelt must fail
# with EPERM specifically, which is what a network denial returns (exit 3), not a refusal (exit 4).
"$python" -I -S - "$profile" <<'PY'
import socket, subprocess, sys

profile = sys.argv[1]
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
probe = [sys.executable, "-I", "-S", "-c",
         "import socket, sys\n"
         "try: socket.create_connection(('127.0.0.1', int(sys.argv[1])), 2)\n"
         "except PermissionError: sys.exit(3)\n"
         "except OSError: sys.exit(4)\n",
         str(listener.getsockname()[1])]
control = subprocess.run(probe).returncode
if control != 0:
    sys.exit("loopback connect failed outside Seatbelt (exit %d): the denial probe would pass vacuously" % control)
denied = subprocess.run(["/usr/bin/sandbox-exec", "-f", profile] + probe).returncode
if denied != 3:
    sys.exit("Seatbelt network denial did not fire: sandboxed loopback connect exited %d, expected 3 (EPERM)" % denied)
PY
"$python" -I -S -c 'import subprocess; subprocess.run(["/bin/ps", "-axo", "pid=,ppid=,pgid=,stat="], check=True, stdout=subprocess.DEVNULL)'
printf 'GitLab macOS ARM64 runner exposes xcrun Python, Seatbelt denial, and process census\n'

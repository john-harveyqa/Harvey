#!/usr/bin/env bash
set -euo pipefail

# These packages supply the JSON receipts and Python environments consumed by
# contract/heavy/scored and delivery/scanner jobs. The Node image lacks both.
readonly jq_version=1.6-2.1+deb12u2
readonly python_venv_version=3.11.2-1+b1
apt-get update -o Acquire::Retries=3
DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends --yes \
  "jq=$jq_version" "python3-venv=$python_venv_version"

# Fail in setup if the reviewed image loses a capability used downstream.
for binary in chown id realpath runuser bash corepack curl date find git grep gzip jq make g++ node npm ps \
  python3 sed sha256sum tar tee timeout tr unzip xargs xz; do
  command -v "$binary" >/dev/null || { printf 'Required GitLab runtime tool is missing: %s\n' "$binary" >&2; exit 1; }
done
test "$(node --version)" = v24.19.0
test "$(dpkg-query -W -f='${Version}' jq)" = "$jq_version"
test "$(dpkg-query -W -f='${Version}' python3-venv)" = "$python_venv_version"
jq -en '{executedTests:1} | .executedTests == 1' >/dev/null
python3 -c 'import sqlite3; assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)'

# Importing venv alone misses Debian's separate ensurepip package. Exercise the
# same creation and pip invocation that delivery and mechanical setup consume.
venv_probe=$(mktemp -d)
trap 'rm -rf "$venv_probe"' EXIT
python3 -m venv "$venv_probe/environment"
"$venv_probe/environment/bin/python" -m pip --version
printf 'GitLab runtime ready: node=%s jq=%s python3-venv=%s arch=%s\n' \
  "$(node --version)" "$jq_version" "$python_venv_version" "$(uname -m)"

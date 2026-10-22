#!/usr/bin/env bash
set -euo pipefail

readonly vitals_revision=9c580c8160c7c58cbf2cef821a8d92cfcbb2fd62
readonly vitals_dir="${CI_PROJECT_DIR}/.harvey-tools/vitals"
test ! -e "$vitals_dir" || { printf 'Refusing to replace existing vitals checkout: %s\n' "$vitals_dir" >&2; exit 1; }
git clone --filter=blob:none --no-checkout https://github.com/chopratejas/vitals.git "$vitals_dir"
git -C "$vitals_dir" fetch --depth=1 origin "$vitals_revision"
git -C "$vitals_dir" checkout --detach FETCH_HEAD
export PATH="$vitals_dir/scripts:$PATH"
vitals_cli.py version

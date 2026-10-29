#!/usr/bin/env bash
set -euo pipefail

# expect-failure.sh [--exit N] <name> <command...>: a negative control. The command must exit
# non-zero; with --exit N it must exit exactly N, so a control whose subject has a distinct
# "unverifiable" status (validate-connected's exit 2, GitLab #887) cannot be satisfied by a crash.
expected=""
if [ "${1:-}" = "--exit" ]; then
  expected=${2:?--exit needs a status}
  shift 2
fi
name=${1:?negative-control name is required}
shift

code=0
"$@" || code=$?
if [ "$code" -eq 0 ]; then
  printf 'Negative control unexpectedly passed: %s\n' "$name" >&2
  exit 1
fi
if [ -n "$expected" ] && [ "$code" -ne "$expected" ]; then
  printf 'Negative control failed with exit %d, not the expected %d: %s\n' "$code" "$expected" "$name" >&2
  exit 1
fi
printf 'Negative control fired as required: %s\n' "$name"

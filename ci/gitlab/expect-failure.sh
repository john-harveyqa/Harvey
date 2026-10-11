#!/usr/bin/env bash
set -euo pipefail

name=${1:?negative-control name is required}
shift

if "$@"; then
  printf 'Negative control unexpectedly passed: %s\n' "$name" >&2
  exit 1
fi
printf 'Negative control fired as required: %s\n' "$name"

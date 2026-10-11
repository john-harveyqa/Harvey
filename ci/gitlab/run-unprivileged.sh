#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" = 0 ]]; then
  # runuser supplies node's HOME while retaining the job's CI variables. A full
  # script runs in one child so source/export/cd state reaches every consumer.
  exec runuser --user node -- "$0" "$@"
fi
if [[ "$(id -u)" != 1000 || "$(id -g)" != 1000 ]]; then
  printf 'Expected the Node image unprivileged user (1000:1000); got %s:%s\n' "$(id -u)" "$(id -g)" >&2
  exit 1
fi
(( $# > 0 )) || { printf 'An unprivileged command is required.\n' >&2; exit 1; }
exec "$@"

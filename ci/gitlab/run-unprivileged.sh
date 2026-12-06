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
# GitLab #1873: a full disk read as a crashed vitest worker and an apt signature error. This runs inside
# the job container, whose /tmp and checkout sit on the CI VM's Docker filesystem, so the free space here
# is the VM's. Both are checked; the floor is bytes and a test plants it.
disk_floor="${HARVEY_DISK_FLOOR_BYTES-5368709120}"
# Digits only, before any arithmetic: "5G" or an empty value must not skip the check, and bash would
# evaluate a crafted value as an expression.
if [[ ! "$disk_floor" =~ ^[0-9]{1,15}$ ]]; then
  printf 'Disk check failed: HARVEY_DISK_FLOOR_BYTES must be a whole number of bytes (1 to 15 digits), got "%s".\n' "$disk_floor" >&2
  exit 1
fi
disk_floor=$((10#$disk_floor))
for disk_path in ${HARVEY_DISK_CHECK_PATHS:-/tmp $PWD}; do
  free_kib="$(df -Pk -- "$disk_path" | awk 'NR == 2 { print $4 }')"
  if [[ ! "$free_kib" =~ ^[0-9]+$ ]]; then
    printf 'Disk check failed: cannot read the free space of %s.\n' "$disk_path" >&2
    exit 1
  fi
  if (( free_kib * 1024 < disk_floor )); then
    printf 'Disk full: %s has %s bytes free, below the floor of %s bytes (HARVEY_DISK_FLOOR_BYTES). Free space on the CI VM (ci/gitlab/docker-gc.sh) before rerunning.\n' \
      "$disk_path" "$((free_kib * 1024))" "$disk_floor" >&2
    exit 1
  fi
done
(( $# > 0 )) || { printf 'An unprivileged command is required.\n' >&2; exit 1; }
exec "$@"

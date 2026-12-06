#!/usr/bin/env bash
# GitLab #1873: garbage collection for the Docker engine inside a CI VM (gitlab-ci, gitlab-light).
# Run by a daily cron entry or timer in the VM, or by hand: ci/gitlab/docker-gc.sh [--dry-run].
# The policy and install steps are in ci/gitlab/README.txt ("Docker garbage collection").
#
# What it removes, and the only thing it measures for each:
#   containers  exited or dead ones whose FinishedAt is older than GC_CONTAINER_MAX_AGE_HOURS.
#               Created and running containers are never selected.
#   images      dangling (untagged) ones whose Created time is older than GC_IMAGE_MAX_AGE_HOURS.
#               An image with any tag is never removed, and docker refuses an image a container uses.
#   volumes     volumes no container (running, stopped or created) references, whose CreatedAt is
#               older than GC_VOLUME_MAX_AGE_DAYS. Docker keeps no last-used time for a volume, so this
#               is age since creation plus "attached to nothing". A runner cache volume that is
#               older than the limit and unattached is removed and the next job rebuilds it cold:
#               a slower job, never a wrong one. A volume any container references is never touched.
set -euo pipefail

GC_CONTAINER_MAX_AGE_HOURS="${GC_CONTAINER_MAX_AGE_HOURS:-72}"
GC_IMAGE_MAX_AGE_HOURS="${GC_IMAGE_MAX_AGE_HOURS:-72}"
GC_VOLUME_MAX_AGE_DAYS="${GC_VOLUME_MAX_AGE_DAYS:-7}"
# The filesystem whose free bytes are reported before and after.
GC_DISK_PATH="${GC_DISK_PATH:-/var/lib/docker}"
# Seconds since the epoch; a test plants it so ages are exact.
GC_NOW="${GC_NOW:-$(date +%s)}"

dry_run=0
case "${1:-}" in
  "") ;;
  --dry-run) dry_run=1 ;;
  *) printf 'usage: %s [--dry-run]\n' "$0" >&2; exit 2 ;;
esac
(( $# <= 1 )) || { printf 'usage: %s [--dry-run]\n' "$0" >&2; exit 2; }

failures=0
fail() { printf 'docker-gc: ERROR: %s\n' "$*" >&2; failures=$((failures + 1)); }
die() { printf 'docker-gc: ERROR: %s\n' "$*" >&2; exit 1; }

# Seconds since the epoch for an RFC 3339 time as Docker prints it (GNU date in the VM, BSD date on a Mac).
epoch() {
  local plain bsd
  plain="$(sed -E 's/\.[0-9]+//' <<<"$1")"
  date -u -d "$plain" +%s 2>/dev/null && return 0
  bsd="${plain/%Z/+0000}"
  bsd="$(sed -E 's/([+-][0-9]{2}):([0-9]{2})$/\1\2/' <<<"$bsd")"
  date -u -j -f '%Y-%m-%dT%H:%M:%S%z' "$bsd" +%s 2>/dev/null
}

free_bytes() {
  local kib
  kib="$(df -Pk "$GC_DISK_PATH" | awk 'NR == 2 { print $4 }')" || die "df failed for $GC_DISK_PATH"
  [[ "$kib" =~ ^[0-9]+$ ]] || die "could not read free space of $GC_DISK_PATH"
  printf '%s\n' $((kib * 1024))
}

# $1 label, $2 time string, $3 max age seconds. True when older than the limit; a time that
# cannot be read is an error and the object is kept.
older_than() {
  local then
  if ! then="$(epoch "$2")"; then fail "$1: cannot read the time '$2'; kept"; return 1; fi
  (( GC_NOW - then > $3 ))
}

printf 'docker-gc: policy containers>%sh images>%sh volumes>%sd dry-run=%s\n' \
  "$GC_CONTAINER_MAX_AGE_HOURS" "$GC_IMAGE_MAX_AGE_HOURS" "$GC_VOLUME_MAX_AGE_DAYS" "$dry_run"
docker info >/dev/null || die "docker is not reachable"
# Under the classic image store a digest-pinned job image has no tag and reads as dangling, so removing
# "dangling" images there would delete the job images daily. Images are handled only when the engine
# reports the containerd snapshotter store; otherwise containers and volumes are still handled and the run fails.
driver_status="$(docker info --format '{{.DriverStatus}}')" || die "docker info failed"
images_ok=0
[[ "$driver_status" == *io.containerd.snapshotter* ]] && images_ok=1
if (( ! images_ok )); then
  fail "cannot confirm the containerd image store (docker info driver status: '$driver_status'); images are not removed"
fi
before_free="$(free_bytes)"
printf 'docker-gc: BEFORE (free on %s: %s bytes)\n' "$GC_DISK_PATH" "$before_free"
docker system df || die "docker system df failed"

removed=0
act() { # $1 kind, $2 id, $3 note, rest: the docker command
  local kind="$1" id="$2" note="$3"; shift 3
  if (( dry_run )); then
    printf 'docker-gc: would remove %s %s (%s)\n' "$kind" "$id" "$note"
  elif "$@" >/dev/null; then
    printf 'docker-gc: removed %s %s (%s)\n' "$kind" "$id" "$note"; removed=$((removed + 1))
  else
    fail "could not remove $kind $id"
  fi
}

ids="$(docker container ls -a --filter status=exited --filter status=dead --format '{{.ID}}')" || die "docker container ls failed"
for id in $ids; do
  finished="$(docker container inspect --format '{{.State.FinishedAt}}' "$id")" || { fail "inspect container $id"; continue; }
  if older_than "container $id" "$finished" $((GC_CONTAINER_MAX_AGE_HOURS * 3600)); then
    act container "$id" "finished $finished" docker container rm "$id"
  fi
done

ids=""
if (( images_ok )); then
  ids="$(docker image ls --filter dangling=true --format '{{.ID}}' | sort -u)" || die "docker image ls failed"
fi
for id in $ids; do
  info="$(docker image inspect --format '{{.Created}} {{len .RepoTags}}' "$id")" || { fail "inspect image $id"; continue; }
  created="${info% *}"; tags="${info##* }"
  [[ "$tags" == 0 ]] || continue
  if older_than "image $id" "$created" $((GC_IMAGE_MAX_AGE_HOURS * 3600)); then
    act image "$id" "created $created" docker image rm "$id"
  fi
done

names="$(docker volume ls --filter dangling=true --format '{{.Name}}')" || die "docker volume ls failed"
for name in $names; do
  users="$(docker container ls -a --filter "volume=$name" --format '{{.ID}}')" || { fail "container lookup for volume $name"; continue; }
  [[ -z "$users" ]] || continue
  created="$(docker volume inspect --format '{{.CreatedAt}}' "$name")" || { fail "inspect volume $name"; continue; }
  if older_than "volume $name" "$created" $((GC_VOLUME_MAX_AGE_DAYS * 86400)); then
    act volume "$name" "created $created, no container uses it" docker volume rm "$name"
  fi
done

if (( dry_run )); then
  printf 'docker-gc: dry run, nothing removed, nothing reclaimed\n'
else
  printf 'docker-gc: AFTER\n'
  docker system df || die "docker system df failed"
  after_free="$(free_bytes)"
  printf 'docker-gc: removed %s object(s); free on %s: %s bytes; reclaimed %s bytes\n' \
    "$removed" "$GC_DISK_PATH" "$after_free" $((after_free - before_free))
fi
(( failures == 0 )) || die "$failures docker operation(s) failed"

#!/usr/bin/env bash
# Prints the memory figures of the job container's own control group (GitLab #1872).
#
# A container that reaches its memory limit loses its largest process to the kernel's out-of-memory
# killer, and the job log then holds only `Killed` and exit code 137 with nothing to say how close to
# the limit the job was or whether the limit was the cause. Read after the command it follows, this
# prints the peak next to the limit and the kernel's own kill counter, so the log answers both.
# It reads the container's cgroup files only (no environment, no process list) and never fails: a
# readout that ends the job would hide the command's own exit status.
#
# Figures: `peak` is the kernel's high-water mark of the whole group and includes page cache, which the
# kernel gives back before it kills anything, so a peak at the limit is not by itself a kill. `anon`
# is memory no reclaim can return, the part a kill is made of. `oom_kill` is the kernel's count of
# processes it ended in this group; any value above 0 means the limit killed something.
set -u

label=${1:-memory}
mib() { printf '%s' "$(( $1 / 1048576 ))"; }

# cgroup v2 (a single unified tree), the layout the owned runners' machines use.
if [[ -r /sys/fs/cgroup/memory.max ]]; then
  base=/sys/fs/cgroup
  read -r limit < "$base/memory.max" 2>/dev/null || limit=unreadable
  read -r peak < "$base/memory.peak" 2>/dev/null || peak=unreadable
  read -r current < "$base/memory.current" 2>/dev/null || current=unreadable
  anon=$(awk '$1 == "anon" { print $2 }' "$base/memory.stat" 2>/dev/null)
  oom_kill=$(awk '$1 == "oom_kill" { print $2 }' "$base/memory.events" 2>/dev/null)
  show() { if [[ ${1:-} =~ ^[0-9]+$ ]]; then printf '%s MiB' "$(mib "$1")"; else printf '%s' "${1:-unreadable}"; fi; }
  printf '%s: cgroup v2 limit %s, peak %s, current %s, anon now %s, oom_kill %s\n' \
    "$label" "$(show "$limit")" "$(show "$peak")" "$(show "$current")" "$(show "${anon:-}")" "${oom_kill:-unreadable}"
  sed "s/^/$label: memory.events /" "$base/memory.events" 2>/dev/null
  exit 0
fi

# cgroup v1, kept so a runner on an older kernel still discloses a figure.
if [[ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]]; then
  base=/sys/fs/cgroup/memory
  read -r limit < "$base/memory.limit_in_bytes" 2>/dev/null || limit=unreadable
  read -r peak < "$base/memory.max_usage_in_bytes" 2>/dev/null || peak=unreadable
  failcnt=unreadable
  read -r failcnt < "$base/memory.failcnt" 2>/dev/null || true
  show() { if [[ ${1:-} =~ ^[0-9]+$ ]]; then printf '%s MiB' "$(mib "$1")"; else printf '%s' "${1:-unreadable}"; fi; }
  printf '%s: cgroup v1 limit %s, peak %s, limit hits (failcnt) %s\n' "$label" "$(show "$limit")" "$(show "$peak")" "$failcnt"
  exit 0
fi

printf '%s: no readable cgroup memory files under /sys/fs/cgroup in this container\n' "$label"
exit 0

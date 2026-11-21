#!/usr/bin/env bash
# The memory a job container used, read from the container's own control group (GitLab #1872).
#
#   cgroup-memory-readout.sh sample <file>                 run in the background beside the command; every
#                                                          0.25 s keeps the highest unreclaimable figure in <file>
#   cgroup-memory-readout.sh report <label> <file> [exit]  after the command: print the figures and what they mean
#
# A container that reaches its memory limit loses its largest process to the kernel's out-of-memory
# killer. The job log then holds only `Killed` and exit code 137: nothing says how close to the limit the
# job ran, or whether the limit was the cause. This puts the figure and the kernel's own kill counter
# beside the command's result.
#
# Why a sampled `anon` figure and not the kernel's `memory.peak`: memory.peak is the container's high-water
# mark since the job started and counts page cache, which the kernel hands back before it kills anything.
# In the #1872 measurements it was already 1113 to 1130 MiB before the first build (the dependency install)
# and read 1200 MiB, the limit itself, after every build, none of them killed, so it cannot say how much
# headroom a job has. `anon` is memory no reclaim can return, the part a kill is made of; the kernel keeps no
# high-water mark for it, so it is sampled, and a sample can only under-read the true peak.
#
# It reads the container's cgroup files only and prints no environment and no process list. It never
# fails: a readout that ends the job would hide the command's own exit status.
set -u

mode=${1:-}
# HARVEY_CGROUP_DIR exists so the tests can point this at a directory of made-up figures.
cg=${HARVEY_CGROUP_DIR:-/sys/fs/cgroup}

# cgroup v2 only: the layout the owned runners' machines use. Anything else is said, not guessed.
if [[ ! -r $cg/memory.max || ! -r $cg/memory.stat ]]; then
  [[ $mode == report ]] && printf '%s: no readable cgroup v2 memory files under %s in this container\n' "${2:-memory}" "$cg"
  exit 0
fi

anon_bytes() {
  local key value
  while read -r key value; do
    if [[ $key == anon ]]; then printf '%s' "$value"; return 0; fi
  done < "$cg/memory.stat"
  return 1
}

case $mode in
  sample)
    file=${2:?sample needs an output file}
    peak=0
    while :; do
      now=$(anon_bytes) || now=0
      if (( now > peak )); then peak=$now; printf '%s\n' "$peak" > "$file"; fi
      sleep 0.25
    done
    ;;
  report)
    label=${2:-memory}
    file=${3:-}
    status=${4:-0}
    read -r limit < "$cg/memory.max" 2>/dev/null || limit=max
    read -r peak < "$cg/memory.peak" 2>/dev/null || peak=
    oom_kill=0
    while read -r key value; do
      [[ $key == oom_kill ]] && oom_kill=$value
    done < "$cg/memory.events"
    anon_peak=
    [[ -n $file && -r $file ]] && read -r anon_peak < "$file"
    mib() { printf '%s MiB' "$(( $1 / 1048576 ))"; }
    line="$label: container memory limit "
    if [[ $limit =~ ^[0-9]+$ ]]; then line+="$(mib "$limit")"; else line+="none set"; fi
    if [[ $anon_peak =~ ^[0-9]+$ && $anon_peak -gt 0 ]]; then
      line+=", unreclaimable (anon) peak $(mib "$anon_peak") sampled every 0.25 s"
      if [[ $limit =~ ^[0-9]+$ ]]; then line+=", headroom $(( (limit - anon_peak) / 1048576 )) MiB"; fi
    else
      line+=", unreclaimable peak not sampled"
    fi
    if [[ $peak =~ ^[0-9]+$ ]]; then line+=", container peak $(mib "$peak") (since the job started, page cache included, so it can read the limit on a healthy run)"; fi
    line+=", kernel out-of-memory kills in this container $oom_kill"
    printf '%s\n' "$line"
    if (( oom_kill > 0 )); then
      printf '%s: the kernel ended %s process(es) of this container for reaching its memory limit; the command exited %s. Raise the job'"'"'s memory limit or shrink the command'"'"'s footprint (GitLab #1872).\n' "$label" "$oom_kill" "$status"
    elif [[ $status == 137 ]]; then
      printf '%s: the command exited 137 (killed) with no out-of-memory kill counted in this container, so the kill came from outside it (host or runner), not from this container'"'"'s own limit.\n' "$label"
    fi
    ;;
  *)
    printf 'usage: cgroup-memory-readout.sh sample FILE, or: cgroup-memory-readout.sh report LABEL FILE [EXIT-STATUS]\n' >&2
    ;;
esac
exit 0

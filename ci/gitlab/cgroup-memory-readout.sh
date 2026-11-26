#!/usr/bin/env bash
# The memory a job container used, read from the container's own control group (GitLab #1872).
#
#   cgroup-memory-readout.sh sample <file>                 run in the background beside the command; every
#                                                          0.25 s keeps the highest unreclaimable figure in <file>
#   cgroup-memory-readout.sh report <label> <file> [exit]  after the command: print the figures and what they mean
#   cgroup-memory-readout.sh oom-kills <label>             exit 1 (and say so) when the kernel ended any process of
#                                                          this container for memory; exit 0 otherwise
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
# It reads the container's cgroup files only and prints no environment and no process list. `sample` and
# `report` never fail: a readout that ends the job would hide the command's own exit status. `oom-kills` is the
# one mode that does, for a command (Renovate, GitLab #2216) that exits 0 after a process of it was killed;
# a caller runs it after `report` and after it has kept the command's own status.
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
    # memory.events keeps two separate counters, and a kill says nothing about which one moved: `oom` counts
    # the times THIS container reached its own limit, `oom_kill` counts processes ended by ANY out-of-memory
    # killer, the virtual machine's own included. A kill with `oom` still 0 is the machine running out, and
    # raising this job's limit would make that worse. `oom` can also rise with no kill. Each is read and
    # printed on its own and neither is inferred from the other; a missing line stays unknown.
    oom=
    oom_kill=
    while read -r key value; do
      [[ $key == oom ]] && oom=$value
      [[ $key == oom_kill ]] && oom_kill=$value
    done < "$cg/memory.events" 2>/dev/null
    [[ $oom =~ ^[0-9]+$ ]] || oom=
    [[ $oom_kill =~ ^[0-9]+$ ]] || oom_kill=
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
    line+=", times this container reached its own limit (oom) ${oom:-not reported}, processes ended by an out-of-memory killer (oom_kill) ${oom_kill:-not reported}"
    printf '%s\n' "$line"
    if [[ -n $oom && $oom -gt 0 && -n $oom_kill && $oom_kill -gt 0 ]]; then
      printf '%s: this job reached its own memory limit and the kernel ended %s process(es) of it; the command exited %s. Raise the job'"'"'s memory limit or shrink the command'"'"'s footprint (GitLab #1872).\n' "$label" "$oom_kill" "$status"
    elif [[ -n $oom && $oom -gt 0 ]]; then
      printf '%s: this job reached its own memory limit %s time(s) but no process of it was ended by an out-of-memory killer; the command exited %s.\n' "$label" "$oom" "$status"
      [[ $status == 137 ]] && printf '%s: the command exited 137 (killed), so something other than this container'"'"'s out-of-memory killer ended it.\n' "$label"
    elif [[ -n $oom_kill && $oom_kill -gt 0 && $oom == 0 ]]; then
      printf '%s: an out-of-memory killer ended %s process(es) of this container but the container never reached its own limit (oom 0), so the machine as a whole ran out of memory; raising this job'"'"'s limit will not help, look at what else was running on the runner machine; the command exited %s.\n' "$label" "$oom_kill" "$status"
    elif [[ -n $oom_kill && $oom_kill -gt 0 ]]; then
      printf '%s: an out-of-memory killer ended %s process(es) of this container; memory.events has no oom line, so whether this container reached its own limit is not known; the command exited %s.\n' "$label" "$oom_kill" "$status"
    elif [[ $status == 137 ]]; then
      printf '%s: the command exited 137 (killed) with no out-of-memory kill counted in this container, so it was not an out-of-memory kill of this container (a kill of the build by something else, or an out-of-memory kill the container did not count).\n' "$label"
    fi
    ;;
  oom-kills)
    label=${2:-memory}
    oom_kill=
    while read -r key value; do
      [[ $key == oom_kill ]] && oom_kill=$value
    done < "$cg/memory.events" 2>/dev/null
    if [[ $oom_kill =~ ^[0-9]+$ && $oom_kill -gt 0 ]]; then
      printf '%s: the kernel ended %s process(es) of this container for memory (oom_kill %s), so the command may have exited 0 with part of its work undone; failing the job (GitLab #2216).\n' "$label" "$oom_kill" "$oom_kill"
      exit 1
    fi
    ;;
  *)
    printf 'usage: cgroup-memory-readout.sh sample FILE, or: cgroup-memory-readout.sh report LABEL FILE [EXIT-STATUS], or: cgroup-memory-readout.sh oom-kills LABEL\n' >&2
    ;;
esac
exit 0

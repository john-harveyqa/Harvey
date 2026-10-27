#!/usr/bin/env bash
# Falsifier for GitLab #1538 ("an EMPTY pnpm store survives on owned-light").
#
# Replays the default before_script of .gitlab-ci.yml, verbatim, in a fresh node:24.19.0-bookworm
# container with owned-light's limits (1200m memory, no swap, 1 CPU) on the owned-light Docker
# daemon. A fresh container has no pnpm store, so the install is the empty-store case.
#
#   exit 0    the install finished and the kernel killed nothing (no OOM)
#   exit 127  the check could not run: the owned-light daemon is unreachable, a prerequisite
#             (docker, node, git, a GitLab token for the private verify-guard dependency) is
#             missing, or the container could not be created
#   exit 1    the replay ran and the install failed or was OOM-killed
#
# One container at a time; the container is removed on exit. It never touches another container.
# Env (all optional):
#   HARVEY_LIGHT_DOCKER_HOST   default unix://$HOME/.colima/gitlab-light/docker.sock
#   HARVEY_REPLAY_CI_FILE      default ./.gitlab-ci.yml (point it at `git show origin/main:.gitlab-ci.yml`
#                              output to replay the control without the change)
#   HARVEY_REPLAY_JOB_TOKEN    default `glab config get token --host gitlab.com`
#   HARVEY_REPLAY_LABEL        names the RESULT line; HARVEY_REPLAY_LOG appends the raw replay log
#   HARVEY_REPLAY_MEMORY / HARVEY_REPLAY_CPUS   default 1200m / 1
set -uo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
sock=${HARVEY_LIGHT_DOCKER_HOST:-unix://$HOME/.colima/gitlab-light/docker.sock}
ci_file=${HARVEY_REPLAY_CI_FILE:-$root/.gitlab-ci.yml}
label=${HARVEY_REPLAY_LABEL:-replay}
memory=${HARVEY_REPLAY_MEMORY:-1200m}
cpus=${HARVEY_REPLAY_CPUS:-1}
image=node:24.19.0-bookworm

unreachable() { printf 'NOT-CHECKED: %s\n' "$*" >&2; exit 127; }

command -v docker >/dev/null || unreachable "docker CLI not found"
command -v git >/dev/null || unreachable "git not found"
command -v node >/dev/null || unreachable "node not found"
export DOCKER_HOST=$sock
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 \
  || unreachable "owned-light Docker daemon unreachable at $sock"
token=${HARVEY_REPLAY_JOB_TOKEN:-$(glab config get token --host gitlab.com 2>/dev/null || true)}
[[ -n "$token" ]] || unreachable "no GitLab token for the private @harvieux/verify-guard dependency"
[[ -f "$ci_file" ]] || unreachable "CI file $ci_file not found"

work=$(mktemp -d)
name=harvey1538-falsifier-$$
cleanup() { docker rm -f "$name" >/dev/null 2>&1; rm -rf "$work"; }
trap cleanup EXIT

# The checkout the runner would hand the job: the committed tree, with the CI file under test.
mkdir "$work/tree"
git -C "$root" archive HEAD | tar -x -C "$work/tree" || unreachable "could not export the checkout"
node "$root/ci/gitlab/replay-before-script.mjs" "$ci_file" >"$work/before-script.sh" \
  || unreachable "could not render default.before_script from $ci_file"

cat >"$work/replay.sh" <<'INNER'
#!/usr/bin/env bash
set -uo pipefail
cg=/sys/fs/cgroup
export CI=true CI_PROJECT_DIR=/builds/Harvey CI_JOB_TOKEN=$REPLAY_TOKEN
cd "$CI_PROJECT_DIR" && git init -q . || exit 2
( while :; do
    printf 'MEM %s anon=%s peak=%s %s\n' "$(date +%s)" "$(awk '$1=="anon"{print $2}' $cg/memory.stat)" "$(cat $cg/memory.peak)" \
      "$(awk '$1~/^(file|file_dirty|file_writeback|shmem|slab_unreclaimable|kernel_stack|sock)$/{printf "%s=%s ", $1, $2}' $cg/memory.stat)"
    sleep 1
  done ) &
sampler=$!
bash /before-script.sh
rc=$?
end=$(date +%s)
kill "$sampler" 2>/dev/null
printf 'INNER-DONE %s rc=%s\n' "$end" "$rc"
printf 'FINAL events=%s\n' "$(tr '\n' ' ' <$cg/memory.events)"
exit "$rc"
INNER

docker create --name "$name" --memory "$memory" --memory-swap "$memory" --cpus "$cpus" \
  -e REPLAY_TOKEN "$image" sleep 3600 >/dev/null 2>&1 || unreachable "could not create the $image container"
docker start "$name" >/dev/null || unreachable "could not start the container"
docker exec "$name" mkdir -p /builds >/dev/null
docker cp "$work/tree" "$name:/builds/Harvey" >/dev/null
docker cp "$work/before-script.sh" "$name:/before-script.sh" >/dev/null
docker cp "$work/replay.sh" "$name:/replay.sh" >/dev/null

log=$work/replay.log
started=$(date +%s)
printf 'REPLAY-START %s label=%s memory=%s cpus=%s ci_file=%s load=%s\n' \
  "$started" "$label" "$memory" "$cpus" "$ci_file" "$(uptime | sed 's/.*load averages*: //')" >"$log"
REPLAY_TOKEN=$token docker exec -e REPLAY_TOKEN "$name" bash /replay.sh 2>&1 | sed -e "s/$token/<token>/g" -e 's/gitlab-ci-token:[^@ ]*/gitlab-ci-token:<token>/g' >>"$log"
rc=${PIPESTATUS[0]}
oomkilled=$(docker inspect -f '{{.State.OOMKilled}}' "$name" 2>/dev/null || echo unknown)
events=$(grep -a '^FINAL' "$log" | tail -1)
oom_kill=$(sed -n 's/.* oom_kill \([0-9]*\).*/\1/p' <<<"$events")
max_anon=$(grep -a '^MEM ' "$log" | sed 's/.*anon=\([0-9]*\).*/\1/' | sort -n | tail -1)
install_start=$(grep -a '^PHASE .* pnpm install' "$log" | tail -1 | awk '{print $2}')
install_end=$(grep -a '^INNER-DONE' "$log" | tail -1 | awk '{print $2}')
install_s=$(( ${install_end:-$started} - ${install_start:-$started} ))
summary=$(grep -a '^Progress:' "$log" | tail -1)
printf 'RESULT label=%s rc=%s oomkilled=%s oom_kill=%s max_anon_mib=%s install_s=%s elapsed_s=%s | %s\n' \
  "$label" "$rc" "$oomkilled" "${oom_kill:-?}" "$(( ${max_anon:-0} / 1048576 ))" "$install_s" "$(( $(date +%s) - started ))" "$summary" | tee -a "$log"
[[ -n "${HARVEY_REPLAY_LOG:-}" ]] && cat "$log" >>"$HARVEY_REPLAY_LOG"
[[ "$rc" == 0 && "$oomkilled" == false && "${oom_kill:-0}" == 0 ]]

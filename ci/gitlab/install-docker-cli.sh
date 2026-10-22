#!/usr/bin/env bash
set -euo pipefail

# The Node image ships no Docker client. A job whose consumer drives the docker:dind-rootless
# service at DOCKER_HOST sources this as the unprivileged job user: a hash-pinned static client,
# then a bounded wait until that daemon answers, so a dead service fails here rather than as a
# test-setup error.
readonly docker_version=28.5.1
readonly bin_dir="${HARVEY_TOOL_BIN:-$CI_PROJECT_DIR/.harvey-tools/bin}"
case "$(uname -m)" in
  x86_64) docker_arch=x86_64; docker_sha256=5c0d19f31fece1accd0358bb8cff591fe25d7b6cba19f0fd412cbfdc07f75ff6 ;;
  aarch64|arm64) docker_arch=aarch64; docker_sha256=de54e37157f45a43f42f6271302372d95c0eb992cc35ecaee74989bb14058c94 ;;
  *) printf 'Unsupported Linux architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
test -n "${DOCKER_HOST:-}" || { printf 'DOCKER_HOST is unset; this helper expects the job dind service\n' >&2; exit 1; }
mkdir -p "$bin_dir"
archive="$bin_dir/docker-$docker_version.tgz"
curl --fail --silent --show-error --location --output "$archive" \
  "https://download.docker.com/linux/static/stable/$docker_arch/docker-$docker_version.tgz"
printf '%s  %s\n' "$docker_sha256" "$archive" | sha256sum --check --strict
tar -xzf "$archive" -C "$bin_dir" --strip-components=1 docker/docker
rm -f "$archive"
export PATH="$bin_dir:$PATH"

for _ in $(seq 1 60); do
  docker info >/dev/null 2>&1 && break
  sleep 1
done
docker info --format 'Docker daemon {{.ServerVersion}} ({{.OperatingSystem}}, rootless={{.SecurityOptions}})'
test "$(docker version --format '{{.Client.Version}}')" = "$docker_version"
printf 'Docker client %s talking to %s\n' "$docker_version" "$DOCKER_HOST"

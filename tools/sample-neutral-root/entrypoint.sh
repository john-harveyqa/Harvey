#!/bin/bash
# Entry point of the neutral-root image (tools/sample-neutral-root.mjs, GitLab#3118). It runs as root only to give the shared work directory and a
# private copy of the daemon's socket to the image's unprivileged user, then runs the command as that user, with an environment built from
# nothing in which every directory lies under /harvey-sample/. Readiness containment refuses a socket that group or others may write, and the
# daemon's own is group-writable, so the user reaches the daemon through a socket of its own (src/readiness-process-containment.ts).
set -euo pipefail
root=/harvey-sample
work=$root/work
chown node:node "$work"
install -d -o node -g node -m 700 "$root/run"
if [ -S /var/run/docker.sock ]; then
  socat "UNIX-LISTEN:$root/run/docker.sock,fork,user=node,group=node,mode=600" UNIX-CONNECT:/var/run/docker.sock &
  for _ in $(seq 100); do [ -S "$root/run/docker.sock" ] && break; sleep 0.1; done
fi
cd "$work"
if [ -d "$work/harvey" ]; then cd "$work/harvey"; fi
exec runuser -u node -- env -i \
  HOME="$work/user-home" TMPDIR="$work/scratch/temporary" XDG_CACHE_HOME="$work/user-home/.cache" \
  COREPACK_HOME="$work/user-home/.cache/corepack" COREPACK_ENABLE_DOWNLOAD_PROMPT=0 npm_config_cache="$work/user-home/.npm" \
  PATH="$root/toolchain/bin:$root/toolchain/tools/bin:/usr/bin:/bin" LANG=C.UTF-8 CI=1 \
  HARVEY_SAMPLE_IMAGE="${HARVEY_SAMPLE_IMAGE:-}" \
  bash -c 'mkdir -p "$HOME" "$TMPDIR" && exec "$@"' bash "$@"

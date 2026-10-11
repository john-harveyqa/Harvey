#!/usr/bin/env bash
set -euo pipefail

# GitLab restores the checkout and cache as root before before_script. Hand only
# this checkout to the image's existing unprivileged user; preserve file modes.
test "$(id -u)" = 0
test "$(id -u node)" = 1000
test "$(id -g node)" = 1000
project=$(realpath -- "${CI_PROJECT_DIR:?CI_PROJECT_DIR is required}")
test "$project" = "$PWD"
test "$project" != /
test -d "$project/.git"
chown -R --no-dereference node:node -- "$project"
ci/gitlab/run-unprivileged.sh test -w "$project"
ci/gitlab/run-unprivileged.sh git rev-parse --show-toplevel

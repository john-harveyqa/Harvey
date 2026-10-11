#!/usr/bin/env bash
set -euo pipefail

test "${CI_COMMIT_BRANCH:-}" = "${CI_DEFAULT_BRANCH:-}" || { printf 'Production deploys require the default branch\n' >&2; exit 1; }
test "${CI_COMMIT_REF_PROTECTED:-}" = "true" || { printf 'Production deploys require a protected ref\n' >&2; exit 1; }
test "$(git rev-parse --verify HEAD)" = "${CI_COMMIT_SHA:-}" || {
  printf 'Production checkout HEAD does not match CI_COMMIT_SHA; refusing an unbound provider action\n' >&2
  exit 1
}
test -n "${HARVEY_DEPLOY_COMMAND:-}" || {
  printf 'HARVEY_DEPLOY_COMMAND is unset. Configure it as a protected, production-scoped variable after recovering the deployment provider binding.\n' >&2
  exit 1
}

printf 'Deploying immutable commit %s to protected production environment\n' "${CI_COMMIT_SHA:?}"
/bin/bash -lc "$HARVEY_DEPLOY_COMMAND"

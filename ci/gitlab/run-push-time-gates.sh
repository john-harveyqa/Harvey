#!/usr/bin/env bash
# GitLab #2595: the body of the light:push-gates job. It runs every whole-tree gate test file named in
# ci/gitlab/push-time-gates.json, one vitest process per file, as independent gates: a red file does not
# hide the files behind it, and a file that was listed but did not run is a failed job
# (ci/gitlab/independent-gates.sh). Run it from the checkout root, as the unprivileged user, after
# `pnpm install`. The effectiveness digest is a separate job (light:push-digest) because it needs the
# larger runner.
set -euo pipefail

source ci/gitlab/independent-gates.sh

# Assignments, not `mapfile < <(...)`: a failure of the helper (a missing required file, a duplicate, an
# empty list) must end this script, and a process substitution would hide its status. The helper accepts
# only [A-Za-z0-9_./-] in a listed path, so the unquoted loops below split on whole paths.
light_list=$(tools/harvey-tsx src/cli/push-time-gates.ts files)
heavy_list=$(tools/harvey-tsx src/cli/push-time-gates.ts heavy-files)
if [ -z "$light_list$heavy_list" ]; then
  printf 'push-time gates: the list produced no test file to run; refusing to pass on nothing.\n' >&2
  exit 1
fi

claimed=""
for test_file in $light_list; do
  # The gate id is the path as [a-z0-9-], so the verdict names the file.
  id="test-$(printf '%s' "${test_file#src/}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-')"
  claimed="$claimed $id"
  printf '\n=== %s ===\n' "$test_file"
  gate "$id" pnpm exec vitest run "$test_file"
done

# A file heavy-test-workloads.json registers is left out of the light suite by vitest.config.ts unless
# HARVEY_HEAVY_CLI_TESTS=1, and named alone it would match no test; it runs in that mode, still by itself.
for test_file in $heavy_list; do
  id="heavy-$(printf '%s' "${test_file#src/}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-')"
  claimed="$claimed $id"
  printf '\n=== %s (registered heavy file) ===\n' "$test_file"
  gate "$id" env HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run "$test_file"
done

gates_verdict $claimed

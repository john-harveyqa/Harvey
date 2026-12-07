#!/usr/bin/env bash
# GitLab #2595: the effectiveness inventory digest check, run on a merge-request push. It builds the full
# inventory (`detector-census --effectiveness-json`, about four minutes of one CPU) and compares the sha256
# of its stdout with src/__fixtures__/effectiveness-delivery/inventory-digest.json, the comparison the
# heavy effectiveness-delivery test makes only on the nightly schedule. A change that moves only the route
# graph passes the light suite's cheap projection and was found two days running only after merge (#2610).
#
# It is skipped only when the merge request's changed paths are all ones the census does not read
# (ci/gitlab/push-time-gates.json), and a skip prints the paths' reason on a line that starts with
# `effectiveness digest: SKIPPED`. A merge request with no diff base runs it.
set -euo pipefail

changed_paths=$(mktemp)
if [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
  # --no-renames: a rename is otherwise listed only under its new name, so a file moved out of a path the
  # census reads into a skip-listed directory would look like a change to the new directory alone.
  git diff --name-only --no-renames "$CI_MERGE_REQUEST_DIFF_BASE_SHA" "${CI_COMMIT_SHA:-HEAD}" >"$changed_paths"
  plan=$(tools/harvey-tsx src/cli/push-time-gates.ts digest-plan "$changed_paths")
else
  plan=$(tools/harvey-tsx src/cli/push-time-gates.ts digest-plan)
fi

case "$plan" in
  "skip "*)
    printf 'effectiveness digest: SKIPPED, not checked: %s\n' "${plan#skip }"
    exit 0
    ;;
  "run "*)
    printf 'effectiveness digest: running: %s\n' "${plan#run }"
    ;;
  *)
    printf 'effectiveness digest: the planner said "%s", which is neither run nor skip\n' "$plan" >&2
    exit 1
    ;;
esac

census_stdout=$(mktemp)
tools/harvey-tsx src/cli/detector-census.ts --effectiveness-json >"$census_stdout"
tools/harvey-tsx src/cli/push-time-gates.ts digest-check "$census_stdout"

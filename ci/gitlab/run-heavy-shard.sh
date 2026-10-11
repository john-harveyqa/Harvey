#!/usr/bin/env bash
set -euo pipefail

shard="${1:?usage: run-heavy-shard.sh SHARD TOTAL}"
total="${2:?usage: run-heavy-shard.sh SHARD TOTAL}"
case "$shard:$total" in
  *[!0-9:]*|0:*|*:0) printf 'Shard and total must be positive integers\n' >&2; exit 2 ;;
esac

for binary in semgrep trufflehog gitleaks osv-scanner; do
  command -v "$binary" >/dev/null || {
    printf '%s is not on PATH; binary-gated heavy tests would silently skip\n' "$binary" >&2
    exit 1
  }
done

source_head=$(git rev-parse --verify HEAD)
source_tree=$(git rev-parse --verify 'HEAD^{tree}')
index_tree=$(git write-tree)
test "$source_tree" = "$index_tree" || { printf 'Git index does not match the source HEAD tree\n' >&2; exit 1; }
test "${CI_COMMIT_SHA:-$source_head}" = "$source_head" || { printf 'CI_COMMIT_SHA does not match the tested source HEAD\n' >&2; exit 1; }

files_text=$(pnpm exec tsx src/cli/heavy-shard.ts --shard "$shard" --of "$total")
mapfile -t files <<< "$files_text"
test "${#files[@]}" -gt 0
test -n "${files[0]}"

report="${CI_PROJECT_DIR:-$PWD}/.vitest-heavy-shard-${shard}.json"
receipt="${CI_PROJECT_DIR:-$PWD}/.liveness-heavy-shard-${shard}.receipt"
provenance="${CI_PROJECT_DIR:-$PWD}/.heavy-shard-${shard}.provenance.json"
rm -f "$report" "$receipt" "$provenance"
pnpm exec vitest run "${files[@]}" --reporter=verbose --reporter=json --outputFile.json="$report"
test -s "$report"
ran=$(jq -er '(.numPassedTests // 0) + (.numFailedTests // 0) | select(type == "number" and . > 0)' "$report")
jq -n --arg sourceHead "$source_head" --arg sourceTree "$source_tree" --argjson executedTests "$ran" \
  '{schema:1,sourceHead:$sourceHead,sourceTree:$sourceTree,executedTests:$executedTests}' > "$provenance"

MODE=record GATE=heavy-cli-tests UNITS="$ran" STATUS=measured \
  SCOPE="heavy test assertions executed at $source_head in shard $shard of $total; passed plus failed, skipped excluded" \
  HARVEY_LIVENESS_RECEIPT="$receipt" JOB="GitLab heavy:cli shard $shard/$total" \
  bash .github/actions/gate-liveness/gate-liveness.sh
MODE=assert EXPECT=heavy-cli-tests HARVEY_LIVENESS_RECEIPT="$receipt" \
  JOB="GitLab heavy:cli shard $shard/$total" bash .github/actions/gate-liveness/gate-liveness.sh

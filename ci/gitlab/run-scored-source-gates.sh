#!/usr/bin/env bash
set -euo pipefail

for binary in semgrep trufflehog gitleaks osv-scanner; do
  command -v "$binary" >/dev/null || {
    printf '%s is not on PATH; a real-binary source gate would not execute\n' "$binary" >&2
    exit 1
  }
done

source_head=$(git rev-parse --verify HEAD)
source_tree=$(git rev-parse --verify 'HEAD^{tree}')
index_tree=$(git write-tree)
test "$source_tree" = "$index_tree" || { printf 'Git index does not match the source HEAD tree\n' >&2; exit 1; }
test "${CI_COMMIT_SHA:-$source_head}" = "$source_head" || { printf 'CI_COMMIT_SHA does not match the tested source HEAD\n' >&2; exit 1; }

receipt="${CI_PROJECT_DIR:-$PWD}/.liveness-scored-source-gates.receipt"
shared_report="${CI_PROJECT_DIR:-$PWD}/.vitest-shared-sources.json"
provenance="${CI_PROJECT_DIR:-$PWD}/.scored-source-gates.provenance.json"
rm -f "$receipt" "$shared_report" "$provenance"
export HARVEY_LIVENESS_RECEIPT="$receipt"

# Four independent scored gates (GitLab #1042): each runs whatever the one before it did, and the
# verdict at the end is red if any failed. Without this a red calibration gate retired the recall,
# M2 and shared-source gates for that run, and the liveness assert below never ran at all.
source ci/gitlab/independent-gates.sh
gate calibration-gate pnpm validate:calibration
gate source-recall-gate pnpm validate:source-recall
gate m2-coverage-gate pnpm exec tsx src/cli/pentest.ts --mode=coverage --repo targets/vuln-seam-app --tested app:root
gate shared-source-match env HARVEY_REQUIRE_SEMGREP=1 pnpm exec vitest run src/scan/rules/semgrep/shared-sources.test.ts \
  --reporter=verbose --reporter=json --outputFile.json="$shared_report"
# The verdict table prints before the report and liveness checks below, which run under -e: a vitest
# run that left no JSON report must not hide which gate went red.
verdict=0
gates_verdict calibration-gate source-recall-gate m2-coverage-gate shared-source-match || verdict=$?
test -s "$shared_report"
shared_ran=$(jq -er '(.numPassedTests // 0) + (.numFailedTests // 0) | select(type == "number" and . > 0)' "$shared_report")
jq -n --arg sourceHead "$source_head" --arg sourceTree "$source_tree" --argjson sharedSourceTests "$shared_ran" \
  '{schema:1,sourceHead:$sourceHead,sourceTree:$sourceTree,sharedSourceTests:$sharedSourceTests}' > "$provenance"

MODE=record GATE=shared-source-match UNITS="$shared_ran" STATUS=measured \
  SCOPE="assertions executed at $source_head against the canonical request-source block with real Semgrep" \
  JOB="GitLab heavy:calibration-and-recall" bash ci/gitlab/gate-liveness.sh
MODE=assert EXPECT="calibration-gate source-recall-gate m2-coverage-gate shared-source-match" \
  JOB="GitLab heavy:calibration-and-recall" bash ci/gitlab/gate-liveness.sh
exit "$verdict"

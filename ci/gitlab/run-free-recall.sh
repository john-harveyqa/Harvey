#!/usr/bin/env bash
# heavy:free-recall (GitLab #1455): the FREE (mechanical, source-only) recall against the five independent
# answer keys. Its monthly venue was the GitHub workflow free-recall.yml. A low recall is the measurement and
# does not fail the job; it fails on a free-count false positive on a recorded non-vulnerability, and on nothing
# scored. A dead upstream costs that target its row (printed NOT SCORED), never the run.
# Run after `source ci/gitlab/install-mechanical-binaries.sh`, from the repository root.
set -euo pipefail

root="${CI_PROJECT_DIR:-$PWD}/.monthly-measurements/free-recall"
rm -rf "$root"
# The clones live outside the checkout, so no scanner applies this checkout's ignore rules to them (defect review 87-R1-1).
work_root=$(mktemp -d "${TMPDIR:-/tmp}/harvey-free-recall.XXXXXX")
trap 'rm -rf "$work_root"' EXIT
mkdir -p "$root" "$work_root/empty-clones"
export HARVEY_LIVENESS_RECEIPT="$root/liveness.receipt"
log="$root/free-recall.log"

pnpm validate:free-recall --clone-into "$work_root/clones"

# The planted failure: scoring a directory that holds no clone has nothing to score, which must exit 1 and
# never read as a clean run. It records liveness in a receipt of its own.
source ci/gitlab/independent-gates.sh
# The score goes to the log file and is printed after the gates: `gate` must run the command itself, not a pipeline.
gate free-recall pnpm validate:free-recall --clones-dir "$work_root/clones" > "$log" 2>&1
cat "$log"
gate free-recall-nothing-scored-control ci/gitlab/expect-failure.sh --exit 1 "free recall over a directory with no clone" \
  env HARVEY_LIVENESS_RECEIPT="$root/control.receipt" pnpm validate:free-recall --clones-dir "$work_root/empty-clones"
verdict=0
gates_verdict free-recall free-recall-nothing-scored-control || verdict=$?
MODE=assert EXPECT=free-recall JOB="GitLab heavy:free-recall" bash ci/gitlab/gate-liveness.sh
exit "$verdict"

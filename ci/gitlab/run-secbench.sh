#!/usr/bin/env bash
# heavy:secbench (GitLab #1455): the SecBench.js SCA and library-source recall over ~600 real npm CVEs.
# Its monthly venue was the GitHub workflow secbench.yml; this is the same chain on the GitLab runner. Every
# phase before the score (the pinned fetch, the lockfile tree, osv-scanner, the installed-source tree) fails the
# job when it fails: a tree short of its entries would shrink the recall denominator and raise the score.
# Run after `source ci/gitlab/install-mechanical-binaries.sh`, from the repository root.
set -euo pipefail

root="${CI_PROJECT_DIR:-$PWD}/.monthly-measurements/secbench"
rm -rf "$root"
# Every tree is built in a directory outside the checkout: Semgrep skips git-ignored files, and this checkout's
# .gitignore names node_modules/, so a source tree under it reads as empty (defect review 87-R1-1). Only the log and
# the receipts stay under the checkout, for the artifact.
work_root=$(mktemp -d "${TMPDIR:-/tmp}/harvey-secbench.XXXXXX")
trap 'rm -rf "$work_root"' EXIT
mkdir -p "$root" "$work_root/tarball"
export HARVEY_LIVENESS_RECEIPT="$root/liveness.receipt"
log="$root/secbench-recall.log"

# The pin is read out of the source, so this script cannot drift from the commit the loader and every
# recorded measurement are scoped to. An empty read must fail, not fetch some other tree.
eval "$(pnpm --silent secbench-tree --print-pin | grep -E '^SECBENCH_(REPO|PIN)=')"
if [ -z "${SECBENCH_REPO:-}" ] || [ -z "${SECBENCH_PIN:-}" ]; then
  printf 'secbench-tree --print-pin produced no pin; scoring some other tree as this corpus is worse than not scoring\n' >&2
  exit 1
fi
printf 'Pin: %s @ %s\n' "$SECBENCH_REPO" "$SECBENCH_PIN"
# Downloaded to a file first, so a failed fetch fails the job instead of handing tar a truncated stream.
curl -sSfL -o "$work_root/secbench.tar.gz" "https://codeload.github.com/$SECBENCH_REPO/tar.gz/$SECBENCH_PIN"
tar -xzf "$work_root/secbench.tar.gz" -C "$work_root/tarball"
mv "$work_root/tarball/"*-"$SECBENCH_PIN" "$work_root/checkout"

pnpm secbench-tree --dir "$work_root/checkout" --out "$work_root/work" --concurrency 12

# osv-scanner exits 1 when it finds vulnerabilities, which on this corpus is the success case: every entry pins a
# known-vulnerable version. Only 0 and 1 are accepted; any other status is a tool failure and must not become an
# empty report, which would score as a total recall collapse and read as a detector regression.
osv_status=0
osv-scanner --format json -r "$work_root/work" > "$work_root/osv-report.json" || osv_status=$?
if [ "$osv_status" -gt 1 ]; then
  printf 'osv-scanner exited %s (not 0 or 1); refusing to score against its report\n' "$osv_status" >&2
  exit "$osv_status"
fi

pnpm secbench-tree --dir "$work_root/checkout" --out "$work_root/src" --mode source --concurrency 12

set -- --dir "$work_root/checkout" --osv-report "$work_root/osv-report.json" --lockfile-tree "$work_root/work" --library-source-tree "$work_root/src"

# The measured SCA recall at the pin is 72.9% (2026-07-30, four runs); the 65% floor leaves slack for OSV's database
# and catches the SCA pathway breaking. The second gate is the planted failure: the same scoring against a floor
# above any possible recall must exit 1, so a floor that stopped being enforced reads as a red job. It records its
# liveness in a receipt of its own, so the real score is counted once.
source ci/gitlab/independent-gates.sh
# The score goes to the log file and is printed after the gates: `gate` must run the command itself, not a pipeline
# (a pipeline would run the gate in a subshell and lose its recorded status).
gate secbench-recall pnpm validate:secbench "$@" --min-sca-recall 65 > "$log" 2>&1
cat "$log"
gate secbench-floor-control ci/gitlab/expect-failure.sh --exit 1 "SecBench floor above the measured recall" \
  env HARVEY_LIVENESS_RECEIPT="$root/control.receipt" pnpm validate:secbench "$@" --min-sca-recall 101
verdict=0
gates_verdict secbench-recall secbench-floor-control || verdict=$?
MODE=assert EXPECT=secbench-recall JOB="GitLab heavy:secbench" bash ci/gitlab/gate-liveness.sh
exit "$verdict"

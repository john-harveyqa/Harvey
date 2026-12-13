#!/usr/bin/env bash
# heavy:genai-census (GitLab #1455): the commit-level self-admitted-GenAI census over the 18 pinned repos. Its
# monthly venue was the GitHub workflow genai-census.yml. It needs no credential: 16 repos are fetched from public
# hosts and the two private-mirror rows are captured history that fetch nothing (MEASURED 2026-10-21 with git's
# prompts and askpass off, exit 0), so the prompts stay off here and a repo that wants a credential fails the run.
# The census exits non-zero on zero admissions corpus-wide (a broken classifier) and on a dead upstream: it refuses
# to drop a repo from the denominator. No mechanical binaries are involved.
set -euo pipefail

root="${CI_PROJECT_DIR:-$PWD}/.monthly-measurements/genai-census"
rm -rf "$root"
mkdir -p "$root"
export HARVEY_LIVENESS_RECEIPT="$root/liveness.receipt"
log="$root/genai-census.log"

source ci/gitlab/independent-gates.sh
# The census goes to the log file and is printed after the gate: `gate` must run the command itself, not a pipeline.
gate genai-admission-census env GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false SSH_AUTH_SOCK= pnpm genai-admission-census > "$log" 2>&1
cat "$log"
verdict=0
gates_verdict genai-admission-census || verdict=$?
MODE=assert EXPECT=genai-admission-census JOB="GitLab heavy:genai-census" bash ci/gitlab/gate-liveness.sh
exit "$verdict"

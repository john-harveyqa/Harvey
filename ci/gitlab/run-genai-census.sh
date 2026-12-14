#!/usr/bin/env bash
# heavy:genai-census (GitLab #1455): the commit-level self-admitted-GenAI census over the 18 pinned repos. Its
# monthly venue was the GitHub workflow genai-census.yml. It needs no credential: 16 repos are fetched from public
# hosts and the two private-mirror rows are captured history that fetch nothing (MEASURED 2026-10-21 with git's
# prompts and askpass off, exit 0), so the prompts stay off here and a repo that wants a credential fails the run.
# The census exits non-zero on zero admissions corpus-wide (a broken classifier) and on a dead upstream: it refuses
# to drop a repo from the denominator. No mechanical binaries are involved.
# The planted failure (GitLab #2879): the same census over a one-commit local history that admits nothing must exit
# 3, the census's own status for "zero admissions" (a crash exits 1, so it cannot satisfy the control). It reads no
# network and no pinned corpus, and it records its liveness in a receipt of its own, so the real count stays one.
set -euo pipefail

root="${CI_PROJECT_DIR:-$PWD}/.monthly-measurements/genai-census"
rm -rf "$root"
# The planted history lives outside the checkout, so the census cannot read this repository's own commits as a corpus.
control_dir=$(mktemp -d "${TMPDIR:-/tmp}/harvey-genai-control.XXXXXX")
trap 'rm -rf "$control_dir"' EXIT
mkdir -p "$root"
export HARVEY_LIVENESS_RECEIPT="$root/liveness.receipt"
log="$root/genai-census.log"

# Plain git, no signing and no hooks, so no host configuration changes what the control proves.
git init -q "$control_dir"
git -C "$control_dir" -c user.name=control -c user.email=control@example.invalid -c commit.gpgsign=false \
  commit -q --allow-empty --no-verify -m "plain commit that declares no GenAI involvement"

source ci/gitlab/independent-gates.sh
# The census goes to the log file and is printed after the gate: `gate` must run the command itself, not a pipeline.
gate genai-admission-census env GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false SSH_AUTH_SOCK= pnpm genai-admission-census > "$log" 2>&1
cat "$log"
gate genai-census-zero-admission-control ci/gitlab/expect-failure.sh --exit 3 "census over a history with no self-admission" \
  env HARVEY_LIVENESS_RECEIPT="$root/control.receipt" GIT_TERMINAL_PROMPT=0 pnpm genai-admission-census --local "$control_dir"
verdict=0
gates_verdict genai-admission-census genai-census-zero-admission-control || verdict=$?
MODE=assert EXPECT=genai-admission-census JOB="GitLab heavy:genai-census" bash ci/gitlab/gate-liveness.sh
exit "$verdict"

#!/usr/bin/env bash
# heavy:genai-census (GitLab #1455): the commit-level self-admitted-GenAI census over the 18 pinned repos. Its
# monthly venue was the GitHub workflow genai-census.yml. It needs no credential: 16 repos are fetched from public
# hosts and the two private-mirror rows are captured history that fetch nothing (MEASURED 2026-10-21 with git's
# prompts and askpass off, exit 0), so the prompts stay off here and a repo that wants a credential fails the run.
# The census exits non-zero on zero admissions corpus-wide (a broken classifier) and on a dead upstream: it refuses
# to drop a repo from the denominator. No mechanical binaries are involved.
# The planted failure and its twin (GitLab #2879), both over a local history, with no network and no pinned corpus,
# each recording liveness in a receipt of its own so the real count stays one. The control history is one commit that
# adds a product source file and names no assistant: the census must exit 3, its own status for "zero admissions"
# (a crash exits 1 and fails the control). The census counts an admission only on a commit that touches product
# source, so the file is what makes the control test the classifier and not the emptiness of the history. The twin
# adds a second commit that touches product source with an assistant Co-authored-by trailer and must exit 0, so the
# pair fails if the classifier admits everything or nothing.
set -euo pipefail

root="${CI_PROJECT_DIR:-$PWD}/.monthly-measurements/genai-census"
rm -rf "$root"
# The planted history lives outside the checkout, so the census cannot read this repository's own commits as a corpus.
control_dir=$(mktemp -d "${TMPDIR:-/tmp}/harvey-genai-control.XXXXXX")
twin_dir=$(mktemp -d "${TMPDIR:-/tmp}/harvey-genai-twin.XXXXXX")
trap 'rm -rf "$control_dir" "$twin_dir"' EXIT
mkdir -p "$root"
export HARVEY_LIVENESS_RECEIPT="$root/liveness.receipt"
log="$root/genai-census.log"

# plant_commit <dir> <message>: a repository made here, with no signing and --no-verify (which skips the pre-commit
# and commit-msg hooks); a fresh repository holds no active hook, and the committer is named on the command line.
plant_commit() {
  [ -d "$1/.git" ] || git init -q "$1"
  mkdir -p "$1/src"
  printf 'export const planted = "%s";\n' "${2%%$'\n'*}" > "$1/src/index.ts"
  git -C "$1" add src/index.ts
  git -C "$1" -c user.name=control -c user.email=control@example.invalid -c commit.gpgsign=false commit -q --no-verify -m "$2"
}
plant_commit "$control_dir" "add index, declares no GenAI involvement"
plant_commit "$twin_dir" "add index, declares no GenAI involvement"
plant_commit "$twin_dir" "change index

Co-authored-by: Claude <noreply@anthropic.com>"

source ci/gitlab/independent-gates.sh
# The census goes to the log file and is printed after the gate: `gate` must run the command itself, not a pipeline.
gate genai-admission-census env GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false SSH_AUTH_SOCK= pnpm genai-admission-census > "$log" 2>&1
cat "$log"
gate genai-census-zero-admission-control ci/gitlab/expect-failure.sh --exit 3 "census over a history with no self-admission" \
  env HARVEY_LIVENESS_RECEIPT="$root/control.receipt" GIT_TERMINAL_PROMPT=0 pnpm genai-admission-census --local "$control_dir"
gate genai-census-admission-twin env HARVEY_LIVENESS_RECEIPT="$root/twin.receipt" GIT_TERMINAL_PROMPT=0 pnpm genai-admission-census --local "$twin_dir" > "$root/twin.log" 2>&1
cat "$root/twin.log"
verdict=0
gates_verdict genai-admission-census genai-census-zero-admission-control genai-census-admission-twin || verdict=$?
MODE=assert EXPECT=genai-admission-census JOB="GitLab heavy:genai-census" bash ci/gitlab/gate-liveness.sh
exit "$verdict"

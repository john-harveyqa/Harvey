#!/usr/bin/env bash
# Sourced, never executed: `source ci/gitlab/independent-gates.sh` inside a job body that runs
# under `bash -euo pipefail`. Independent gates that share a job must each run even when an
# earlier one fails (GitLab #1042). Under `set -e` the first failing command ends the body, so a
# red calibration gate silently retires the recall gate behind it, and a red production gate skips
# the negative control that proves it can fail. That is the GitHub `success()` masking shape, ported.
#
#   source ci/gitlab/independent-gates.sh
#   gate calibration-gate pnpm validate:calibration
#   gate source-recall-gate pnpm validate:source-recall
#   gates_verdict calibration-gate source-recall-gate
#
# Setup stays under `set -e` on purpose: a job that dies in setup must die loud rather than run its
# gates on a half-built toolchain. `gate` runs ONE external command and records its exit status
# without ending the body. `gates_verdict` names the ids the job claims, prints a row per gate and
# exits 1 when any gate failed, when a claimed id never ran, or when a gate ran unclaimed: a deleted
# or added gate line is a red job, never a quieter one. Ids are lowercase [a-z0-9-] and unique
# within the job. A `gate` line must not sit inside a conditional, because a gate that may not run
# is the shape this file exists to remove, and its command must be an external command or script,
# not a shell function: bash disables errexit inside a function called on the left of `||`, so a
# function body would run past its own first failure.
#
# Bash only, no toolchain, for gate-liveness.sh's reason: what this reports is a gate that did not
# run, which is exactly the state in which node and pnpm may be absent.

# The body that sources this already runs under -euo pipefail; restated so this file is guarded on
# its own (src/workflow-pipefail.test.ts scores each helper from its first line).
set -o pipefail

HARVEY_GATES_RAN=""
HARVEY_GATES_FAILED=""
HARVEY_GATE_ROWS=""

gate() {
  local id=${1:?gate: an id is required} code=0 verdict=PASS
  shift
  case "$id" in
    '' | *[!a-z0-9-]*) printf 'gate: id "%s" must be lowercase [a-z0-9-]\n' "$id" >&2; return 1 ;;
  esac
  case " $HARVEY_GATES_RAN " in
    *" $id "*) printf 'gate: id "%s" already ran in this job; ids are unique\n' "$id" >&2; return 1 ;;
  esac
  [ "$#" -gt 0 ] || { printf 'gate: "%s" names no command\n' "$id" >&2; return 1; }
  "$@" || code=$?
  HARVEY_GATES_RAN="$HARVEY_GATES_RAN $id"
  if [ "$code" -ne 0 ]; then
    verdict=FAIL
    HARVEY_GATES_FAILED="$HARVEY_GATES_FAILED $id"
  fi
  HARVEY_GATE_ROWS="$HARVEY_GATE_ROWS| $id | $verdict | $code |"$'\n'
  printf 'GATE %s: %s (exit %d)\n' "$id" "$verdict" "$code"
  return 0
}

gates_verdict() {
  [ "$#" -gt 0 ] || { printf 'gates_verdict: no gate id claimed; a verdict over nothing passes vacuously\n' >&2; return 1; }
  local id missing="" unclaimed="" ran=0
  for id in "$@"; do
    case " $HARVEY_GATES_RAN " in
      *" $id "*) ;;
      *) missing="$missing $id" ;;
    esac
  done
  for id in $HARVEY_GATES_RAN; do
    ran=$((ran + 1))
    case " $* " in
      *" $id "*) ;;
      *) unclaimed="$unclaimed $id" ;;
    esac
  done
  printf '\nINDEPENDENT GATES (GitLab #1042): %d claimed, %d ran\n| gate | verdict | exit |\n| --- | --- | --- |\n%s' "$#" "$ran" "$HARVEY_GATE_ROWS"
  if [ -n "$missing" ]; then
    printf 'GATES FAILED: claimed gate(s) never ran:%s. A gate that is claimed but not run is the masking shape this job exists to remove.\n' "$missing" >&2
    return 1
  fi
  if [ -n "$unclaimed" ]; then
    printf 'GATES FAILED: gate(s) ran but are not claimed by this verdict:%s. Claim every gate by id, so a removed one is noticed.\n' "$unclaimed" >&2
    return 1
  fi
  if [ -n "$HARVEY_GATES_FAILED" ]; then
    printf 'GATES FAILED:%s\n' "$HARVEY_GATES_FAILED" >&2
    return 1
  fi
  printf 'GATES PASSED: all %d independent gate(s) ran and passed\n' "$#"
  return 0
}

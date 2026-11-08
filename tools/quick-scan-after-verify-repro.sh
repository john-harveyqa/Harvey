#!/bin/bash
# Reproduction for GitLab #1691: the quick-scan heavy test file run RIGHT AFTER the changed-file verify.
# Usage: tools/quick-scan-after-verify-repro.sh [log-file]
# It runs `pnpm verify:changed` (its exit status is recorded, not fatal: the question is the heavy file
# that follows it), records the host load, then runs the heavy file once and prints its test counts.
# Exit status is the heavy file's. A pass is `Tests  11 passed (11)` for src/cli/quick-scan.test.ts.
# The tests are bounded by the child's CPU progress (src/cli/quick-scan-test-support.ts), so a loaded host
# only lengthens the run; read the printed `load` lines with the result.
log=${1:-/dev/null}
cd "$(dirname "$0")/.." || exit 127
command -v pnpm >/dev/null || exit 127
load() { uptime | sed 's/.*load averages*: */load /'; }
{
  echo "start $(date -u +%FT%TZ), $(load)"
  pnpm verify:changed; echo "verify:changed exit $?, $(load)"
  HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run src/cli/quick-scan.test.ts; rc=$?
  echo "quick-scan.test.ts exit $rc, $(load)"
  exit $rc
} 2>&1 | tee "$log"
exit "${PIPESTATUS[0]}"

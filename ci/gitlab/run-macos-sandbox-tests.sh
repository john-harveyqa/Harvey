#!/usr/bin/env bash
# GitLab #2456: run on a macOS ARM64 host the tests that enforce the client-code sandbox (Seatbelt). Hosted Linux
# CI skips them (`it.runIf(darwin)`, or a return before the sandboxed arm), so a regression in `seatbeltProfile`
# went red only on a manual run on a Mac. A vitest run where those tests were skipped exits 0, so this script reads
# the report and fails unless every test of the named describes passed and the host really starts a sandbox.
set -euo pipefail

test "${CI_PIPELINE_SOURCE:-}" = "schedule" -o "${CI_PIPELINE_SOURCE:-}" = "web" -o "${CI_PIPELINE_SOURCE:-}" = "api"
test "${CI_COMMIT_BRANCH:-}" = "${CI_DEFAULT_BRANCH:-}"
test "$(/usr/bin/uname -s)" = "Darwin"
test "$(/usr/bin/uname -m)" = "arm64"
test -x /usr/bin/sandbox-exec
command -v jq >/dev/null

# The sandbox must start the running Node under the profile; otherwise the guarded tests would return early and pass.
kind_probe='import { detectKnipSandbox } from "./src/scan/knip-sandbox.ts"
console.log(detectKnipSandbox().kind)'
sandbox_kind=$(pnpm exec tsx -e "$kind_probe")
test "$sandbox_kind" = "seatbelt" || { printf 'detectKnipSandbox() is "%s", not seatbelt: the sandboxed arms would not run\n' "$sandbox_kind" >&2; exit 1; }

out="${CI_PROJECT_DIR:-$PWD}/.macos-sandbox-tests"
rm -rf "$out"
mkdir -p "$out"

# The describes of quality-scan.test.ts that hold sandboxed arms; each is also required below to have run.
describes=('(#2324)' '(#2349)' '(#2383)' '(!373 round 3)' '(!396 round 1)')
pattern='\(#2324\)|\(#2349\)|\(#2383\)|\(!373 round 3\)|\(!396 round 1\)'

pnpm exec vitest run src/client-sandbox.test.ts src/scan/knip-sandbox.test.ts --reporter=verbose --reporter=json --outputFile.json="$out/light.json"
HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run src/cli/quality-scan.test.ts -t "$pattern" --reporter=verbose --reporter=json --outputFile.json="$out/quality-scan.json"

# Light files: every test runs on a Mac, so any skipped, todo or failed test is a reason to fail.
jq -e '(.numFailedTests == 0) and (.numPendingTests == 0) and (.numTodoTests == 0) and (.numPassedTests > 0)' "$out/light.json" >/dev/null \
  || { printf 'client-sandbox / knip-sandbox tests: a test failed or was skipped\n' >&2; exit 1; }

# quality-scan: tests outside the named describes are filtered out (reported skipped); inside them nothing may be skipped.
jq -e '.numFailedTests == 0' "$out/quality-scan.json" >/dev/null || { printf 'quality-scan sandbox tests failed\n' >&2; exit 1; }
for name in "${describes[@]}"; do
  passed=$(jq --arg n "$name" '[.testResults[].assertionResults[] | select((.ancestorTitles | join(" ")) | contains($n)) | select(.status == "passed")] | length' "$out/quality-scan.json")
  other=$(jq --arg n "$name" '[.testResults[].assertionResults[] | select((.ancestorTitles | join(" ")) | contains($n)) | select(.status != "passed")] | length' "$out/quality-scan.json")
  test "$passed" -gt 0 || { printf 'no test passed in the quality-scan describe %s\n' "$name" >&2; exit 1; }
  test "$other" -eq 0 || { printf '%s quality-scan test(s) in %s did not pass (skipped or failed)\n' "$other" "$name" >&2; exit 1; }
done
# The process-listing test is runIf(darwin): require it by title.
jq -e '[.testResults[].assertionResults[] | select(.title | startswith("gives a configuration that lists processes")) | select(.status == "passed")] | length == 1' "$out/quality-scan.json" >/dev/null \
  || { printf 'the process-listing test (#2383) did not pass\n' >&2; exit 1; }

printf 'macOS sandbox tests passed: sandbox kind %s, light files %s tests, quality-scan describes all ran\n' "$sandbox_kind" "$(jq .numPassedTests "$out/light.json")"

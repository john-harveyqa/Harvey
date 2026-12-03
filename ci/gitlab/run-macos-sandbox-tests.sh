#!/usr/bin/env bash
# GitLab #2456: run on a macOS ARM64 host the tests that enforce the client-code sandbox (Seatbelt). Hosted Linux
# CI skips them (`it.runIf(seatbelt)`, or a return before the sandboxed arm), so a regression in `seatbeltProfile`
# went red only on a manual run on a Mac. A vitest run where those tests were skipped exits 0, and a filter that
# matches no file is dropped without a message, so this script names every file it expects, reads the JSON reports and
# fails unless each file ran with every test passed and the host really starts a sandbox. Bash 3.2 compatible, and
# written in the subset src/shell-top-level.ts reads (no arrays: its reader refuses a `name=(` list).
set -euo pipefail

test "${CI_PIPELINE_SOURCE:-}" = "schedule" -o "${CI_PIPELINE_SOURCE:-}" = "web" -o "${CI_PIPELINE_SOURCE:-}" = "api"
test "${CI_COMMIT_BRANCH:-}" = "${CI_DEFAULT_BRANCH:-}"
test "$(/usr/bin/uname -s)" = "Darwin"
test "$(/usr/bin/uname -m)" = "arm64"
test -x /usr/bin/sandbox-exec
test -x /usr/sbin/taskpolicy
command -v jq >/dev/null

# 430-S1-1: the probe, the vitest runs and the tests start from an allowlisted environment, so no protected or
# runner-inherited variable (RENOVATE_TOKEN, the runner's own) reaches them. The install is the exception, and the
# only step that holds CI_JOB_TOKEN: it passes it to its credential helper, and its own lifecycle scripts (today
# esbuild's postinstall) inherit it. 430-R1-3: every step runs at background priority, as tools/local-yield.mjs
# measured is needed for the hosted CI VMs on this host.
clean() {
  /usr/sbin/taskpolicy -b /usr/bin/env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" LANG="${LANG:-en_US.UTF-8}" "$@"
}

# The sandbox must start the running Node under the profile; otherwise the guarded tests would return early and pass.
kind_probe='import { detectKnipSandbox } from "./src/scan/knip-sandbox.ts"
console.log(detectKnipSandbox().kind)'
sandbox_kind=$(clean ./node_modules/.bin/tsx -e "$kind_probe")
test "$sandbox_kind" = "seatbelt" || { printf 'detectKnipSandbox() is "%s", not seatbelt: the sandboxed arms would not run\n' "$sandbox_kind" >&2; exit 1; }

# 430-R1-1: the files are derived from the source, not listed by hand. A test file is a sandbox test when it imports a
# sandbox module or calls a sandbox gate; each one found is run, unless it is on the reviewed exclusion below, so a new
# seatbelt test file (for example src/sandbox-denials.test.ts) is picked up with no edit here.
discover='from "[^"]*(client-sandbox|knip-sandbox)[^"]*"|clientSandbox\(|detectKnipSandbox\(|detectClientSandbox\(|SEATBELT|seatbeltProfile'
# Reviewed exclusion (a file naming a gate that needs no Mac); it does not match today and is listed so a later import of
# a gate there is a decision made here:
#   src/client-child-env.test.ts  a static check that each child start is wrapped; it runs on Linux.
excluded="src/client-child-env.test.ts"
# Sandbox tests that name no gate: they check a sandboxed child's behaviour and only differ where one exists.
#   src/pentest/next-auth-session.integration.test.ts  the sandboxed mint's read rule for linked packages (410-S1-1).
#   src/cli/fix-execute.test.ts  no longer imports a gate, but its heavy test "records the pre-existing baseline failure
#                                for EVERY fix that shares the command" classifies a sandboxed baseline only on a Mac.
# A file listed here that does not exist fails the job (the loop over $excluded $named below).
named="src/pentest/next-auth-session.integration.test.ts src/cli/fix-execute.test.ts"
# quality-scan.test.ts holds the sandboxed arms among tests that need no sandbox, so it runs filtered by describe.
quality_scan="src/cli/quality-scan.test.ts"
describes='(#2324)
(#2349)
(#2383)
(!373 round 3)
(!396 round 1)'
pattern='\(#2324\)|\(#2349\)|\(#2383\)|\(!373 round 3\)|\(!396 round 1\)'

for path in $excluded $named $quality_scan; do
  test -f "$path" || { printf 'the reviewed file %s does not exist: update %s\n' "$path" "$0" >&2; exit 1; }
done

# 430-R2-1: discovery must find the class. Only grep's exit 1 (no match) is let through to the count below; an exit 2
# (an error) fails the job, and so does a find that is empty or lacks the two files that define the class.
grep_status=0
found=$(grep -rlE "$discover" src --include='*.test.ts') || grep_status=$?
test "$grep_status" -le 1 || { printf 'grep failed (exit %s) while discovering the sandbox test files\n' "$grep_status" >&2; exit 1; }
test -n "$found" || { printf 'discovery found no sandbox test file: the pattern or the tree changed\n' >&2; exit 1; }
for required in src/client-sandbox.test.ts src/scan/knip-sandbox.test.ts; do
  case "$found" in *"$required"*) ;; *) printf 'discovery did not find %s: the pattern or the tree changed\n' "$required" >&2; exit 1 ;; esac
done

heavy=$(jq -r '.workloads[].testFile' src/heavy-test-workloads.json)
test -n "$heavy"
light_files=""
heavy_files=""
for path in $found $named; do
  case " $excluded $quality_scan $light_files $heavy_files " in *" $path "*) continue ;; esac
  if printf '%s\n' "$heavy" | grep -qxF "$path"; then heavy_files="$heavy_files $path"; else light_files="$light_files $path"; fi
done
set -- $light_files
light_count=$#
set -- $heavy_files
heavy_count=$#
test "$light_count" -gt 0
printf 'sandbox test files: %s light, %s heavy, plus %s filtered\n' "$light_count" "$heavy_count" "$quality_scan"

out="${CI_PROJECT_DIR:-$PWD}/.macos-sandbox-tests"
rm -rf "$out"
mkdir -p "$out"

clean pnpm exec vitest run $light_files --reporter=verbose --reporter=json --outputFile.json="$out/light.json"
if [ "$heavy_count" -gt 0 ]; then
  clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $heavy_files --reporter=verbose --reporter=json --outputFile.json="$out/heavy.json"
fi
clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run "$quality_scan" -t "$pattern" --reporter=verbose --reporter=json --outputFile.json="$out/quality-scan.json"

# 430-R1-2: per file, a report entry whose name ends with the path, with a passing test and nothing else.
check_file() {
  jq -e --arg p "$2" '[.testResults[] | select(.name | endswith("/" + $p))] as $f
    | ($f | length) == 1
    and ([$f[0].assertionResults[] | select(.status == "passed")] | length) > 0
    and ([$f[0].assertionResults[] | select(.status != "passed")] | length) == 0' "$1" >/dev/null \
    || { printf 'no clean run of %s in %s: it was dropped, skipped, todo or failed\n' "$2" "$1" >&2; exit 1; }
}
for path in $light_files; do check_file "$out/light.json" "$path"; done
for path in $heavy_files; do check_file "$out/heavy.json" "$path"; done

# quality-scan: tests outside the named describes are filtered out (reported skipped); inside them nothing may be skipped.
jq -e '.numFailedTests == 0' "$out/quality-scan.json" >/dev/null || { printf 'quality-scan sandbox tests failed\n' >&2; exit 1; }
while IFS= read -r name; do
  passed=$(jq --arg n "$name" '[.testResults[].assertionResults[] | select((.ancestorTitles | join(" ")) | contains($n)) | select(.status == "passed")] | length' "$out/quality-scan.json")
  other=$(jq --arg n "$name" '[.testResults[].assertionResults[] | select((.ancestorTitles | join(" ")) | contains($n)) | select(.status != "passed")] | length' "$out/quality-scan.json")
  test "$passed" -gt 0 || { printf 'no test passed in the quality-scan describe %s\n' "$name" >&2; exit 1; }
  test "$other" -eq 0 || { printf '%s quality-scan test(s) in %s did not pass (skipped or failed)\n' "$other" "$name" >&2; exit 1; }
done <<< "$describes"
# The process-listing test is runIf(darwin): require it by title.
jq -e '[.testResults[].assertionResults[] | select(.title | startswith("gives a configuration that lists processes")) | select(.status == "passed")] | length == 1' "$out/quality-scan.json" >/dev/null \
  || { printf 'the process-listing test (#2383) did not pass\n' >&2; exit 1; }

printf 'macOS sandbox tests passed: sandbox kind %s, %s light and %s heavy files each ran clean, quality-scan describes all ran\n' "$sandbox_kind" "$light_count" "$heavy_count"

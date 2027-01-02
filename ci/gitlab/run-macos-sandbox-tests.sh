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
test "$sandbox_kind" = "seatbelt" || { printf 'detectKnipSandbox() is "%s", not seatbelt: the sandbox arms would not run\n' "$sandbox_kind" >&2; exit 1; }

# GitLab #2505: the path lists below are split by the shell on purpose (no arrays), so nothing may expand a glob character
# in them, and a path must have a shape that splitting cannot change (path_shape, checked on every list before use).
set -f
path_shape='^src/[A-Za-z0-9._/-]+\.test\.ts$'

# GitLab #2526: a test whose title ends "(needs sandbox reports)" reads the sandbox's denial reports, which need
# `log stream`, which macOS lets only an administrator account run; the runner account is a standard one (README step
# 2a). Those tests are marked in the source, found by the marker below, and run apart from every other test:
#   - every other test runs on every host exactly as before, and a failing vitest run ends the job;
#   - the marked tests run in their own vitest run, and each must pass, except on a host refused the stream, where a
#     marked test that FAILED with the account's reason in its message is reported NOT RUN, by name. That is the only
#     failure let through: a marked test that was skipped, that failed for another reason, a failed file or suite, an
#     unhandled error, or a failed run with nothing sanctioned in it, fails the job.
# The probe asks the product itself. The refusal reason below is the product's, recorded only for the measured refusal
# (`log: Must be admin to run 'stream' command`, exit 77), so any other way the stream fails to attach fails the job.
reports_probe='import { newDenialTag, watchSandboxDenials } from "./src/sandbox-denials.ts"
void watchSandboxDenials(newDenialTag(), 1000).then((watch) => {
  if ("unobserved" in watch) console.log("unobserved: " + watch.unobserved)
  else { watch.cancel(); console.log("attached") }
})'
reports=$(clean ./node_modules/.bin/tsx -e "$reports_probe")
reports_phrase="may not read the sandbox's reports"
marker='(needs sandbox reports)'
marked_pattern='\(needs sandbox reports\)'
unmarked_pattern='^(?!.*\(needs sandbox reports\))'
refused=false
case "$reports" in
  attached) ;;
  *"$reports_phrase"*)
    refused=true
    printf 'THIS HOST CANNOT READ THE SANDBOX REPORTS (%s).\nThe tests marked %s are reported NOT RUN below; every other sandbox test must still pass.\n' "$reports" "$marker" >&2 ;;
  *) printf 'the sandbox report stream did not attach for a reason other than the account: %s\n' "$reports" >&2; exit 1 ;;
esac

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
  printf '%s\n' "$path" | grep -qE "$path_shape" || { printf 'the reviewed file name %s is not a plain src/ test path (%s)\n' "$path" "$path_shape" >&2; exit 1; }
  test -f "$path" || { printf 'the reviewed file %s does not exist: update %s\n' "$path" "$0" >&2; exit 1; }
done

# 430-R2-1: discovery must find the class. Only grep's exit 1 (no match) is let through to the count below; an exit 2
# (an error) fails the job, and so does a find that is empty or lacks the two files that define the class.
grep_status=0
found=$(grep -rlE "$discover" src --include='*.test.ts') || grep_status=$?
test "$grep_status" -le 1 || { printf 'grep failed (exit %s) while discovering the sandbox test files\n' "$grep_status" >&2; exit 1; }
test -n "$found" || { printf 'discovery found no sandbox test file: the pattern or the tree changed\n' >&2; exit 1; }
for required in src/client-sandbox.test.ts src/scan/knip-sandbox.test.ts; do
  printf '%s\n' "$found" | grep -qxF "$required" || { printf 'discovery did not find %s: the pattern or the tree changed\n' "$required" >&2; exit 1; }
done
# GitLab #2505: every discovered line must be a path the word splitting below cannot change (a space, a glob character or a
# leading "--" would split, expand or reach vitest as an option). Only grep's exit 1 (no misshapen line) is let through.
shape_status=0
misshapen=$(printf '%s\n' "$found" | grep -vE "$path_shape") || shape_status=$?
test "$shape_status" -eq 1 || { printf 'discovery found a path outside %s, or grep failed (grep exit %s; only 1 passes): %s\n' "$path_shape" "$shape_status" "$misshapen" >&2; exit 1; }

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

# Every test but the marked ones, on every host: a failing run ends the job here (set -e), as it always has. The marked
# tests are filtered out by title and reported skipped, so check_file leaves them to the second run below.
clean pnpm exec vitest run $light_files -t "$unmarked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/light.json"
if [ "$heavy_count" -gt 0 ]; then
  clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $heavy_files -t "$unmarked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/heavy.json"
fi
clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run "$quality_scan" -t "$pattern" --reporter=verbose --reporter=json --outputFile.json="$out/quality-scan.json"

# 430-R1-2: per file, a report entry whose name ends with the path, with a passing test and nothing else, except the marked
# tests (#2526), which the second run judges.
check_file() {
  jq -e --arg p "$2" --arg marker "$marker" '[.testResults[] | select(.name | endswith("/" + $p))] as $f
    | ($f | length) == 1
    and ([$f[0].assertionResults[] | select(.status == "passed")] | length) > 0
    and ([$f[0].assertionResults[] | select(.status != "passed") | select(.fullName | contains($marker) | not)] | length) == 0' "$1" >/dev/null \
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

# #2526: the marked tests. Which tests and which files are read from the first run's reports (the marker is in the source),
# so a renamed, added or dropped test needs no edit here, and none can be missed.
marked_names() {
  jq -r --arg marker "$marker" '.testResults[].assertionResults[] | select(.fullName | contains($marker)) | .fullName' "$1"
}
marked_paths() {
  jq -r --arg marker "$marker" '.testResults[] | select(any(.assertionResults[]; .fullName | contains($marker))) | .name' "$1"
}
# The judgement of one marked run. Every marked test of the first run must be in this one and passed, or (a refused host
# only) failed with the account's reason; no file may have a status other than passed unless a marked test of its own
# failed and the file carries no message of its own (a hook or suite failure leaves one); and the run's exit status
# ($3) must be 0 unless a marked test failed that way, and its text ($4) must report no unhandled error. A refused
# host's failed run can show an unhandled error only in that text, which the JSON report does not carry.
check_marked() {
  jq -e --arg marker "$marker" --arg phrase "$reports_phrase" --argjson refused "$refused" --argjson names "$2" 'def marked: .fullName | contains($marker);
    def sanctioned: $refused and .status == "failed" and (.failureMessages | join(" ") | contains($phrase));
    [.testResults[].assertionResults[] | select(marked)] as $tests
    | ($names | length) > 0
    and ($names - [$tests[].fullName] | length) == 0
    and ([$tests[] | select(.status != "passed") | select(sanctioned | not)] | length) == 0
    and ([.testResults[] | select(.status != "passed") | select((.message // "") != "" or ([.assertionResults[] | select(marked) | select(.status == "failed")] | length) == 0)] | length) == 0' "$1" >/dev/null \
    || { printf 'the marked tests did not run clean in %s: one was skipped, missing or failed for another reason, or a file or suite failed\n' "$1" >&2; exit 1; }
  if grep -qiE 'unhandled (error|rejection)' "$4"; then printf 'the marked run reported an unhandled error (%s)\n' "$4" >&2; exit 1; fi
  failed=$(jq --arg marker "$marker" '[.testResults[].assertionResults[] | select(.fullName | contains($marker)) | select(.status == "failed")] | length' "$1")
  if [ "$3" -ne 0 ] && [ "$failed" -eq 0 ]; then printf 'the marked run exited %s with no failed marked test in %s\n' "$3" "$1" >&2; exit 1; fi
}
not_run=0
marked_total=0
for kind in light heavy; do
  test -f "$out/$kind.json" || continue
  names=$(marked_names "$out/$kind.json" | jq -R . | jq -s -c .)
  paths=$(marked_paths "$out/$kind.json")
  count=$(printf '%s' "$names" | jq 'length')
  if [ "$count" -eq 0 ]; then continue; fi
  marked_total=$((marked_total + count))
  marked_status=0
  if [ "$kind" = "heavy" ]; then
    clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $paths -t "$marked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/marked-$kind.json" > "$out/marked-$kind.txt" 2>&1 || marked_status=$?
  else
    clean pnpm exec vitest run $paths -t "$marked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/marked-$kind.json" > "$out/marked-$kind.txt" 2>&1 || marked_status=$?
  fi
  cat "$out/marked-$kind.txt"
  check_marked "$out/marked-$kind.json" "$names" "$marked_status" "$out/marked-$kind.txt"
  if [ "$marked_status" -ne 0 ]; then
    reasons=$(jq -r --arg marker "$marker" '.testResults[].assertionResults[] | select(.fullName | contains($marker)) | select(.status == "failed") | .fullName' "$out/marked-$kind.json")
    while IFS= read -r name; do
      printf 'NOT RUN: %s\n  reason: %s\n' "$name" "$reports" >&2
      not_run=$((not_run + 1))
    done <<< "$reasons"
  fi
done
test "$marked_total" -gt 0 || { printf 'no test carries the marker %s: it was renamed or removed\n' "$marker" >&2; exit 1; }
if [ "$not_run" -gt 0 ]; then
  printf '%s sandbox test(s) NOT RUN on this host: it may not read the sandbox reports; an administrator account is needed to run them (GitLab #2526)\n' "$not_run" >&2
  printf 'macOS sandbox tests passed EXCEPT %s NOT RUN (named above): sandbox kind %s, %s light and %s heavy files, quality-scan describes all ran\n' "$not_run" "$sandbox_kind" "$light_count" "$heavy_count"
else
  printf 'macOS sandbox tests passed: sandbox kind %s, %s light and %s heavy files each ran clean, %s marked test(s) ran, quality-scan describes all ran\n' "$sandbox_kind" "$light_count" "$heavy_count" "$marked_total"
fi

# GitLab #4252: every other test file with a Mac-only row (the platform, a disk that folds letter case or Unicode
# form, the Mac's newer git, or lsof), read from the test files by ci/gitlab/macos-gated-tests.mjs, so a new one needs no edit here. Of each, the
# Mac-only rows run: `vitest list` collects them, `-t` selects them, and the same module judges the report: a Mac-only row
# must pass, except one whose entry in src/macos-test-gates.json names a tool or variable that is missing here, which is
# printed NOT RUN with the reason.
candidates=$(find src tools site -type f -name '*.test.ts' -not -path '*/node_modules/*')
mac_files=$(clean ./node_modules/.bin/tsx ci/gitlab/macos-gated-tests.mjs list $candidates)
test -n "$mac_files"
mac_shape='^(src|tools|site)/[A-Za-z0-9._/-]+\.test\.ts$'
mac_shape_status=0
mac_misshapen=$(printf '%s\n' "$mac_files" | grep -vE "$mac_shape") || mac_shape_status=$?
test "$mac_shape_status" -eq 1 || { printf 'a Mac-only test path outside %s, or grep failed: %s\n' "$mac_shape" "$mac_misshapen" >&2; exit 1; }
platform_light=""
platform_heavy=""
for path in $mac_files; do
  case " $excluded $quality_scan $light_files $heavy_files " in *" $path "*) continue ;; esac
  if printf '%s\n' "$heavy" | grep -qxF "$path"; then platform_heavy="$platform_heavy $path"; else platform_light="$platform_light $path"; fi
done
printf 'Mac-only rows also run from:%s%s\n' "$platform_light" "$platform_heavy"
if [ -n "$platform_light" ]; then
  clean pnpm exec vitest list $platform_light --includeTaskLocation --json="$out/platform-light-list.json"
  light_rows=$(clean ./node_modules/.bin/tsx ci/gitlab/macos-gated-tests.mjs pattern "$out/platform-light-list.json" $platform_light)
  clean pnpm exec vitest run $platform_light -t "$light_rows" --minWorkers=1 --maxWorkers=2 --includeTaskLocation --reporter=verbose --reporter=json --outputFile.json="$out/platform-light.json"
  clean ./node_modules/.bin/tsx ci/gitlab/macos-gated-tests.mjs check "$out/platform-light.json" $platform_light
fi
if [ -n "$platform_heavy" ]; then
  clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest list $platform_heavy --includeTaskLocation --json="$out/platform-heavy-list.json"
  heavy_rows=$(clean ./node_modules/.bin/tsx ci/gitlab/macos-gated-tests.mjs pattern "$out/platform-heavy-list.json" $platform_heavy)
  clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $platform_heavy -t "$heavy_rows" --includeTaskLocation --reporter=verbose --reporter=json --outputFile.json="$out/platform-heavy.json"
  clean ./node_modules/.bin/tsx ci/gitlab/macos-gated-tests.mjs check "$out/platform-heavy.json" $platform_heavy
fi

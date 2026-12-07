import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseDocument } from "yaml";
import { pathFilteredJobs, validateEffectivePipeline } from "./pipeline-semantics.mjs";

const frozenCommit = "c432bb45a230b668d9ab0238eea61daead6704eb";
// GitLab #2456, 430-S1-1 and 430-S1-2: the macOS job's install runs from an allowlisted environment, with the git
// configuration of the runner's account switched off and a process-local credential helper that reads CI_JOB_TOKEN from
// its environment, so the token reaches no argument list, file or log and no `git config --global` is ever run.
const macosInstallLine = `env -i PATH="$PATH" HOME="$HOME" TMPDIR="\${TMPDIR:-/tmp}" LANG="\${LANG:-en_US.UTF-8}" CI_JOB_TOKEN="$CI_JOB_TOKEN" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.https://gitlab.com.helper GIT_CONFIG_VALUE_0='!f() { test "$1" = get && printf "username=gitlab-ci-token\\npassword=%s\\n" "$CI_JOB_TOKEN"; }; f' /usr/sbin/taskpolicy -b pnpm install --frozen-lockfile --prefer-offline`;
// The script half: every pnpm call goes through clean() (allowlisted environment at background priority), the file list
// is discovered from the source, each file is checked on its own, and git's configuration is never written.
const cleanDefinition = 'clean() {\n  /usr/sbin/taskpolicy -b /usr/bin/env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" LANG="${LANG:-en_US.UTF-8}" "$@"\n}';
function checkMacosSandboxScript(text) {
  const code = text.split("\n").filter((line) => !/^\s*#/.test(line));
  const body = code.join("\n");
  if (!body.includes(cleanDefinition)) fail("macos sandbox script: clean() must run its command at background priority from an allowlisted environment");
  for (const line of code) {
    if (/\b(pnpm|npx|node|tsx|vitest)\b|node_modules\/\.bin/.test(line) && !/(^|[\s(])clean (HARVEY_HEAVY_CLI_TESTS=1 )?(pnpm |\.\/node_modules\/\.bin\/tsx )/.test(line)) fail(`macos sandbox script: a Node step outside clean(): ${line.trim()}`);
  }
  if (/git\s+config/.test(body)) fail("macos sandbox script writes git configuration");
  if (!body.includes("grep -rlE \"$discover\" src --include='*.test.ts'")) fail("macos sandbox script no longer discovers its files from the source");
  // 430-R2-1: the discovery guard. The pattern is not blank and names the two modules, only grep's exit 1 is let through,
  // an empty find fails, and the two files that define the class must be in it.
  if (!/^discover='[^']*client-sandbox[^']*knip-sandbox[^']*'$/m.test(body)) fail("macos sandbox script: the discovery pattern is blank or no longer names the sandbox modules");
  if (!body.includes('test "$grep_status" -le 1')) fail("macos sandbox script lets a grep error through as an empty discovery");
  if (!body.includes('test -n "$found"')) fail("macos sandbox script no longer fails on an empty discovery");
  if (!body.includes("for required in src/client-sandbox.test.ts src/scan/knip-sandbox.test.ts; do")) fail("macos sandbox script no longer requires the two files that define the class");
  if (!body.includes('endswith("/" + $p)') || !body.includes("check_file()")) fail("macos sandbox script no longer checks each file on its own");
  // GitLab #2526: the tests marked as reading the sandbox's reports run apart from every other test. Every other test's run keeps its
  // exit status fatal on every host; the marked run is judged per test, per file and by exit status and output, and the lenient
  // branch exists only for the product's own refusal reason.
  for (const step of ['clean pnpm exec vitest run $light_files -t "$unmarked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/light.json"\n', 'clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $heavy_files -t "$unmarked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/heavy.json"\n']) {
    if (!body.includes(step)) fail(`macos sandbox script no longer runs, with a fatal exit status, ${step.trim()}`);
  }
  if (!body.includes("*) printf 'the sandbox report stream did not attach for a reason other than the account")) fail("macos sandbox script no longer fails on a probe that is neither attached nor the account's refusal");
  if (!body.includes('select(.fullName | contains($marker) | not)')) fail("macos sandbox script no longer holds every unmarked test of the first run to a pass");
  if (!body.includes('and ($names - [$tests[].fullName] | length) == 0')) fail("macos sandbox script no longer requires every marked test to appear in the marked run");
  if (!body.includes('select(sanctioned | not)] | length) == 0')) fail("macos sandbox script no longer fails a marked test that was skipped or failed for another reason");
  if (!body.includes('select((.message // "") != "" or ([.assertionResults[] | select(marked) | select(.status == "failed")] | length) == 0)')) fail("macos sandbox script no longer fails a file or suite that failed apart from a sanctioned test");
  if (!body.includes("grep -qiE 'unhandled (error|rejection)' \"$4\"")) fail("macos sandbox script no longer fails a marked run that reports an unhandled error");
  if (!body.includes('if [ "$3" -ne 0 ] && [ "$failed" -eq 0 ]; then')) fail("macos sandbox script no longer fails a marked run that exited non-zero with no sanctioned failure");
  if (!body.includes('def sanctioned: $refused and .status == "failed"')) fail("macos sandbox script no longer lets a failure through only on a host refused the report stream");
  if (!body.includes('test "$marked_total" -gt 0')) fail("macos sandbox script no longer fails when no test carries the marker");
  // 430-R2 note: the loops that call check_file are pinned, so deleting them cannot pass.
  for (const loop of ['for path in $light_files; do check_file "$out/light.json" "$path"; done', 'for path in $heavy_files; do check_file "$out/heavy.json" "$path"; done']) {
    if (!body.includes(loop)) fail(`macos sandbox script no longer runs ${loop}`);
  }
  checkMacosSandboxScriptExtras(text);
}
// GitLab #2505. checkMacosSandboxScript above is main's checker (20038381c) with one added last line that calls the rules
// below. Everything main refuses or requires is still refused or required, evaluated the way main evaluates it: on the
// raw lines that do not start with `#`, joined with "\n". The rules below add refusals. Each reads raw lines one at a time
// (or, for the two that look at a neighbour, the raw line after a pinned one); none folds a backslash continuation into
// the line before it, so none depends on how bash would read a continuation. A construct that one raw line does not
// settle is refused, not interpreted: a raw line that ends in a backslash is refused unless it is one of the script's
// three jq continuation lines. This is a filter for edits that are accidental or obvious, not a proof: the gate that
// matters for this file is the review of a protected CI path and the operator's sign-off.
//
// Each rule, the lines it reads, and what it refuses (the control rows in scriptMutations name each message):
//   G1 set -f, path_shape and the whole-line required-file check, read from the raw non-comment lines joined (as main's
//      requirements are): `set -f` after the sandbox-kind probe and before the path lists; the path_shape definition; the
//      shape checks on the reviewed names and on the discovered paths; the whole-line `grep -qxF` required-file check.
//   G2 each raw non-comment line: bun or bunx outside a clean call.
//   G3 each raw non-comment line that holds a clean call: `;`, `&&` or a single `|` after quote-stripping.
//   G4 clean() defined more than once in the raw non-comment text.
//   G5 the eleven pinned lines that hold the word `clean` (the definition, seven calls, three messages), each exactly once as a
//      whole raw line, and any other raw non-comment line that holds the word `clean`.
//   G6 each raw non-comment line: the words eval, alias, source, function, unset, enable and trap; a dot (the source builtin)
//      after whitespace or an operator whose next word does not start with `|`, `&`, `;`, `)`, `#` or `>`; a definition of a name
//      other than the script's five (a name or /path/name, `()`, then a body that starts with `{`, `(`, `#`, a keyword or the
//      end of the line) at a command position: the line start, after `;` `&` `|` `{` `)` `!`, after a `(` that does not follow
//      a word character or `$`, and after if, elif, while, until, then, do, else, time and time -p.
//   G7 the three pinned continuation lines, read from all raw lines: each exactly once, each followed immediately by its pinned
//      next line (so a comment, a moved or a deleted line after it is refused); and any other raw non-comment line that ends in a
//      backslash.
// What stays out of its reach: a backslash or quote inside one word used as a command (`n\ode`, `c""lean`; a definition under
// such a name is refused); a definition at a position G6 does not name (inside `$( ... )`, after a keyword not listed, after a
// redirection); main's whole-text requirements are met by the text anywhere in the raw non-comment lines, so a required line that
// sits inside a quoted multi-line string or a here-document still satisfies them; the body of a here-document or of a quoted
// multi-line string is read as lines of code; a command other than a Node runner on a line that does not hold `clean`; anything
// bash computes at run time; edits that change what clean() finds or how bash runs it without defining or sourcing anything
// (an assignment to PATH, `hash -p`, BASH_ENV, `shopt -s expand_aliases`, `exec` with a redirection), which main's checker also
// accepts.
const macosCleanLines = [
  "clean() {",
  'sandbox_kind=$(clean ./node_modules/.bin/tsx -e "$kind_probe")',
  'reports=$(clean ./node_modules/.bin/tsx -e "$reports_probe")',
  'clean pnpm exec vitest run $light_files -t "$unmarked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/light.json"',
  'clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $heavy_files -t "$unmarked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/heavy.json"',
  'clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run "$quality_scan" -t "$pattern" --reporter=verbose --reporter=json --outputFile.json="$out/quality-scan.json"',
  'clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run $paths -t "$marked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/marked-$kind.json" > "$out/marked-$kind.txt" 2>&1 || marked_status=$?',
  'clean pnpm exec vitest run $paths -t "$marked_pattern" --reporter=verbose --reporter=json --outputFile.json="$out/marked-$kind.json" > "$out/marked-$kind.txt" 2>&1 || marked_status=$?',
  String.raw`|| { printf 'no clean run of %s in %s: it was dropped, skipped, todo or failed\n' "$2" "$1" >&2; exit 1; }`,
  String.raw`|| { printf 'the marked tests did not run clean in %s: one was skipped, missing or failed for another reason, or a file or suite failed\n' "$1" >&2; exit 1; }`,
  String.raw`printf 'macOS sandbox tests passed: sandbox kind %s, %s light and %s heavy files each ran clean, %s marked test(s) ran, quality-scan describes all ran\n' "$sandbox_kind" "$light_count" "$heavy_count" "$marked_total"`,
];
// The three lines of the script that end in a backslash, each with the raw line that must follow it.
const macosContinuationPairs = [
  [
    String.raw`and ([$f[0].assertionResults[] | select(.status != "passed") | select(.fullName | contains($marker) | not)] | length) == 0' "$1" >/dev/null ` + "\\",
    macosCleanLines[8],
  ],
  [
    String.raw`jq -e '[.testResults[].assertionResults[] | select(.title | startswith("gives a configuration that lists processes")) | select(.status == "passed")] | length == 1' "$out/quality-scan.json" >/dev/null ` + "\\",
    String.raw`|| { printf 'the process-listing test (#2383) did not pass\n' >&2; exit 1; }`,
  ],
  [
    String.raw`and ([.testResults[] | select(.status != "passed") | select((.message // "") != "" or ([.assertionResults[] | select(marked) | select(.status == "failed")] | length) == 0)] | length) == 0' "$1" >/dev/null ` + "\\",
    macosCleanLines[9],
  ],
];
const macosFunctionNames = ["clean", "check_file", "marked_names", "marked_paths", "check_marked"];
const macosCommandPosition = String.raw`(?:^|[;&|{)!]|(?<![\w$])\(|\b(?:if|elif|while|until|then|do|else|time(?:\s+-p)?)\b)`;
const macosFunctionDefinition = new RegExp(String.raw`${macosCommandPosition}\s*(?:function\s+)?([A-Za-z_./][^\s()$\`;&|<>{}=]*)\s*\(\s*\)\s*(?:$|[{(\w[#])`, "gm");
const macosDotSource = /(?:^|[\s;&|{()!])\.\s+[^\s|&;)#>]/m;
const macosCleanCall = /(^|[\s(])clean (HARVEY_HEAVY_CLI_TESTS=1 )?(pnpm |\.\/node_modules\/\.bin\/tsx )/;
function checkMacosSandboxScriptExtras(text) {
  const raw = text.split("\n");
  const code = raw.filter((line) => !/^\s*#/.test(line));
  const body = code.join("\n");
  // G1
  const probeAt = body.indexOf('test "$sandbox_kind" = "seatbelt"');
  const noglobAt = body.indexOf("\nset -f\n");
  if (probeAt < 0 || noglobAt < probeAt || noglobAt > body.indexOf("\ndiscover='")) fail("macos sandbox script: `set -f` must follow the sandbox-kind probe and precede the path lists");
  if (!body.includes("path_shape='^src/[A-Za-z0-9._/-]+\\.test\\.ts$'\n")) fail("macos sandbox script: path_shape is missing or changed");
  if (!body.includes("printf '%s\\n' \"$path\" | grep -qE \"$path_shape\"")) fail("macos sandbox script no longer holds the reviewed file names to path_shape");
  if (!body.includes("misshapen=$(printf '%s\\n' \"$found\" | grep -vE \"$path_shape\") || shape_status=$?") || !body.includes('test "$shape_status" -eq 1')) fail("macos sandbox script no longer holds every discovered path to path_shape");
  if (!body.includes("printf '%s\\n' \"$found\" | grep -qxF \"$required\"")) fail("macos sandbox script: the required-file check must be a whole-line match");
  for (const line of code) {
    // G2
    if (/\b(bun|bunx)\b/.test(line) && !macosCleanCall.test(line)) fail(`macos sandbox script: a bun step outside clean(): ${line.trim()}`);
    // G3
    if (macosCleanLines.slice(8).includes(line.trimStart())) continue;
    const unquoted = line.replace(/'[^']*'|"[^"]*"/g, '""');
    if (/(^|[\s(])clean\s/.test(unquoted) && /;|&&|(?<!\|)\|(?!\|)/.test(unquoted)) fail(`macos sandbox script: a second command on a clean() line: ${line.trim()}`);
  }
  // G4
  if ((body.match(/(^|[\s;&|])(function\s+clean\b|clean\s*\(\s*\))/gm) ?? []).length !== 1) fail("macos sandbox script: clean() must be defined exactly once");
  // G5
  for (const pinned of macosCleanLines) {
    if (code.filter((line) => line.trimStart() === pinned).length !== 1) fail(`macos sandbox script: the pinned line must appear exactly once: ${pinned}`);
  }
  for (const line of code) {
    if (/\bclean\b/.test(line) && !macosCleanLines.includes(line.trimStart())) fail(`macos sandbox script: a line that mentions clean is not one of the pinned lines: ${line.trim()}`);
    // G6
    if (/\b(eval|alias|source|function)\b/.test(line)) fail(`macos sandbox script: eval, alias, source or function could redefine clean(): ${line.trim()}`);
    if (/\b(unset|enable|trap)\b/.test(line)) fail(`macos sandbox script: unset, enable or trap could remove clean() or a command it relies on: ${line.trim()}`);
    if (macosDotSource.test(line)) fail(`macos sandbox script: a dot (the source builtin) could define clean(): ${line.trim()}`);
    for (const definition of line.matchAll(macosFunctionDefinition)) {
      if (!macosFunctionNames.includes(definition[1])) fail(`macos sandbox script: a function definition the script does not have (${definition[1]}): ${line.trim()}`);
    }
  }
  // G7
  for (const [pinned, next] of macosContinuationPairs) {
    const at = raw.flatMap((line, i) => (line.trimStart() === pinned ? [i] : []));
    if (at.length !== 1) fail(`macos sandbox script: a continuation line must appear exactly once: ${pinned.slice(0, 60)}`);
    if ((raw[at[0] + 1] ?? "").trimStart() !== next) fail(`macos sandbox script: the line after a continuation line is not its pinned line: ${pinned.slice(0, 60)}`);
  }
  for (const line of code) {
    if (/\\\s*$/.test(line) && !macosContinuationPairs.some(([pinned]) => pinned === line.trimStart())) fail(`macos sandbox script: a line ends in a backslash and is not one of the script's three continuation lines: ${line.trim()}`);
  }
}
const exactScripts = new Map([
  // GitLab #1042: a job with two or more independent gates sources ci/gitlab/independent-gates.sh,
  // runs each through `gate <id>` so a failing one does not end the body, and closes with a
  // `gates_verdict` that claims every id. Setup lines stay bare so a setup failure still dies loud.
  ["ci:migration-contract", [
    "source ci/gitlab/independent-gates.sh",
    "gate migration-contract node ci/gitlab/validate-migration.mjs",
    "gate migration-contract-tests node --test ci/gitlab/validate-migration.test.mjs",
    "gates_verdict migration-contract migration-contract-tests",
  ]],
  // GitLab #2145: verify's own exit status is kept and returned, and the container's memory figures print between.
  ["light:verify", [
    "peak_file=$(mktemp)",
    'ci/gitlab/cgroup-memory-readout.sh sample "$peak_file" &',
    "sampler=$!",
    "status=0",
    "pnpm verify </dev/null || status=$?",
    'kill "$sampler" || true',
    'ci/gitlab/cgroup-memory-readout.sh report light:verify "$peak_file" "$status"',
    'exit "$status"',
  ]],
  ["light:delivery", [
    "source ci/gitlab/independent-gates.sh",
    // GitLab #1346: real-PostgreSQL (PGlite) drift controls, out of light:verify for their WASM memory.
    "gate pg-controls pnpm test:pg-controls",
    "pnpm exec playwright install chromium", "gate site-forms pnpm test:site-forms",
    // GitLab #1434: the journey browser lane (Vitest Browser cases) is its own independent gate.
    "gate journey-browser pnpm test:journey-browser",
    'python3 -m venv "$CI_PROJECT_DIR/.report-pdf-venv"',
    '"$CI_PROJECT_DIR/.report-pdf-venv/bin/pip" install pypdf==6.10.0',
    'gate report-pdf-acceptance env HARVEY_PDF_PYTHON="$CI_PROJECT_DIR/.report-pdf-venv/bin/python" node tools/report-pdf-acceptance.mjs "$CI_PROJECT_DIR/.report-pdf-acceptance"',
    "gates_verdict pg-controls site-forms journey-browser report-pdf-acceptance",
  ]],
  // GitLab #1872: the build's own exit status is kept and returned; between them the job prints the container's
  // memory figures (ci/gitlab/cgroup-memory-readout.sh), so a kill reads as a figure and not as a bare `Killed`.
  ["light:site-build", [
    "peak_file=$(mktemp)",
    'ci/gitlab/cgroup-memory-readout.sh sample "$peak_file" &',
    "sampler=$!",
    "status=0",
    "(cd site && pnpm run build) || status=$?",
    'kill "$sampler" || true',
    'ci/gitlab/cgroup-memory-readout.sh report light:site-build "$peak_file" "$status"',
    'exit "$status"',
  ]],
  ["policy:disclosure-and-conditional-scans", [
    "source ci/gitlab/independent-gates.sh",
    "gate disclosure-venue tools/harvey-tsx src/cli/validate-disclosure-venue.ts --list",
    'gate disclosure-venue-seeded-violation ci/gitlab/expect-failure.sh --exit 1 "disclosure venue seeded violation" tools/harvey-tsx src/cli/validate-disclosure-venue.ts --seed-violation',
    "gate conditional-scan tools/harvey-tsx src/cli/validate-conditional-scan.ts --list",
    'gate conditional-scan-seeded-omission ci/gitlab/expect-failure.sh --exit 1 "conditional scan seeded omission" tools/harvey-tsx src/cli/validate-conditional-scan.ts --seed-omission',
    "gates_verdict disclosure-venue disclosure-venue-seeded-violation conditional-scan conditional-scan-seeded-omission",
  ]],
  // GitLab #2595: the whole-tree gate tests and the effectiveness digest run on every merge-request push; the body's own exit status is kept, as light:verify's is.
  ["light:push-gates", [
    "peak_file=$(mktemp)",
    'ci/gitlab/cgroup-memory-readout.sh sample "$peak_file" &',
    "sampler=$!",
    "status=0",
    "ci/gitlab/run-push-time-gates.sh </dev/null || status=$?",
    'kill "$sampler" || true',
    'ci/gitlab/cgroup-memory-readout.sh report light:push-gates "$peak_file" "$status"',
    'exit "$status"',
  ]],
  // GitLab #2595: the effectiveness inventory digest on every merge-request push, on the larger runner; skips are printed by the script.
  ["light:push-digest", [
    "peak_file=$(mktemp)",
    'ci/gitlab/cgroup-memory-readout.sh sample "$peak_file" &',
    "sampler=$!",
    "status=0",
    "ci/gitlab/effectiveness-digest-gate.sh </dev/null || status=$?",
    'kill "$sampler" || true',
    'ci/gitlab/cgroup-memory-readout.sh report light:push-digest "$peak_file" "$status"',
    'exit "$status"',
  ]],
  ["heavy:cli", ["source ci/gitlab/install-mechanical-binaries.sh", 'HARVEY_HEAVY_CLI_TESTS=1 ci/gitlab/run-heavy-shard.sh "$SHARD" 5']],
  ["heavy:calibration-and-recall", ["source ci/gitlab/install-mechanical-binaries.sh", "ci/gitlab/run-scored-source-gates.sh"]],
  ["heavy:conservation", [
    "source ci/gitlab/install-mechanical-binaries.sh", "source ci/gitlab/install-vitals.sh",
    "source ci/gitlab/independent-gates.sh",
    "gate conservation tools/harvey-tsx src/cli/validate-conservation.ts",
    "gate conservation-e2e env HARVEY_CONSERVATION_E2E=1 pnpm exec vitest run src/cli/validate-conservation.test.ts",
    'gate conservation-seeded-m7-loss ci/gitlab/expect-failure.sh --exit 1 "M7 seeded producer loss" tools/harvey-tsx src/cli/validate-conservation.ts --seed-loss M7',
    'gate conservation-seeded-unaccounted ci/gitlab/expect-failure.sh --exit 1 "seeded unaccounted delivery drop" tools/harvey-tsx src/cli/validate-conservation.ts --seed-unaccounted',
    'gate conservation-seeded-probe-drop ci/gitlab/expect-failure.sh --exit 1 "seeded in-probe result drop (GitLab #1551)" tools/harvey-tsx src/cli/validate-conservation.ts --seed-probe-drop',
    "gates_verdict conservation conservation-e2e conservation-seeded-m7-loss conservation-seeded-unaccounted conservation-seeded-probe-drop",
  ]],
  // GitLab #1041: the real deliverable is assembled first (setup, bare), then scored and seeded as two independent gates.
  ["heavy:render-fidelity", [
    "source ci/gitlab/install-mechanical-binaries.sh", "source ci/gitlab/install-vitals.sh", "source ci/gitlab/independent-gates.sh",
    'mkdir -p "$CI_PROJECT_DIR/.render-fidelity"',
    'tools/harvey-tsx src/cli/run-audit.ts targets/calibration --findings-out "$CI_PROJECT_DIR/.render-fidelity/findings.json"',
    'gate render-fidelity tools/harvey-tsx src/cli/validate-render-fidelity.ts "$CI_PROJECT_DIR/.render-fidelity/findings.json"',
    'gate render-fidelity-seeded-loss ci/gitlab/expect-failure.sh --exit 1 "render-seam seeded coverage-row loss" tools/harvey-tsx src/cli/validate-render-fidelity.ts "$CI_PROJECT_DIR/.render-fidelity/findings.json" --seed-loss',
    "gates_verdict render-fidelity render-fidelity-seeded-loss",
  ]],
  // GitLab #1867: HOME points at the cached .journey-runners/home so the framework downloads survive between runs; TMPDIR stays short (Chrome needs it).
  ["heavy:journey-runners", [
    'mkdir -p "$CI_PROJECT_DIR/.journey-runners/home"',
    'env HOME="$CI_PROJECT_DIR/.journey-runners/home" pnpm test:journey-runners',
  ]],
  ["heavy:dry-run-drift", [
    "source ci/gitlab/install-mechanical-binaries.sh",
    'tools/harvey-tsx src/cli/dry-run.ts --target targets/calibration --out "$CI_PROJECT_DIR/.dry-run-regen"',
    'tools/harvey-tsx src/cli/dry-run-drift.ts compare --committed dry-run --fresh "$CI_PROJECT_DIR/.dry-run-regen"',
  ]],
  ["heavy:prisma-cli-e2e", [
    "source ci/gitlab/install-docker-cli.sh",
    'HARVEY_PRISMA_CLI_E2E=1 pnpm exec vitest run src/pentest/prisma-v7-cli.test.ts --reporter=default --reporter=json --outputFile.json="$CI_PROJECT_DIR/.vitest-prisma-cli.json"',
    `jq -e '.numTotalTests > 0 and .numPassedTests == .numTotalTests' "$CI_PROJECT_DIR/.vitest-prisma-cli.json"`,
  ]],
  // GitLab #887: the live-tier corpus gate, with the stack stood up by its helper inside the dind service.
  ["heavy:connected", ["source ci/gitlab/install-docker-cli.sh", "source ci/gitlab/install-supabase-cli.sh", "ci/gitlab/run-connected-gate.sh"]],
  ["manual:semantic-freshness", [
    "source ci/gitlab/independent-gates.sh",
    "gate semantic-freshness pnpm validate:semantic-freshness",
    "gate semantic-freshness-future-clock ci/gitlab/semantic-freshness-negative-control.sh",
    "gates_verdict semantic-freshness semantic-freshness-future-clock",
  ]],
  ["manual:osv-staleness", ["set -o pipefail; pnpm osv-staleness 2>&1 | tee osv-staleness.log"]],
  ["light:runtime-freshness", ["tools/harvey-tsx src/cli/runtime-feed-staleness.ts"]],
  // Every check runs even after an earlier one fails; a stale verdict (1) outranks could-not-check (127) (#1524).
  ["schedule:freshness", [
    "osv=0",
    "runtime=0",
    "tools/harvey-tsx src/cli/osv-staleness.ts 2>&1 | tee osv-staleness.log || osv=$?",
    "tools/harvey-tsx src/cli/runtime-feed-staleness.ts 2>&1 | tee runtime-feed-staleness.log || runtime=$?",
    'if [ "$osv" -eq 1 ] || [ "$runtime" -eq 1 ]; then status=1; elif [ "$osv" -ne 0 ]; then status=$osv; else status=$runtime; fi',
    'exit "$status"',
  ]],
  // GitLab #1036: live osv-scanner against the dry-run's pinned snapshot; the receipt is the measurement.
  ["schedule:dry-run-advisory", [
    "source ci/gitlab/install-mechanical-binaries.sh",
    'tools/harvey-tsx src/cli/dry-run.ts --target targets/calibration --out "$CI_PROJECT_DIR/.dry-run-advisory/live-family" --observe-live-osv "$CI_PROJECT_DIR/.dry-run-advisory/observation.json"',
  ]],
  // GitLab #1121: the full light collection under coverage, its receipt and ratchet, and two seeded
  // controls that must fail on the file they seeded (exit 1), never for an unrelated reason (exit 3).
  ["schedule:coverage-light", [
    "source ci/gitlab/independent-gates.sh",
    "gate coverage-run pnpm coverage:light",
    "gate coverage-receipt tools/harvey-tsx src/cli/coverage-ratchet.ts receipt --consumer light",
    "gate coverage-ratchet tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light",
    'gate coverage-seeded-regression ci/gitlab/expect-failure.sh --exit 1 "seeded coverage threshold regression" tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light --seed regression',
    'gate coverage-seeded-denominator-deletion ci/gitlab/expect-failure.sh --exit 1 "seeded coverage denominator deletion" tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light --seed denominator-deletion',
    "if [ -f coverage/light/receipt.json ]; then cp coverage.baseline.json coverage/light/baseline.next.json; fi",
    "if [ -f coverage/light/receipt.json ]; then tools/harvey-tsx src/cli/coverage-ratchet.ts update --consumer light --baseline coverage/light/baseline.next.json || rm -f coverage/light/baseline.next.json; fi",
    "gates_verdict coverage-run coverage-receipt coverage-ratchet coverage-seeded-regression coverage-seeded-denominator-deletion",
  ]],
  // GitLab #1676: the full Semgrep corpus rebuild under the pinned engine, weekly.
  ["schedule:semgrep-fixture-drift", [
    "source ci/gitlab/install-mechanical-binaries.sh",
    "pnpm semgrep-fixture-drift",
  ]],
  ["manual:site-smoke", ["pnpm site-smoke"]],
  ["manual:supervised-declines-selftest", ["tools/harvey-tsx src/cli/validate-supervised-declines.ts --selftest"]],
  ["security:semgrep-ast", ["source ci/gitlab/install-mechanical-binaries.sh", "semgrep scan --strict --error --sarif --output semgrep.sarif --config src/scan/rules/semgrep src site tools"]],
  ["dependency:renovate", [
    'test -n "$RENOVATE_TOKEN"',
    'git config --global url."https://oauth2:${RENOVATE_TOKEN}@gitlab.com/".insteadOf "https://gitlab.com/"',
    'git ls-remote https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git HEAD >/dev/null 2>&1 || { echo "RENOVATE_TOKEN cannot read the private ci-infrastructure dependency"; exit 1; }',
    // GitLab #2216: the run's output is kept, the container's memory figures print after it, and a run that reports artifactErrors fails.
    "renovate_log=$(mktemp)",
    "peak_file=$(mktemp)",
    'ci/gitlab/cgroup-memory-readout.sh sample "$peak_file" &',
    "sampler=$!",
    "status=0",
    'set -o pipefail; renovate "$CI_PROJECT_PATH" --platform=gitlab --endpoint="$CI_API_V4_URL" --token="$RENOVATE_TOKEN" --require-config=required --onboarding=false --autodiscover=false --automerge=false --dependency-dashboard=true --allow-scripts=true 2>&1 | tee "$renovate_log" || status=$?',
    'kill "$sampler" || true',
    'ci/gitlab/cgroup-memory-readout.sh report dependency:renovate "$peak_file" "$status"',
    'test "$status" -eq 0 || exit "$status"',
    'if grep -q artifactErrors "$renovate_log"; then echo "dependency:renovate: Renovate reported artifactErrors (see the WARN block above), so a merge request may carry package.json without its lockfile (GitLab #2216); failing the job so the schedule does not read green"; exit 1; fi',
    'ci/gitlab/cgroup-memory-readout.sh oom-kills dependency:renovate',
  ]],
  // GitLab #2375: the blocking manual gate the merge request's full pipeline waits for; it runs nothing else.
  ["ci:ready", ['echo "ci:ready played; light:verify, light:delivery and light:site-build now run on $CI_COMMIT_SHA (GitLab #2375)"']],
  ["macos:arm64-capability-preflight", ["ci/gitlab/macos-arm64-preflight.sh"]],
  // GitLab #2456: the macOS client-code sandbox tests, which hosted Linux skips.
  ["macos:sandbox-tests", [macosInstallLine, "ci/gitlab/run-macos-sandbox-tests.sh"]],
  ["deploy:production", ["ci/gitlab/deploy-production.sh"]],
]);
// Node-image jobs keep package setup privileged but execute their entire body
// in one nonroot shell, including inherited shell state and failure status.
for (const [name, commands] of exactScripts) {
  if (["ci:ready", "dependency:renovate", "macos:arm64-capability-preflight", "macos:sandbox-tests", "deploy:production"].includes(name)) continue;
  exactScripts.set(name, ["ci/gitlab/run-unprivileged.sh bash -euo pipefail <<'HARVEY_CI_SCRIPT'\n" + commands.join("\n") + "\nHARVEY_CI_SCRIPT"]);
}
// heavy:connected installs psql as root first (apt), before its unprivileged body: the product's
// Advisor pass shells out to psql, and without it 12 live rows miss (GitLab #887, job 17558989927).
exactScripts.set("heavy:connected", ["ci/gitlab/install-psql.sh", ...exactScripts.get("heavy:connected")]);

function fail(message) { throw new Error(message); }
// CLIs whose exit 127 means "could not check, not stale". pnpm 11 rewrites a script's exit 127 to 1
// (measured 2026-10-22), so the signal survives only when the job calls the CLI directly.
const signalling127 = ["runtime-feed-staleness", "osv-staleness"];
const freshnessJobs = ["light:runtime-freshness", "schedule:freshness"];
function checkNo127ThroughPnpm(config) {
  for (const job of freshnessJobs) {
    const text = JSON.stringify(config[job]?.script ?? []);
    for (const cli of signalling127) {
      if (new RegExp(`pnpm\\s+(?:run\\s+)?${cli}\\b|pnpm\\s+exec\\s+tsx\\s+src/cli/${cli}\\.ts`).test(text)) fail(`${job} invokes ${cli} through pnpm, which rewrites its exit 127 to 1; call tools/harvey-tsx src/cli/${cli}.ts directly`);
    }
  }
}
const same = (actual, expected) => JSON.stringify(actual) === JSON.stringify(expected);
function validate(config, map, sourceWorkflows) {
  if (map.source.commit !== frozenCommit) fail("migration map is not bound to the frozen source commit");
  const rows = map.workflows;
  const mappedSources = rows.map((row) => row.source).sort();
  if (sourceWorkflows.length !== map.source.workflowCount || rows.length !== map.source.workflowCount) fail(`workflow count mismatch: source=${sourceWorkflows.length}, map=${rows.length}, declared=${map.source.workflowCount}`);
  if (new Set(mappedSources).size !== mappedSources.length || !same(sourceWorkflows, mappedSources)) fail("migration map must contain every source workflow exactly once");
  for (const row of rows) {
    if (!["translated", "partial", "blocked"].includes(row.status)) fail(`invalid status for ${row.source}`);
    if (!row.reason || !row.falsifier) fail(`missing reason or falsifier for ${row.source}`);
    if (row.status === "blocked" && row.replacementJobs.length !== 0) fail(`blocked row has replacement jobs: ${row.source}`);
    if (row.status !== "blocked" && row.replacementJobs.length === 0) fail(`non-blocked row lacks a replacement job: ${row.source}`);
    for (const job of row.replacementJobs) if (!config[job]) fail(`${row.source} names missing GitLab job ${job}`);
  }
  if (!Array.isArray(map.providerControls) || map.providerControls.length !== 2) fail("CodeQL and dependency-update provider controls must both be recorded");
  for (const control of map.providerControls) {
    if (control.status !== "partial" || !control.reason || !control.falsifier || !Array.isArray(control.replacementJobs) || control.replacementJobs.length !== 1) fail(`provider control is not an executable partial: ${control.source}`);
    if (!config[control.replacementJobs[0]]) fail(`provider control names missing job: ${control.source}`);
  }

  checkNo127ThroughPnpm(config);
  // GitLab #1740: scheduled and API pipelines opt out of redundant-pipeline auto-cancel. The api
  // rule precedes the default-branch rule because an API pipeline on main also sets CI_COMMIT_BRANCH.
  const expectedWorkflowRules = [
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "dependencies"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "connected"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "light"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "macos-sandbox"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "schedule"', when: "never" },
    { if: '$CI_PIPELINE_SOURCE == "api"', auto_cancel: { on_new_commit: "none" } },
    { if: '$CI_PIPELINE_SOURCE == "merge_request_event"' },
    { if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH' }, { if: '$CI_PIPELINE_SOURCE == "web"' }, { when: "never" },
  ];
  if (!same(config.workflow?.rules, expectedWorkflowRules)) fail("workflow rules must exactly preserve the ordered migration event boundary");
  return validateEffectivePipeline(config, exactScripts);
}
let configurationControls = 0;
function expectRejected(label, config, map, sourceWorkflows, mutate) {
  configurationControls += 1;
  const candidateConfig = JSON.parse(JSON.stringify(config));
  const candidateMap = JSON.parse(JSON.stringify(map));
  mutate(candidateConfig, candidateMap);
  try { validate(candidateConfig, candidateMap, sourceWorkflows); } catch { return; }
  fail(`validator negative control did not fire: ${label}`);
}
function run(path, args, env = {}) {
  return spawnSync(path, args, { cwd: process.cwd(), env: { ...process.env, ...env }, encoding: "utf8" });
}
function functionalControls() {
  const root = mkdtempSync(join(tmpdir(), "harvey-gitlab-contract-"));
  try {
    const bin = join(root, "bin");
    mkdirSync(bin);
    const fakePnpm = join(bin, "pnpm");
    writeFileSync(fakePnpm, `#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  "exec tsx src/cli/heavy-shard.ts --shard "*" --of 5") printf 'src/fake-heavy.test.ts\\n' ;;
  "osv-staleness"|"runtime-feed-staleness")
    # Real pnpm 11 rewrites a script's exit 127 to 1; model it so a job that calls a 127-signalling CLI through pnpm cannot pass.
    code="\${FAKE_OSV_EXIT:-0}"; [ "$*" = "runtime-feed-staleness" ] && code="\${FAKE_RUNTIME_EXIT:-0}"
    [ "$code" = 127 ] && code=1
    exit "$code" ;;
  "validate:calibration") gate=calibration-gate ;;
  "validate:source-recall") gate=source-recall-gate ;;
  # GitLab #887: the live gate against a closed port scores nothing (exit 2, modelled); against the stack it scores.
  "validate:connected --rest-url http://127.0.0.1:1/rest/v1") [ "\${SUPABASE_LOCAL_DB_URL:-}" = "postgresql://postgres:postgres@127.0.0.1:1/postgres" ] || { printf 'stack-down control without its closed-port SUPABASE_LOCAL_DB_URL\\n' >&2; exit 98; }; touch "$FAKE_STACK_DOWN_MARKER"; exit "\${FAKE_STACK_DOWN_EXIT:-2}" ;;
  "validate:connected "*) printf 'SUPABASE_LOCAL_DB_URL=%s pnpm %s\\n' "\${SUPABASE_LOCAL_DB_URL:-}" "$*" >> "$FAKE_INVOCATION_LOG"; exit "\${FAKE_CONNECTED_EXIT:-0}" ;;
  "exec tsx src/cli/pentest.ts --mode=coverage --repo targets/vuln-seam-app --tested app:root") gate=m2-coverage-gate ;;
  "exec vitest run "*)
    out=""; for arg in "$@"; do case "$arg" in --outputFile.json=*) out="\${arg#--outputFile.json=}" ;; esac; done
    test -n "$out"; printf '{"numPassedTests":%s,"numFailedTests":0}\\n' "\${FAKE_TEST_COUNT:-1}" > "$out"
    exit "\${FAKE_VITEST_EXIT:-0}" ;;
  *) printf 'unexpected fake pnpm invocation: %s\\n' "$*" >&2; exit 97 ;;
esac
if [ -n "\${gate:-}" ] && [ "\${FAKE_SKIP_GATE:-}" != "$gate" ]; then
  printf 'harvey-liveness gate=%s status=measured units=1 scope=functional-control\\n' "$gate" >> "$HARVEY_LIVENESS_RECEIPT"
fi
# A scored gate that measured and FAILED: the receipt is written, the exit is 1 (GitLab #1042).
if [ -n "\${gate:-}" ] && [ "\${FAKE_FAIL_GATE:-}" = "$gate" ]; then exit 1; fi
`);
    chmodSync(fakePnpm, 0o755);
    for (const binary of ["semgrep", "trufflehog", "gitleaks", "osv-scanner"]) {
      const path = join(bin, binary); writeFileSync(path, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(path, 0o755);
    }
    const head = run("git", ["rev-parse", "HEAD"]).stdout.trim();
    const baseEnv = { PATH: `${bin}:${process.env.PATH}`, CI_COMMIT_SHA: head };
    for (const shard of ["1", "2", "3", "4", "5"]) {
      const project = join(root, `heavy-${shard}`); mkdirSync(project);
      const result = run("ci/gitlab/run-heavy-shard.sh", [shard, "5"], { ...baseEnv, CI_PROJECT_DIR: project, FAKE_TEST_COUNT: "2" });
      if (result.status !== 0 || !existsSync(join(project, `.heavy-shard-${shard}.provenance.json`))) fail(`heavy shard ${shard} functional control failed: ${result.stderr}`);
    }
    const zero = join(root, "zero"); mkdirSync(zero);
    if (run("ci/gitlab/run-heavy-shard.sh", ["1", "5"], { ...baseEnv, CI_PROJECT_DIR: zero, FAKE_TEST_COUNT: "0" }).status === 0) fail("heavy runner accepted zero executed tests");
    const planted = join(root, "planted"); mkdirSync(planted);
    if (run("ci/gitlab/run-heavy-shard.sh", ["1", "5"], { ...baseEnv, CI_PROJECT_DIR: planted, FAKE_VITEST_EXIT: "1" }).status === 0) fail("heavy runner swallowed a planted test failure");
    const scored = join(root, "scored"); mkdirSync(scored);
    if (run("ci/gitlab/run-scored-source-gates.sh", [], { ...baseEnv, CI_PROJECT_DIR: scored, FAKE_TEST_COUNT: "3" }).status !== 0) fail("scored-source helper did not reach every liveness consumer");
    const missing = join(root, "missing"); mkdirSync(missing);
    if (run("ci/gitlab/run-scored-source-gates.sh", [], { ...baseEnv, CI_PROJECT_DIR: missing, FAKE_SKIP_GATE: "source-recall-gate" }).status === 0) fail("scored-source helper accepted a missing liveness receipt");
    // GitLab #1042: a red calibration gate must not retire the three gates behind it. The helper
    // exits non-zero AND the receipt carries every sibling's record, so each sibling ran.
    const siblings = join(root, "siblings"); mkdirSync(siblings);
    const siblingRun = run("ci/gitlab/run-scored-source-gates.sh", [], { ...baseEnv, CI_PROJECT_DIR: siblings, FAKE_FAIL_GATE: "calibration-gate" });
    const siblingReceipt = existsSync(join(siblings, ".liveness-scored-source-gates.receipt")) ? readFileSync(join(siblings, ".liveness-scored-source-gates.receipt"), "utf8") : "";
    for (const gate of ["source-recall-gate", "m2-coverage-gate", "shared-source-match"]) {
      if (!siblingReceipt.includes(`gate=${gate} `)) fail(`a failing calibration gate skipped its sibling ${gate}: ${siblingRun.stderr}`);
    }
    if (siblingRun.status === 0 || !/GATES FAILED: calibration-gate/.test(siblingRun.stderr)) fail(`scored-source helper did not fail on a failing calibration gate (status ${siblingRun.status}): ${siblingRun.stderr}`);
    // The sourced helper itself, in both directions: under plain `set -e` the second command never
    // runs after the first fails; through `gate` it runs, and the verdict is still red.
    const gateBody = (lines) => spawnSync("bash", ["-euo", "pipefail", "-c", ["source ci/gitlab/independent-gates.sh", ...lines].join("\n")], { cwd: process.cwd(), encoding: "utf8" });
    const reached = join(root, "second-gate-reached");
    const masked = spawnSync("bash", ["-euo", "pipefail", "-c", `false\ntouch '${reached}'`], { cwd: process.cwd(), encoding: "utf8" });
    if (masked.status === 0 || existsSync(reached)) fail("bash -e control: the second command ran after the first failed, so the masking shape this helper removes is not real here");
    const independent = gateBody([`gate first false`, `gate second touch '${reached}'`, "gates_verdict first second"]);
    if (independent.status === 0 || !existsSync(reached) || !/GATES FAILED: first/.test(independent.stderr)) fail(`independent-gates.sh did not run the second gate after the first failed, or passed (status ${independent.status}): ${independent.stderr}`);
    if (gateBody(["gate first true", "gate second true", "gates_verdict first second"]).status !== 0) fail("independent-gates.sh failed a job whose gates all passed");
    if (gateBody(["gate first true", "gates_verdict first second"]).status === 0) fail("independent-gates.sh accepted a claimed gate that never ran");
    if (gateBody(["gate first true", "gate second true", "gates_verdict first"]).status === 0) fail("independent-gates.sh accepted a gate that ran unclaimed");
    // GitLab #887: the connected helper's shape with a modelled CLI and stack. The stand-up must
    // exclude edge-runtime (the fixture declares handlers it does not carry), the gate must dial the
    // published host, a red score must still run the stack-down control, and that control must
    // demand exit 2 exactly.
    const invocationLog = join(root, "connected-invocations");
    const fakeSupabase = join(bin, "supabase");
    writeFileSync(fakeSupabase, `#!/usr/bin/env bash\nprintf 'supabase %s\\n' "$*" >> "$FAKE_INVOCATION_LOG"\n`); chmodSync(fakeSupabase, 0o755);
    const fakeDocker = join(bin, "docker"); writeFileSync(fakeDocker, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(fakeDocker, 0o755);
    // psql is the product's Advisor pass (runSplinter shells out to it). The helper must refuse to
    // run without it: the third hosted run (job 17558989927) had no psql, the scan disclosed
    // SB-SPLINTER-FAIL-00 and 12 advisor-backed rows missed, which reads as a red score, not setup.
    const fakePsql = join(bin, "psql"); writeFileSync(fakePsql, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(fakePsql, 0o755);
    const binWithoutPsql = join(root, "bin-without-psql"); mkdirSync(binWithoutPsql);
    for (const binary of ["pnpm", "docker", "supabase"]) writeFileSync(join(binWithoutPsql, binary), readFileSync(join(bin, binary), "utf8"), { mode: 0o755 });
    const connected = (env) => {
      const marker = join(root, `stack-down-${Object.entries(env).map(([k, v]) => (k === "PATH" ? k : `${k}-${v}`)).join("-") || "default"}`);
      const result = run("ci/gitlab/run-connected-gate.sh", [], { ...baseEnv, HARVEY_CONNECTED_DB_HOST: "docker", FAKE_INVOCATION_LOG: invocationLog, FAKE_STACK_DOWN_MARKER: marker, ...env });
      return { ...result, controlRan: existsSync(marker) };
    };
    const green = connected({});
    if (green.status !== 0 || !green.controlRan) fail(`connected helper did not pass with a scoring stack and a firing control: ${green.stderr}`);
    // Only the fakes and the system directories: a developer host may hold a real psql further down PATH.
    const noPsql = connected({ PATH: `${binWithoutPsql}:/usr/bin:/bin` });
    if (noPsql.status === 0 || !/psql is not on PATH/.test(noPsql.stderr) || noPsql.controlRan) fail(`connected helper ran without psql instead of dying at setup: ${noPsql.stderr}`);
    const invocations = readFileSync(invocationLog, "utf8");
    if (!/^supabase start --workdir targets\/calibration -x (?:[\w-]+,)*edge-runtime(?:,[\w-]+)*$/m.test(invocations)) fail(`connected helper did not stand the fixture up without edge-runtime: ${invocations}`);
    if (!/^SUPABASE_LOCAL_DB_URL=postgresql:\/\/postgres:postgres@docker:54322\/postgres pnpm validate:connected --rest-url http:\/\/docker:54321\/rest\/v1$/m.test(invocations) || /--db/.test(invocations)) fail(`connected helper did not dial the published host through SUPABASE_LOCAL_DB_URL, or passed --db, which puts the connection string in argv (GitLab #2272): ${invocations}`);
    const redScore = connected({ FAKE_CONNECTED_EXIT: "1" });
    if (redScore.status === 0 || !redScore.controlRan || !/GATES FAILED: connected-gate/.test(redScore.stderr)) fail(`a red live score skipped the stack-down control or passed: ${redScore.stderr}`);
    if (connected({ FAKE_STACK_DOWN_EXIT: "0" }).status === 0) fail("connected helper accepted a stack-down control that passed");
    if (connected({ FAKE_STACK_DOWN_EXIT: "1" }).status === 0) fail("connected helper accepted a stack-down control that crashed (exit 1) in place of UNVERIFIABLE (exit 2)");
    // heavy:connected sources install-docker-cli.sh and then install-supabase-cli.sh into ONE shell,
    // so a `readonly` name both files declare ends the body at the second declaration (job
    // 17557747229 died at `bin_dir: readonly variable`). Source them together with the downloads
    // modelled: curl writes an archive, sha256sum accepts it, and tar extracts ONLY the members it is
    // asked for from the real archives' member lists (docker/docker; supabase and supabase-go, the
    // 2.102.0 Linux tarballs' two members), as version-printing stand-ins. The `supabase` stand-in
    // is a shim like the real one: it dies without `supabase-go` beside it (job 17558368754, where
    // the installer extracted the shim alone). Two planted copies: one re-declares the Docker
    // installer's readonly name, one extracts the shim alone.
    const toolBin = join(root, "tool-bin"); mkdirSync(toolBin);
    const fakeCurl = join(bin, "curl"); writeFileSync(fakeCurl, `#!/usr/bin/env bash\nout=""; while [ "$#" -gt 0 ]; do case "$1" in --output) out="$2"; shift ;; esac; shift; done\ntest -n "$out"; printf 'archive\\n' > "$out"\n`); chmodSync(fakeCurl, 0o755);
    const fakeSha = join(bin, "sha256sum"); writeFileSync(fakeSha, "#!/usr/bin/env bash\ncat >/dev/null; exit 0\n"); chmodSync(fakeSha, 0o755);
    const fakeTar = join(bin, "tar"); writeFileSync(fakeTar, `#!/usr/bin/env bash
dir=""; members=()
while [ "$#" -gt 0 ]; do case "$1" in -xzf) shift ;; -C) dir="$2"; shift ;; -*) ;; *) members+=("$1") ;; esac; shift; done
test -n "$dir"
for member in "\${members[@]}"; do
  case "$member" in
    docker/docker) printf '#!/usr/bin/env bash\\ncase "$1" in version) printf "28.5.1\\\\n" ;; *) exit 0 ;; esac\\n' > "$dir/docker"; chmod +x "$dir/docker" ;;
    supabase) printf '#!/usr/bin/env bash\\ntest -x "$(dirname "$0")/supabase-go" || { printf "Could not find the supabase-go binary\\\\n" >&2; exit 1; }\\nprintf "2.102.0\\\\n"\\n' > "$dir/supabase"; chmod +x "$dir/supabase" ;;
    supabase-go) printf '#!/usr/bin/env bash\\nprintf "2.102.0\\\\n"\\n' > "$dir/supabase-go"; chmod +x "$dir/supabase-go" ;;
    *) printf 'tar: %s: Not found in archive\\n' "$member" >&2; exit 1 ;;
  esac
done
`); chmodSync(fakeTar, 0o755);
    const installerEnv = { ...baseEnv, HARVEY_TOOL_BIN: toolBin, DOCKER_HOST: "tcp://docker:2375" };
    const sourced = (supabaseInstaller) => {
      rmSync(toolBin, { recursive: true, force: true }); mkdirSync(toolBin);
      return spawnSync("bash", ["-euo", "pipefail", "-c", `source ci/gitlab/install-docker-cli.sh; source '${supabaseInstaller}'`], { cwd: process.cwd(), env: { ...process.env, ...installerEnv }, encoding: "utf8" });
    };
    const together = sourced("ci/gitlab/install-supabase-cli.sh");
    if (together.status !== 0 || !/Supabase CLI 2\.102\.0 installed/.test(together.stdout)) fail(`install-docker-cli.sh and install-supabase-cli.sh do not source into one shell: ${together.stderr}`);
    if (!existsSync(join(toolBin, "supabase-go"))) fail("install-supabase-cli.sh did not leave supabase-go next to the shim");
    const supabaseInstaller = readFileSync("ci/gitlab/install-supabase-cli.sh", "utf8");
    const collidingInstaller = join(root, "install-supabase-cli-colliding.sh");
    writeFileSync(collidingInstaller, supabaseInstaller.replaceAll("supabase_bin_dir", "bin_dir"));
    const colliding = sourced(collidingInstaller);
    if (colliding.status === 0 || !/bin_dir: readonly variable/.test(colliding.stderr)) fail(`the installer control did not catch a re-declared readonly name: ${colliding.stderr}`);
    const shimOnlyInstaller = join(root, "install-supabase-cli-shim-only.sh");
    const shimOnlySource = supabaseInstaller.replace(/^tar -xzf "\$archive" -C "\$supabase_bin_dir" supabase supabase-go$/m, 'tar -xzf "$archive" -C "$supabase_bin_dir" supabase').replace(/^for member in supabase supabase-go; do$/m, "for member in supabase; do");
    if (shimOnlySource === supabaseInstaller) fail("the shim-only planted installer is identical to the shipped one; the control cannot be exercised");
    writeFileSync(shimOnlyInstaller, shimOnlySource);
    const shimOnly = sourced(shimOnlyInstaller);
    if (shimOnly.status === 0 || !/supabase-go/.test(shimOnly.stderr)) fail(`the installer control did not catch a tarball extraction that leaves out supabase-go: ${shimOnly.stderr}`);
    // GitLab #1809: every pinned release asset comes through fetch_asset (ci/gitlab/fetch-release-asset.sh), which
    // retries a failed download a bounded number of times, takes a cached file only when its SHA-256 matches the
    // pin, and fails at once on a complete download that is the wrong file. Executed here against a stand-in curl
    // that answers 504 for its first N calls. Two planted copies prove the checks can fail: one that never retries,
    // one that trusts a cached file without its checksum.
    const fetchHelper = readFileSync("ci/gitlab/fetch-release-asset.sh", "utf8");
    const installerText = readFileSync("ci/gitlab/install-mechanical-binaries.sh", "utf8");
    const fetchBody = "pinned release asset bytes\n";
    const fetchSha = createHash("sha256").update(fetchBody).digest("hex");
    const fetchBin = join(root, "fetch-bin"); mkdirSync(fetchBin);
    const fetchCalls = join(root, "fetch-curl-calls");
    writeFileSync(join(fetchBin, "curl"), `#!/usr/bin/env bash
out=""; while [ "$#" -gt 0 ]; do case "$1" in --output) out="$2"; shift ;; esac; shift; done
n=$(( $(cat '${fetchCalls}' 2>/dev/null || echo 0) + 1 )); echo "$n" > '${fetchCalls}'
if [ "$n" -le "\${FAKE_CURL_FAILS:-0}" ]; then printf 'half' > "$out"; echo "curl: (22) The requested URL returned error: 504" >&2; exit 22; fi
printf '%s' "\${FAKE_CURL_BODY}" > "$out"
`); chmodSync(join(fetchBin, "curl"), 0o755);
    const fetchAsset = (helperText, { fails = 0, body = fetchBody, cached, attempts = 3 }) => {
      const dir = mkdtempSync(join(root, "fetch-case-")); const helper = join(dir, "helper.sh"); const asset = join(dir, "asset.tar.gz");
      writeFileSync(helper, helperText); rmSync(fetchCalls, { force: true });
      if (cached !== undefined) writeFileSync(asset, cached);
      const result = spawnSync("bash", ["-euo", "pipefail", "-c", `source '${helper}'; fetch_asset https://example.invalid/asset.tar.gz '${asset}' ${fetchSha}`], {
        encoding: "utf8",
        env: { ...process.env, PATH: `${fetchBin}:${process.env.PATH}`, HARVEY_DOWNLOAD_RETRY_DELAY: "0", HARVEY_DOWNLOAD_ATTEMPTS: String(attempts), FAKE_CURL_FAILS: String(fails), FAKE_CURL_BODY: body },
      });
      return { status: result.status, stderr: result.stderr, calls: existsSync(fetchCalls) ? Number(readFileSync(fetchCalls, "utf8")) : 0, content: existsSync(asset) ? readFileSync(asset, "utf8") : null };
    };
    const retried = fetchAsset(fetchHelper, { fails: 2 });
    if (retried.status !== 0 || retried.calls !== 3 || retried.content !== fetchBody) fail(`fetch_asset did not recover from two 504s (status ${retried.status}, ${retried.calls} calls): ${retried.stderr}`);
    const exhausted = fetchAsset(fetchHelper, { fails: 99 });
    if (exhausted.status === 0 || exhausted.calls !== 3 || exhausted.content !== null || !/Download of asset\.tar\.gz failed after 3 attempt/.test(exhausted.stderr)) fail(`fetch_asset did not fail loud after its bounded attempts (status ${exhausted.status}, ${exhausted.calls} calls): ${exhausted.stderr}`);
    const wrongFile = fetchAsset(fetchHelper, { body: "a different file" });
    if (wrongFile.status === 0 || wrongFile.calls !== 1 || !/Checksum mismatch/.test(wrongFile.stderr)) fail(`fetch_asset accepted or retried a complete download with the wrong checksum (status ${wrongFile.status}, ${wrongFile.calls} calls)`);
    const cacheHit = fetchAsset(fetchHelper, { fails: 99, cached: fetchBody });
    if (cacheHit.status !== 0 || cacheHit.calls !== 0) fail(`fetch_asset did not use a cached asset whose checksum matches (status ${cacheHit.status}, ${cacheHit.calls} calls)`);
    for (const damaged of ["pinned release", "", "tampered bytes\n"]) {
      const healed = fetchAsset(fetchHelper, { cached: damaged });
      if (healed.status !== 0 || healed.calls !== 1 || healed.content !== fetchBody) fail(`fetch_asset used or choked on a damaged cache entry ${JSON.stringify(damaged)} (status ${healed.status}, ${healed.calls} calls): ${healed.stderr}`);
    }
    const neverRetries = fetchHelper.replace("attempt >= fetch_attempts || SECONDS >= fetch_deadline", "true");
    if (neverRetries === fetchHelper || fetchAsset(neverRetries, { fails: 2 }).status === 0) fail("the planted never-retrying fetch_asset passed the 504-twice case; the retry control cannot fail");
    const trustsCache = fetchHelper.replace('if fetch_sha256_matches "$file" "$sha256"; then\n      printf \'Using the cached', 'if true; then\n      printf \'Using the cached');
    if (trustsCache === fetchHelper || fetchAsset(trustsCache, { cached: "truncated" }).content !== "truncated") fail("the planted cache-trusting fetch_asset did not keep the damaged entry; the checksum-on-cache control cannot fail");
    if (!/^source "\$\{BASH_SOURCE\[0\]%\/\*\}\/fetch-release-asset\.sh"$/m.test(installerText) || /^[^#\n]*\bcurl\b/m.test(installerText)) fail("install-mechanical-binaries.sh must take its downloads through fetch_asset and call curl nowhere itself");
    // #1503: the scheduled freshness body runs every check, keeps both logs, and fails if any fails.
    const freshness = /<<'HARVEY_CI_SCRIPT'\n([\s\S]*?)\nHARVEY_CI_SCRIPT/.exec(exactScripts.get("schedule:freshness")[0])[1];
    const freshnessProject = (name) => {
      const project = join(root, name); mkdirSync(join(project, "tools"), { recursive: true });
      const launcher = join(project, "tools/harvey-tsx");
      // The direct launcher passes the CLI's own exit status through, as the real one execs tsx.
      writeFileSync(launcher, `#!/usr/bin/env bash
case "$1" in
  src/cli/osv-staleness.ts) exit "\${FAKE_OSV_EXIT:-0}" ;;
  src/cli/runtime-feed-staleness.ts) exit "\${FAKE_RUNTIME_EXIT:-0}" ;;
  *) printf 'unexpected fake launcher invocation: %s\\n' "$*" >&2; exit 97 ;;
esac
`); chmodSync(launcher, 0o755);
      return project;
    };
    const runFreshness = (body, project, osv, runtime) => spawnSync("bash", ["-euo", "pipefail", "-c", body], { cwd: project, env: { ...process.env, ...baseEnv, FAKE_OSV_EXIT: osv, FAKE_RUNTIME_EXIT: runtime }, encoding: "utf8" });
    for (const [osv, runtime, expected] of [["0", "0", 0], ["1", "0", 1], ["0", "127", 127], ["127", "0", 127], ["1", "127", 1], ["127", "1", 1]]) {
      const project = freshnessProject(`freshness-${osv}-${runtime}`);
      const result = runFreshness(freshness, project, osv, runtime);
      if (result.status !== expected || !existsSync(join(project, "osv-staleness.log")) || !existsSync(join(project, "runtime-feed-staleness.log"))) fail(`freshness job body exited ${result.status} (expected ${expected}) for osv=${osv} runtime=${runtime}, or dropped a log`);
    }
    // Seam control: the same body routed through pnpm must lose the 127 (real pnpm 11 rewrites it to 1), proving the fake models it.
    const viaPnpm = freshness.replaceAll("tools/harvey-tsx src/cli/", "pnpm ").replaceAll(".ts 2>&1", " 2>&1");
    const rewritten = runFreshness(viaPnpm, freshnessProject("freshness-via-pnpm"), "0", "127");
    if (rewritten.status !== 1) fail(`fake pnpm does not model pnpm's exit 127 -> 1 rewrite (status ${rewritten.status}); the freshness 127 seam is unguarded`);
    const marker = join(root, "provider-reached");
    const deployEnv = { CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", CI_COMMIT_REF_PROTECTED: "true", CI_COMMIT_SHA: "0".repeat(40), HARVEY_DEPLOY_COMMAND: `printf reached > '${marker}'` };
    if (run("ci/gitlab/deploy-production.sh", [], deployEnv).status === 0 || existsSync(marker)) fail("deployment reached the provider command with a mismatched checkout SHA");
  } finally { rmSync(root, { recursive: true, force: true }); }
}

const args = process.argv.slice(2);
if (args.length && (args.length !== 2 || args[0] !== "--config" || !args[1])) fail("usage: validate-migration.mjs [--config <path>]");
const document = parseDocument(readFileSync(args[1] ?? ".gitlab-ci.yml", "utf8"), { prettyErrors: true, uniqueKeys: true });
if (document.errors.length) fail(document.errors.map((error) => error.message).join("\n"));
const config = document.toJS();
const map = JSON.parse(readFileSync("ci/gitlab/migration-map.json", "utf8"));
// The GitHub workflow tree this map ports from was removed after the migration (#1480), so the
// source population is the inventory frozen at `frozenCommit`, not a directory read. Recorded as
// provenance strings: `git ls-tree --name-only <frozenCommit> .github/workflows/` reproduces it.
const sourceWorkflows = [
  "acceptance-close", "acceptance", "alert-paths", "ci", "conservation", "corpus-drift", "corpus-m8",
  "disclosure-venue", "dry-run-drift", "free-recall", "genai-census", "issue-1799-hosted-preflight",
  "osv-staleness", "owasp-ack-watch", "reasons-drift", "secbench", "semantic-freshness", "site-ci",
  "site-smoke", "supervised-declines",
].map((name) => `.github/workflows/${name}.yml`).sort();
const scenarios = validate(config, map, sourceWorkflows);
expectRejected("comment-only command", config, map, sourceWorkflows, (c) => { c["light:verify"].script = ["# pnpm verify"]; });
expectRejected("echoed command", config, map, sourceWorkflows, (c) => { c["light:verify"].script = ["true", "echo pnpm verify"]; });
expectRejected("failure swallowed", config, map, sourceWorkflows, (c) => { c["light:verify"].script = ["pnpm verify || true"]; });
expectRejected("automatic rules shadowed", config, map, sourceWorkflows, (c) => { c[".automatic"].rules.unshift({ when: "never" }); });
expectRejected("deploy rule tautology", config, map, sourceWorkflows, (c) => { c["deploy:production"].rules[0].if = `$CI_COMMIT_BRANCH == $CI_COMMIT_BRANCH || (${c["deploy:production"].rules[0].if})`; });
expectRejected("deploy moved before acceptance", config, map, sourceWorkflows, (c) => { c["deploy:production"].stage = "validate"; });
expectRejected("required job disabled", config, map, sourceWorkflows, (c) => { c["light:verify"].rules = [{ if: '$CI_PIPELINE_SOURCE == "merge_request_event"', when: "never" }]; });
// GitLab #1105: the light suite reads .gitlab-ci.yml and ci/gitlab/** (14 test files, MEASURED
// 2026-10-27), so a path filter on it would let a CI-only diff merge with those tests never run.
expectRejected("light suite path-filtered to a source domain", config, map, sourceWorkflows, (c) => { c["light:verify"].rules = [{ if: '$CI_PIPELINE_SOURCE == "schedule"', when: "never" }, { if: '$CI_PIPELINE_SOURCE == "merge_request_event"', changes: ["src/**/*"] }, { if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" }]; });
expectRejected("required job allowed to fail", config, map, sourceWorkflows, (c) => { c["light:verify"].allow_failure = true; });
expectRejected("controlled job allowed to fail", config, map, sourceWorkflows, (c) => { c["heavy:cli"].allow_failure = true; });
expectRejected("heavy job stops executing tests", config, map, sourceWorkflows, (c) => { c["heavy:cli"].script[1] = 'pnpm exec tsx src/cli/heavy-shard.ts --shard "$SHARD" --of 5'; });
expectRejected("source-match consumer removed", config, map, sourceWorkflows, (c) => { c["heavy:calibration-and-recall"].script.pop(); });
expectRejected("deploy bypasses acceptance", config, map, sourceWorkflows, (c) => { c["deploy:production"].needs = []; });
expectRejected("any schedule admitted", config, map, sourceWorkflows, (c) => { c.workflow.rules[0].if = '$CI_PIPELINE_SOURCE == "schedule"'; });
// GitLab #1740: a scheduled or API pipeline waiting for the runner must survive the next push to main.
expectRejected("schedule auto-cancel exemption removed", config, map, sourceWorkflows, (c) => { delete c.workflow.rules[3].auto_cancel; });
expectRejected("api auto-cancel exemption removed", config, map, sourceWorkflows, (c) => { delete c.workflow.rules[7].auto_cancel; });
expectRejected("scheduled pipeline runs the required gates", config, map, sourceWorkflows, (c) => { c[".automatic"].rules.shift(); });
expectRejected("scheduled Renovate leaves the protected default branch", config, map, sourceWorkflows, (c) => { c["dependency:renovate"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "dependencies"'; });
expectRejected("provider control disappears", config, map, sourceWorkflows, (_c, m) => { m.providerControls.pop(); });
// #1503: the daily freshness schedule and the merge-request-only runtime table gate.
expectRejected("freshness job runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("freshness job stops at its first failing check", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replaceAll(" || osv=$?", "").replaceAll(" || runtime=$?", "")]; });
expectRejected("freshness job lets the last failing status win over a stale verdict", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace(/if \[ "\$osv" -eq 1 \].*\n/, 'status=$runtime; [ "$status" -ne 0 ] || status=$osv\n')]; });
expectRejected("runtime table gate calls its 127-signalling CLI through pnpm", config, map, sourceWorkflows, (c) => { c["light:runtime-freshness"].script = [c["light:runtime-freshness"].script[0].replace("tools/harvey-tsx src/cli/runtime-feed-staleness.ts", "pnpm runtime-feed-staleness")]; });
expectRejected("freshness job calls osv-staleness through pnpm", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace("tools/harvey-tsx src/cli/osv-staleness.ts", "pnpm osv-staleness")]; });
expectRejected("runtime table gate blocks every merge request", config, map, sourceWorkflows, (c) => { delete c["light:runtime-freshness"].rules[0].changes; });
expectRejected("scheduled Renovate runs on the freshness schedule", config, map, sourceWorkflows, (c) => { c["dependency:renovate"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true" && $CI_PIPELINE_SOURCE == "schedule"'; });
// GitLab #1036: the live-OSV measurement rides the freshness schedule on main only, never a merge request, and must observe live.
expectRejected("dry-run advisory observation runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["schedule:dry-run-advisory"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("dry-run advisory observation leaves the default branch", config, map, sourceWorkflows, (c) => { c["schedule:dry-run-advisory"].rules[0].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'; });
expectRejected("dry-run advisory observation blocks merge requests", config, map, sourceWorkflows, (c) => { c["schedule:dry-run-advisory"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
expectRejected("dry-run advisory observation stops observing live OSV", config, map, sourceWorkflows, (c) => { c["schedule:dry-run-advisory"].script = [c["schedule:dry-run-advisory"].script[0].replace(/ --observe-live-osv "[^"]+"/, "")]; });
expectRejected("dry-run advisory observation drops its receipt artifact", config, map, sourceWorkflows, (c) => { c["schedule:dry-run-advisory"].artifacts.paths = []; });
// The `light` kind (#1613) runs light:verify only; the OSV observation must not ride it.
expectRejected("dry-run advisory observation rides the light schedule", config, map, sourceWorkflows, (c) => { c["schedule:dry-run-advisory"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "light"'; });
// #1323: the heavy schedule runs heavy:cli on main only, and only from its own schedule kind.
expectRejected("heavy schedule runs heavy:cli off the default branch", config, map, sourceWorkflows, (c) => { c["heavy:cli"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"'; });
expectRejected("heavy:cli runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["heavy:cli"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("heavy schedule never reaches heavy:cli", config, map, sourceWorkflows, (c) => { c["heavy:cli"].rules.pop(); });
// GitLab #887: the live-tier corpus gate has its own schedule kind, admitted by the workflow, on main only.
expectRejected("connected schedule kind dropped from the workflow", config, map, sourceWorkflows, (c) => { c.workflow.rules.splice(3, 1); });
expectRejected("connected job runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["heavy:connected"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("connected schedule leaves the default branch", config, map, sourceWorkflows, (c) => { c["heavy:connected"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "connected"'; });
// GitLab #1613: the weekly full light suite has its own schedule kind, and light:verify must keep running on it.
expectRejected("light schedule kind dropped from the workflow", config, map, sourceWorkflows, (c) => { c.workflow.rules.splice(4, 1); });
// GitLab #2456: the macOS sandbox job runs only from its own schedule kind on main, never in a merge request, and skips nothing.
expectRejected("macos-sandbox schedule kind dropped from the workflow", config, map, sourceWorkflows, (c) => { c.workflow.rules.splice(5, 1); });
expectRejected("macos sandbox tests run from any schedule kind", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("macos sandbox tests run on merge requests", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
expectRejected("macos sandbox tests stop running the checker", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].script = [macosInstallLine, "true"]; });
expectRejected("macos sandbox install loses its process-local credential helper", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].script[0] = c["macos:sandbox-tests"].script[0].replace(/ GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=\S+ GIT_CONFIG_VALUE_0='[^']*'/, ""); });
expectRejected("macos sandbox install writes the global git configuration", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].script.unshift("git config --global url.x.insteadOf y"); });
expectRejected("macos sandbox install runs from the inherited environment", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].script[0] = c["macos:sandbox-tests"].script[0].replace("env -i ", "env "); });
expectRejected("macos sandbox install shares its git configuration with the test phase", config, map, sourceWorkflows, (c) => { c["macos:sandbox-tests"].script.unshift("export GIT_CONFIG_GLOBAL=/dev/null"); });
expectRejected("light:verify stops running on the light schedule", config, map, sourceWorkflows, (c) => { c["light:verify"].rules.shift(); });
expectRejected("light:verify runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["light:verify"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("light schedule leaves the default branch", config, map, sourceWorkflows, (c) => { c["light:verify"].rules[0].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "light"'; });
expectRejected("connected schedule never reaches heavy:connected", config, map, sourceWorkflows, (c) => { c["heavy:connected"].rules.pop(); });
expectRejected("connected job runs on merge requests", config, map, sourceWorkflows, (c) => { c["heavy:connected"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
expectRejected("connected job skips the psql install", config, map, sourceWorkflows, (c) => { c["heavy:connected"].script.shift(); });
// GitLab #1041: the render-seam check rides the heavy schedule on main only, from that kind only.
expectRejected("render-fidelity runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["heavy:render-fidelity"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("render-fidelity schedule leaves the default branch", config, map, sourceWorkflows, (c) => { c["heavy:render-fidelity"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"'; });
expectRejected("heavy schedule never reaches render-fidelity", config, map, sourceWorkflows, (c) => { c["heavy:render-fidelity"].rules.pop(); });
expectRejected("render-fidelity blocks merge requests", config, map, sourceWorkflows, (c) => { c["heavy:render-fidelity"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
// GitLab #1121: the coverage ratchet rides the light schedule on main only, never a merge request, and keeps its artifacts.
expectRejected("coverage ratchet runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["schedule:coverage-light"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("coverage ratchet blocks merge requests", config, map, sourceWorkflows, (c) => { c["schedule:coverage-light"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
expectRejected("coverage ratchet drops its browsable report", config, map, sourceWorkflows, (c) => { c["schedule:coverage-light"].artifacts.paths = ["coverage/light/receipt.json"]; });
// GitLab #1867: the real-framework journey cases ride the nightly heavy schedule on main only, never a merge request, and run the lane.
expectRejected("journey-runners runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["heavy:journey-runners"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("journey-runners blocks merge requests", config, map, sourceWorkflows, (c) => { c["heavy:journey-runners"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
expectRejected("journey-runners stops running the lane", config, map, sourceWorkflows, (c) => { c["heavy:journey-runners"].script = [c["heavy:journey-runners"].script[0].replace(" pnpm test:journey-runners", " pnpm test:journey-browser")]; });
expectRejected("journey-runners loses its browser libraries", config, map, sourceWorkflows, (c) => { c["heavy:journey-runners"].before_script.pop(); });
// GitLab #1676: the Semgrep corpus drift rebuild rides the light schedule on main only, never a merge request, and runs the drift check.
expectRejected("semgrep fixture drift runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["schedule:semgrep-fixture-drift"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("semgrep fixture drift blocks merge requests", config, map, sourceWorkflows, (c) => { c["schedule:semgrep-fixture-drift"].rules.push({ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }); });
expectRejected("semgrep fixture drift stops running the drift check", config, map, sourceWorkflows, (c) => { c["schedule:semgrep-fixture-drift"].script = [c["schedule:semgrep-fixture-drift"].script[0].replace(/^pnpm semgrep-fixture-drift\n/m, "")]; });
// GitLab #2375: a merge request's full pipeline waits for the blocking manual ci:ready, so cheap jobs alone never read `success`.
for (const job of ["light:verify", "light:delivery", "light:site-build"]) {
  expectRejected(`${job} starts on every merge-request push again`, config, map, sourceWorkflows, (c) => { c[job].needs = []; });
}
expectRejected("ready gate allowed to fail, so a pipeline of cheap jobs reads success", config, map, sourceWorkflows, (c) => { c["ci:ready"].rules[0].allow_failure = true; });
expectRejected("ready gate runs by itself on push", config, map, sourceWorkflows, (c) => { delete c["ci:ready"].rules[0].when; });
expectRejected("ready gate removed", config, map, sourceWorkflows, (c) => { delete c["ci:ready"]; });
expectRejected("ready gate reaches main", config, map, sourceWorkflows, (c) => { c["ci:ready"].rules.push({ if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", when: "manual", allow_failure: false }); });
// GitLab #2595: the push-time gates run on every merge-request push and nowhere else, before ci:ready, and keep their runner and script.
expectRejected("push-time gates wait for ci:ready", config, map, sourceWorkflows, (c) => { c["light:push-gates"].needs = [{ job: "ci:ready", optional: true }]; });
expectRejected("push-time gates stop running on a merge request", config, map, sourceWorkflows, (c) => { c["light:push-gates"].rules = []; });
expectRejected("push-time gates also run on main", config, map, sourceWorkflows, (c) => { c["light:push-gates"].rules.push({ if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" }); });
expectRejected("push-time gates are allowed to fail", config, map, sourceWorkflows, (c) => { c["light:push-gates"].allow_failure = true; });
expectRejected("push-time gates stop running their script", config, map, sourceWorkflows, (c) => { c["light:push-gates"].script = [c["light:push-gates"].script[0].replace("ci/gitlab/run-push-time-gates.sh", "true")]; });
expectRejected("push digest waits for ci:ready", config, map, sourceWorkflows, (c) => { c["light:push-digest"].needs = [{ job: "ci:ready", optional: true }]; });
expectRejected("push digest also runs on main", config, map, sourceWorkflows, (c) => { c["light:push-digest"].rules.push({ if: "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" }); });
expectRejected("push digest moves to the 1200m runner it does not fit", config, map, sourceWorkflows, (c) => { c["light:push-digest"].tags = ["owned-light"]; });
expectRejected("push digest stops running its script", config, map, sourceWorkflows, (c) => { c["light:push-digest"].script = [c["light:push-digest"].script[0].replace("ci/gitlab/effectiveness-digest-gate.sh", "true")]; });
expectRejected("light:verify loses its resource group", config, map, sourceWorkflows, (c) => { delete c["light:verify"].resource_group; });
// GitLab #1042: every job with independent gates keeps the `gate <id>` wrapper on each of them and
// the verdict that claims them; stripping the wrappers restores the first-failure masking shape.
for (const job of ["ci:migration-contract", "light:delivery", "policy:disclosure-and-conditional-scans", "heavy:conservation", "manual:semantic-freshness", "heavy:render-fidelity", "schedule:coverage-light"]) {
  expectRejected(`${job} stops at its first failing gate`, config, map, sourceWorkflows, (c) => { c[job].script = [c[job].script[0].replace(/^gate [a-z0-9-]+ /gm, "").replace(/^gates_verdict .*\n/m, "").replace(/^source ci\/gitlab\/independent-gates\.sh\n/m, "")]; });
}
// GitLab #2456: the script is checked as text, in the green direction and with each guarantee removed.
const macosScript = readFileSync("ci/gitlab/run-macos-sandbox-tests.sh", "utf8");
checkMacosSandboxScript(macosScript);
// Each control names the message its rule produces and fails when the script is refused for any other reason, so a control
// caught early by a different rule shows up (GitLab #2505, 456-R2-1: three rules had no control that reached them).
const sub = (from, to) => (t) => t.replace(from, () => to);
const macosTaskpolicyDefinition = '/usr/sbin/taskpolicy() ( shift 7; "$@" )';
const afterQualityScan = (tail) => sub('--outputFile.json="$out/quality-scan.json"\n', `--outputFile.json="$out/quality-scan.json"${tail}\n`);
const scriptMutations = [
  // The first rows through "a bare node_modules bin step" are main's own controls (20038381c): main's checker is the first part
  // of checkMacosSandboxScript, so each of them is refused by the same rule as on main.
  ["a node call without the allowlisted environment", sub('sandbox_kind=$(clean ./node_modules', 'sandbox_kind=$(./node_modules'), "a Node step outside clean()"],
  ["background priority dropped", sub("/usr/sbin/taskpolicy -b /usr/bin/env -i", "/usr/bin/env -i"), "clean() must run its command at background priority"],
  ["environment no longer an allowlist", sub("/usr/bin/env -i PATH", "/usr/bin/env PATH"), "clean() must run its command at background priority"],
  ["global git configuration written", (t) => `${t}\ngit config --global url.x.insteadOf y\n`, "writes git configuration"],
  ["files no longer discovered", sub('grep -rlE "$discover" src', 'grep -rlE "$discover" nowhere'), "no longer discovers its files from the source"],
  ["per-file check removed", sub("check_file()", "other_check()"), "no longer checks each file on its own"],
  ["discovery pattern blanked", (t) => t.replace(/^discover='.*'$/m, "discover=''"), "the discovery pattern is blank"],
  ["required-file check removed", sub("for required in src/client-sandbox.test.ts src/scan/knip-sandbox.test.ts; do", "for required in src/client-sandbox.test.ts; do"), "no longer requires the two files that define the class"],
  ["grep error let through", sub('test "$grep_status" -le 1', 'test "$grep_status" -le 2'), "lets a grep error through"],
  ["empty discovery allowed", sub('test -n "$found"', 'test -n "$found$named"'), "no longer fails on an empty discovery"],
  ["light loop removed", sub('for path in $light_files; do check_file "$out/light.json" "$path"; done', "true"), "no longer runs for path in $light_files"],
  ["heavy loop removed", sub('for path in $heavy_files; do check_file "$out/heavy.json" "$path"; done', "true"), "no longer runs for path in $heavy_files"],
  ["a bare vitest step", sub("clean pnpm exec vitest run $light_files", "pnpm exec vitest run $light_files"), "a Node step outside clean()"],
  ["first run's exit status ignored", sub('--outputFile.json="$out/light.json"\n', '--outputFile.json="$out/light.json" || true\n'), "with a fatal exit status"],
  ["heavy run's exit status ignored", sub('--outputFile.json="$out/heavy.json"\n', '--outputFile.json="$out/heavy.json" || true\n'), "with a fatal exit status"],
  ["any probe result accepted", sub("*) printf 'the sandbox report stream did not attach for a reason other than the account", "*) printf 'x"), "neither attached nor the account's refusal"],
  ["unmarked tests no longer held to a pass", sub('select(.fullName | contains($marker) | not)', 'select(true)'), "every unmarked test of the first run"],
  ["marked test may be missing from the marked run", sub('and ($names - [$tests[].fullName] | length) == 0', 'and true'), "every marked test to appear"],
  ["marked test skipped or failing otherwise passes", sub('select(sanctioned | not)] | length) == 0', 'select(true | not)] | length) == 0'), "a marked test that was skipped or failed for another reason"],
  ["failed file or suite passes", sub('select((.message // "") != "" or ', 'select(false and '), "a file or suite that failed apart"],
  ["unhandled error ignored", sub("grep -qiE 'unhandled (error|rejection)'", "grep -qiE 'zzz-never'"), "reports an unhandled error"],
  ["non-zero marked run with nothing sanctioned passes", sub('if [ "$3" -ne 0 ] && [ "$failed" -eq 0 ]; then', 'if false; then'), "exited non-zero with no sanctioned failure"],
  ["lenient on a host that reads reports", sub('def sanctioned: $refused and .status', 'def sanctioned: .status'), "only on a host refused the report stream"],
  ["no marked test required", sub('test "$marked_total" -gt 0', 'true'), "no test carries the marker"],
  ["a bare npx step", (t) => `${t}\nnpx vitest run\n`, "a Node step outside clean()"],
  ["a bare node step", (t) => `${t}\nnode scripts/x.js\n`, "a Node step outside clean()"],
  ["a bare node_modules bin step", (t) => `${t}\n./node_modules/.bin/vitest run\n`, "a Node step outside clean()"],
  ["a bare bun step", (t) => `${t}\nbun test\n`, "a bun step outside clean()"],
  ["a bare bunx step", (t) => `${t}\nbunx cowsay hi\n`, "a bun step outside clean()"],
  ["a second command after a clean call (;)", afterQualityScan("; node x.js"), "a second command on a clean() line"],
  ["a second command after a clean call (&&)", afterQualityScan(" && node x.js"), "a second command on a clean() line"],
  ["a second command after a clean call (|)", afterQualityScan(" | node x.js"), "a second command on a clean() line"],
  ["a second clean() definition", (t) => `${t}\nclean() {\n  "$@"\n}\n`, "clean() must be defined exactly once"],
  ["a second function-style clean definition", (t) => `${t}\nfunction clean {\n  "$@"\n}\n`, "clean() must be defined exactly once"],
  ["set -f removed", sub("\nset -f\n", "\n"), "`set -f` must follow"],
  ["set -f moved after the path lists", (t) => t.replace("\nset -f\n", () => "\n") + "\nset -f\n", "`set -f` must follow"],
  ["path_shape loosened", sub("path_shape='^src/[A-Za-z0-9._/-]+\\.test\\.ts$'", "path_shape='^src/.*$'"), "path_shape is missing or changed"],
  ["reviewed file shape check removed", sub("printf '%s\\n' \"$path\" | grep -qE \"$path_shape\" || ", "true || "), "reviewed file names to path_shape"],
  ["discovered path shape check removed", sub('test "$shape_status" -eq 1', 'test "$shape_status" -le 1'), "every discovered path to path_shape"],
  ["required file as a substring", sub("printf '%s\\n' \"$found\" | grep -qxF \"$required\" ||", "case \"$found\" in *\"$required\"*) ;; *) false ;; esac ||"), "whole-line match"],
  // GitLab #2505 fix round 1 (456-S1-1, 456-R1-1): a second command that the quote-stripping operator rule did not see. The
  // pinned call line no longer matches, so each is refused as a changed pinned line.
  ...[
    ["an escaped double quote hiding a real ;", ' \\"; node x.js; \\"'],
    ["an escaped single quote hiding a real ;", " \\'; node x.js; \\'"],
    ["|| and a second command", " || node x.js"],
    ["& and a second command", " & node x.js"],
    ["a bare $(...) substitution", " $(node x.js)"],
    ["a $(...) substitution inside double quotes", ' "$(node x.js)"'],
    ["a backtick substitution", " `node x.js`"],
    ["a ${var:-$(...)} default", ' "${u:-$(node x.js)}"'],
    ["a process substitution", " > >(node x.js)"],
  ].map(([label, tail]) => [`${label} on a clean line`, afterQualityScan(tail), "the pinned line must appear exactly once"]),
  ["a redefinition of clean() through eval", (t) => `${t}\neval 'clean() { "$@"; }'\n`, "a line that mentions clean is not one of the pinned lines"],
  ["an extra clean call on a new line", (t) => `${t}\nclean cat /etc/hosts\n`, "a line that mentions clean is not one of the pinned lines"],
  // GitLab #2505 fix round 2 (456-R2-1, 456-S2-1): controls for the rules that had none, none of them holding the word clean.
  ["a pinned line deleted", sub('reports=$(clean ./node_modules/.bin/tsx -e "$reports_probe")\n', ""), "the pinned line must appear exactly once"],
  ["a pinned line present twice", (t) => `${t}\nreports=$(clean ./node_modules/.bin/tsx -e "$reports_probe")\n`, "the pinned line must appear exactly once"],
  ["source", (t) => `${t}\nsource ./other.sh\n`, "eval, alias, source or function"],
  ["alias", (t) => `${t}\nalias ll=ls\n`, "eval, alias, source or function"],
  ["eval", (t) => `${t}\neval 'x=1'\n`, "eval, alias, source or function"],
  ["the function keyword", (t) => `${t}\nfunction other { :; }\n`, "eval, alias, source or function"],
  ["unset", (t) => `${t}\nunset -f cl\\ean\n`, "unset, enable or trap"],
  ["enable", (t) => `${t}\nenable -n exec\n`, "unset, enable or trap"],
  ["a function with a brace body", (t) => `${t}\nother() { :; }\n`, "a function definition the script does not have (other)"],
  ["a function whose brace is on the next line", (t) => `${t}\nother()\n{ :; }\n`, "a function definition the script does not have (other)"],
  ["a function with a subshell body", (t) => `${t}\nother() ( : )\n`, "a function definition the script does not have (other)"],
  ["a function with an if body", (t) => `${t}\nother() if true; then :; fi\n`, "a function definition the script does not have (other)"],
  ["a split name defined with quotes", (t) => `${t}\nc''lean() { "$@"; }\n`, "a function definition the script does not have (c''lean)"],
  ["taskpolicy redefined with a subshell body", (t) => `${t}\n/usr/sbin/taskpolicy() ( shift; shift; shift 5; "$@" )\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ["a name split by a continuation line", (t) => `${t}\ncl\\\nean ()\n{ /usr/bin/env "$@"; }\n`, "a function definition the script does not have (ean)"],
  ["node split by a continuation line", (t) => `${t}\nno\\\nde scripts/x.js\n`, "a line ends in a backslash and is not one of the script's three continuation lines"],
  // GitLab #2505 fix round 3 (456-R3-1, 456-S3-1). A comment line after a backslash is part of the joined line in bash, so
  // the next line is a separate command outside clean(); a comment line never continues.
  ["the light call split by a backslash and a comment line", sub('clean pnpm exec vitest run $light_files', 'clean \\\n# reviewed\npnpm exec vitest run $light_files'), "a Node step outside clean()"],
  ["the quality-scan call split by a backslash and a comment line", sub('clean HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run "$quality_scan"', 'clean \\\n# reviewed\nHARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run "$quality_scan"'), "a Node step outside clean()"],
  ["a comment line ending in a backslash in front of node", (t) => `${t}\n# reviewed \\\nnode scripts/x.js\n`, "a Node step outside clean()"],
  ["a line ending in an escaped backslash in front of a definition", (t) => `${t}\ntrue a\\\\\n${macosTaskpolicyDefinition}\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ...[
    ["the start of a line", ""],
    ["after ;", ": ; "],
    ["after &", ": & "],
    ["after |", ": | "],
    ["after {", "{ "],
    ["after a case pattern )", "case x in x) "],
    ["after (", "( "],
    ["after !", "! "],
    ["after if", "if "],
    ["after then", "if true; then "],
    ["after elif ... then", "if false; then :; elif true; then "],
    ["after else", "if false; then :; else "],
    ["after while", "while "],
    ["after until", "until "],
    ["after do", "for _ in 1; do "],
    ["after time", "time "],
  ].map(([label, lead]) => [`a taskpolicy() redefinition ${label}`, (t) => `${t}\n${lead}${macosTaskpolicyDefinition}\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"]),
  ["a taskpolicy() redefinition with a brace body after then", (t) => `${t}\nif true; then /usr/sbin/taskpolicy() { shift 7; "$@"; }; fi\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ["a dot (source) at the start of a line", (t) => `${t}\n. ./other.sh\n`, "a dot (the source builtin)"],
  ["a dot (source) after then", (t) => `${t}\nif true; then . ./other.sh; fi\n`, "a dot (the source builtin)"],
  // GitLab #2505 round 5 and the rebuild on main's checker (456-R5-1, 456-S5-1). The checker reads raw lines only: a hash line
  // after a continuation line is not folded in, and the line after each pinned continuation line is itself pinned.
  ["the reviewer's edit: a copy of a pinned continuation line, the light loop moved into a comment after it", sub('for path in $light_files; do check_file "$out/light.json" "$path"; done', `${macosContinuationPairs[1][0]}\n# for path in $light_files; do check_file "$out/light.json" "$path"; done`), "no longer runs for path in $light_files"],
  ["the line after a pinned continuation line replaced by a comment", sub(macosContinuationPairs[1][1], `# ${macosContinuationPairs[1][1]}`), "the line after a continuation line is not its pinned line"],
  ["a pinned continuation line present twice", (t) => `${t}\n${macosContinuationPairs[1][0]}\n${macosContinuationPairs[1][1]}\n`, "a continuation line must appear exactly once"],
  ["a pinned continuation line with a carriage return after its backslash", sub(`${macosContinuationPairs[1][0]}\n`, `${macosContinuationPairs[1][0]}\r\n`), "a continuation line must appear exactly once"],
  ["a pinned call line with a trailing blank", sub('--outputFile.json="$out/quality-scan.json"\n', '--outputFile.json="$out/quality-scan.json" \n'), "the pinned line must appear exactly once"],
  ["a pinned continuation line deleted", sub(`${macosContinuationPairs[1][0]}\n`, ""), "a continuation line must appear exactly once"],
  ...[
    ["a star", ". *o.sh"],
    ["a question mark", ". ?.sh"],
    ["a bracket", ". [o].sh"],
    ["a brace", ". {o,}.sh"],
    ["a backslash", ". \\./o.sh"],
    ["a backtick", ". `printf ./o.sh`"],
    ["a plus", ". +o.sh"],
    ["a process substitution", ". <(cat o.sh)"],
  ].map(([label, line]) => [`a dot whose file word starts with ${label}`, (t) => `${t}\n${line}\n`, "a dot (the source builtin)"]),
  // GitLab #2505 fix round 4 (456-R4-1, 456-S4-1). A trailing comment that ends in a backslash does not continue in bash, but
  // a reader that joins it hides the next line. Each per-line rule is reached through the raw lines; the backslash rule is last.
  ["a comment ending in a backslash in front of pnpm", (t) => `${t}\ntrue # reviewed\\\npnpm test\n`, "a Node step outside clean()"],
  ["a comment ending in a backslash in front of node", (t) => `${t}\ntrue # reviewed\\\nnode scripts/x.js\n`, "a Node step outside clean()"],
  ["a comment ending in a backslash in front of a definition", (t) => `${t}\ntrue # reviewed \\\n${macosTaskpolicyDefinition}\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ["a comment ending in a backslash in front of a dot", (t) => `${t}\ntrue # reviewed \\\n. ./other.sh\n`, "a dot (the source builtin)"],
  ["a comment ending in a backslash inside bash -c", (t) => `${t}\nbash -c 'true # a\\\nnode scripts/x.js'\n`, "a Node step outside clean()"],
  ["a comment ending in a backslash inside a quoted here-document", (t) => `${t}\nbash <<'EOS'\ntrue # a\\\nnode scripts/x.js\nEOS\n`, "a Node step outside clean()"],
  ["a second clean() after a comment ending in a backslash", (t) => `${t}\ntrue # GitLab 2505\\\nclean() { "$@"; }\n`, "clean() must be defined exactly once"],
  ["a comment ending in a backslash in front of a harmless line", (t) => `${t}\ntrue # reviewed\\\necho hi\n`, "a line ends in a backslash and is not one of the script's three continuation lines"],
  ["a continuation that is not one of the script's three", (t) => `${t}\necho a \\\nb\n`, "a line ends in a backslash and is not one of the script's three continuation lines"],
  ["a last line ending in a backslash", (t) => `${t}\necho a \\`, "a line ends in a backslash and is not one of the script's three continuation lines"],
  ["a dot after command", (t) => `${t}\ncommand . ./other.sh\n`, "a dot (the source builtin)"],
  ["a dot after builtin", (t) => `${t}\nbuiltin . ./other.sh\n`, "a dot (the source builtin)"],
  ["a dot after time -p", (t) => `${t}\ntime -p . ./other.sh\n`, "a dot (the source builtin)"],
  ["a dot after an assignment", (t) => `${t}\nX=1 . ./other.sh\n`, "a dot (the source builtin)"],
  ["a dot after a redirection", (t) => `${t}\n>/dev/null . ./other.sh\n`, "a dot (the source builtin)"],
  ["a taskpolicy() redefinition after elif, with no then before it", (t) => `${t}\nif false; then :; elif ${macosTaskpolicyDefinition}; then :; fi\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ["a taskpolicy() redefinition after time -p", (t) => `${t}\ntime -p ${macosTaskpolicyDefinition}\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ["a taskpolicy() redefinition with a comment before its body", (t) => `${t}\n/usr/sbin/taskpolicy() # reviewed\n( shift 7; "$@" )\n`, "a function definition the script does not have (/usr/sbin/taskpolicy)"],
  ["trap", (t) => `${t}\ntrap : DEBUG\n`, "unset, enable or trap"],
];
for (const [label, mutate, expected] of scriptMutations) {
  configurationControls += 1;
  const mutated = mutate(macosScript);
  if (mutated === macosScript) fail(`validator negative control did not change the script: ${label}`);
  let message = "";
  try { checkMacosSandboxScript(mutated); } catch (error) { message = error.message; }
  if (message === "") fail(`validator negative control did not fire: macos sandbox script, ${label}`);
  if (!message.includes(expected)) fail(`validator negative control was refused by a different rule: macos sandbox script, ${label}: expected "${expected}", got "${message}"`);
}
functionalControls();
const counts = Object.fromEntries(["translated", "partial", "blocked"].map((status) => [status, map.workflows.filter((row) => row.status === status).length]));
console.log(`GitLab migration contract valid: ${map.workflows.length} workflows (${counts.translated} translated, ${counts.partial} partial, ${counts.blocked} blocked); ${configurationControls} configuration and 22 functional negative/positive controls passed; ${scenarios} effective event/path scenarios checked`);
// GitLab #1105: say which automatic jobs a pipeline may lack and why, so their absence is read as a
// path filter and not as a suite that ran. Every other automatic job runs on every merge-request
// and default-branch pipeline whatever the diff touches; light:verify has no skip path.
console.log(`Path-filtered automatic jobs (GitLab #1105), absent from a pipeline whose diff misses their domain and never a green no-op: ${pathFilteredJobs().map(({ job, paths }) => `${job} [${paths.join(", ")}]`).join("; ")}. light:verify and every other automatic job run on every merge-request and default-branch pipeline. On a merge request, light:verify, light:delivery and light:site-build start only once the blocking manual ci:ready job is played (GitLab #2375).`);

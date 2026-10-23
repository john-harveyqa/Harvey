import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseDocument } from "yaml";
import { validateEffectivePipeline } from "./pipeline-semantics.mjs";

const frozenCommit = "c432bb45a230b668d9ab0238eea61daead6704eb";
const exactScripts = new Map([
  ["ci:migration-contract", ["node ci/gitlab/validate-migration.mjs", "node --test ci/gitlab/validate-migration.test.mjs"]],
  ["light:verify", ["pnpm verify"]],
  ["light:delivery", [
    "pnpm exec playwright install chromium", "pnpm test:site-forms",
    'python3 -m venv "$CI_PROJECT_DIR/.report-pdf-venv"',
    '"$CI_PROJECT_DIR/.report-pdf-venv/bin/pip" install pypdf==6.10.0',
    'HARVEY_PDF_PYTHON="$CI_PROJECT_DIR/.report-pdf-venv/bin/python" node tools/report-pdf-acceptance.mjs "$CI_PROJECT_DIR/.report-pdf-acceptance"',
  ]],
  ["light:site-build", ["cd site", "pnpm run build"]],
  ["policy:disclosure-and-conditional-scans", [
    "tools/harvey-tsx src/cli/validate-disclosure-venue.ts --list",
    'ci/gitlab/expect-failure.sh "disclosure venue seeded violation" tools/harvey-tsx src/cli/validate-disclosure-venue.ts --seed-violation',
    "tools/harvey-tsx src/cli/validate-conditional-scan.ts --list",
    'ci/gitlab/expect-failure.sh "conditional scan seeded omission" tools/harvey-tsx src/cli/validate-conditional-scan.ts --seed-omission',
  ]],
  ["heavy:cli", ["source ci/gitlab/install-mechanical-binaries.sh", 'HARVEY_HEAVY_CLI_TESTS=1 ci/gitlab/run-heavy-shard.sh "$SHARD" 3']],
  ["heavy:calibration-and-recall", ["source ci/gitlab/install-mechanical-binaries.sh", "ci/gitlab/run-scored-source-gates.sh"]],
  ["heavy:conservation", [
    "source ci/gitlab/install-mechanical-binaries.sh", "source ci/gitlab/install-vitals.sh",
    "tools/harvey-tsx src/cli/validate-conservation.ts", "HARVEY_CONSERVATION_E2E=1 pnpm exec vitest run src/cli/validate-conservation.test.ts",
    'ci/gitlab/expect-failure.sh "M7 seeded producer loss" tools/harvey-tsx src/cli/validate-conservation.ts --seed-loss M7',
    'ci/gitlab/expect-failure.sh "seeded unaccounted delivery drop" tools/harvey-tsx src/cli/validate-conservation.ts --seed-unaccounted',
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
  ["manual:semantic-freshness", ["pnpm validate:semantic-freshness", "ci/gitlab/semantic-freshness-negative-control.sh"]],
  ["manual:osv-staleness", ["set -o pipefail; pnpm osv-staleness 2>&1 | tee osv-staleness.log"]],
  ["light:runtime-freshness", ["tools/harvey-tsx src/cli/runtime-feed-staleness.ts"]],
  // Every check runs even after an earlier one fails; the job exits with the last failing status.
  ["schedule:freshness", [
    "status=0",
    "tools/harvey-tsx src/cli/osv-staleness.ts 2>&1 | tee osv-staleness.log || status=$?",
    "tools/harvey-tsx src/cli/runtime-feed-staleness.ts 2>&1 | tee runtime-feed-staleness.log || status=$?",
    'exit "$status"',
  ]],
  ["manual:site-smoke", ["pnpm site-smoke"]],
  ["manual:supervised-declines-selftest", ["tools/harvey-tsx src/cli/validate-supervised-declines.ts --selftest"]],
  ["security:semgrep-ast", ["source ci/gitlab/install-mechanical-binaries.sh", "semgrep scan --strict --error --sarif --output semgrep.sarif --config src/scan/rules/semgrep src site tools"]],
  ["dependency:renovate", [
    'test -n "$RENOVATE_TOKEN"',
    'renovate "$CI_PROJECT_PATH" --platform=gitlab --endpoint="$CI_API_V4_URL" --token="$RENOVATE_TOKEN" --require-config=required --onboarding=false --autodiscover=false --automerge=false --dependency-dashboard=true',
  ]],
  ["macos:arm64-capability-preflight", ["ci/gitlab/macos-arm64-preflight.sh"]],
  ["deploy:production", ["ci/gitlab/deploy-production.sh"]],
]);
// Node-image jobs keep package setup privileged but execute their entire body
// in one nonroot shell, including inherited shell state and failure status.
for (const [name, commands] of exactScripts) {
  if (["dependency:renovate", "macos:arm64-capability-preflight", "deploy:production"].includes(name)) continue;
  exactScripts.set(name, ["ci/gitlab/run-unprivileged.sh bash -euo pipefail <<'HARVEY_CI_SCRIPT'\n" + commands.join("\n") + "\nHARVEY_CI_SCRIPT"]);
}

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
  const expectedWorkflowRules = [
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "dependencies"' },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"' },
    { if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"' },
    { if: '$CI_PIPELINE_SOURCE == "schedule"', when: "never" }, { if: '$CI_PIPELINE_SOURCE == "merge_request_event"' },
    { if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH' }, { if: '$CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api"' }, { when: "never" },
  ];
  if (!same(config.workflow?.rules, expectedWorkflowRules)) fail("workflow rules must exactly preserve the ordered migration event boundary");
  return validateEffectivePipeline(config, exactScripts);
}
function expectRejected(label, config, map, sourceWorkflows, mutate) {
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
  "exec tsx src/cli/heavy-shard.ts --shard "*" --of 3") printf 'src/fake-heavy.test.ts\\n' ;;
  "osv-staleness"|"runtime-feed-staleness")
    # Real pnpm 11 rewrites a script's exit 127 to 1; model it so a job that calls a 127-signalling CLI through pnpm cannot pass.
    code="\${FAKE_OSV_EXIT:-0}"; [ "$*" = "runtime-feed-staleness" ] && code="\${FAKE_RUNTIME_EXIT:-0}"
    [ "$code" = 127 ] && code=1
    exit "$code" ;;
  "validate:calibration") gate=calibration-gate ;;
  "validate:source-recall") gate=source-recall-gate ;;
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
`);
    chmodSync(fakePnpm, 0o755);
    for (const binary of ["semgrep", "trufflehog", "gitleaks", "osv-scanner"]) {
      const path = join(bin, binary); writeFileSync(path, "#!/usr/bin/env bash\nexit 0\n"); chmodSync(path, 0o755);
    }
    const head = run("git", ["rev-parse", "HEAD"]).stdout.trim();
    const baseEnv = { PATH: `${bin}:${process.env.PATH}`, CI_COMMIT_SHA: head };
    for (const shard of ["1", "2", "3"]) {
      const project = join(root, `heavy-${shard}`); mkdirSync(project);
      const result = run("ci/gitlab/run-heavy-shard.sh", [shard, "3"], { ...baseEnv, CI_PROJECT_DIR: project, FAKE_TEST_COUNT: "2" });
      if (result.status !== 0 || !existsSync(join(project, `.heavy-shard-${shard}.provenance.json`))) fail(`heavy shard ${shard} functional control failed: ${result.stderr}`);
    }
    const zero = join(root, "zero"); mkdirSync(zero);
    if (run("ci/gitlab/run-heavy-shard.sh", ["1", "3"], { ...baseEnv, CI_PROJECT_DIR: zero, FAKE_TEST_COUNT: "0" }).status === 0) fail("heavy runner accepted zero executed tests");
    const planted = join(root, "planted"); mkdirSync(planted);
    if (run("ci/gitlab/run-heavy-shard.sh", ["1", "3"], { ...baseEnv, CI_PROJECT_DIR: planted, FAKE_VITEST_EXIT: "1" }).status === 0) fail("heavy runner swallowed a planted test failure");
    const scored = join(root, "scored"); mkdirSync(scored);
    if (run("ci/gitlab/run-scored-source-gates.sh", [], { ...baseEnv, CI_PROJECT_DIR: scored, FAKE_TEST_COUNT: "3" }).status !== 0) fail("scored-source helper did not reach every liveness consumer");
    const missing = join(root, "missing"); mkdirSync(missing);
    if (run("ci/gitlab/run-scored-source-gates.sh", [], { ...baseEnv, CI_PROJECT_DIR: missing, FAKE_SKIP_GATE: "source-recall-gate" }).status === 0) fail("scored-source helper accepted a missing liveness receipt");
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
    for (const [osv, runtime, expected] of [["0", "0", 0], ["1", "0", 1], ["0", "127", 127], ["127", "0", 127]]) {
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
expectRejected("required job allowed to fail", config, map, sourceWorkflows, (c) => { c["light:verify"].allow_failure = true; });
expectRejected("controlled job allowed to fail", config, map, sourceWorkflows, (c) => { c["heavy:cli"].allow_failure = true; });
expectRejected("heavy job stops executing tests", config, map, sourceWorkflows, (c) => { c["heavy:cli"].script[1] = 'pnpm exec tsx src/cli/heavy-shard.ts --shard "$SHARD" --of 3'; });
expectRejected("source-match consumer removed", config, map, sourceWorkflows, (c) => { c["heavy:calibration-and-recall"].script.pop(); });
expectRejected("deploy bypasses acceptance", config, map, sourceWorkflows, (c) => { c["deploy:production"].needs = []; });
expectRejected("any schedule admitted", config, map, sourceWorkflows, (c) => { c.workflow.rules[0].if = '$CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("scheduled pipeline runs the required gates", config, map, sourceWorkflows, (c) => { c[".automatic"].rules.shift(); });
expectRejected("scheduled Renovate leaves the protected default branch", config, map, sourceWorkflows, (c) => { c["dependency:renovate"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "dependencies"'; });
expectRejected("provider control disappears", config, map, sourceWorkflows, (_c, m) => { m.providerControls.pop(); });
// #1503: the daily freshness schedule and the merge-request-only runtime table gate.
expectRejected("freshness job runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("freshness job stops at its first failing check", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replaceAll(" || status=$?", "")]; });
expectRejected("runtime table gate calls its 127-signalling CLI through pnpm", config, map, sourceWorkflows, (c) => { c["light:runtime-freshness"].script = [c["light:runtime-freshness"].script[0].replace("tools/harvey-tsx src/cli/runtime-feed-staleness.ts", "pnpm runtime-feed-staleness")]; });
expectRejected("freshness job calls osv-staleness through pnpm", config, map, sourceWorkflows, (c) => { c["schedule:freshness"].script = [c["schedule:freshness"].script[0].replace("tools/harvey-tsx src/cli/osv-staleness.ts", "pnpm osv-staleness")]; });
expectRejected("runtime table gate blocks every merge request", config, map, sourceWorkflows, (c) => { delete c["light:runtime-freshness"].rules[0].changes; });
expectRejected("scheduled Renovate runs on the freshness schedule", config, map, sourceWorkflows, (c) => { c["dependency:renovate"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true" && $CI_PIPELINE_SOURCE == "schedule"'; });
// #1323: the heavy schedule runs heavy:cli on main only, and only from its own schedule kind.
expectRejected("heavy schedule runs heavy:cli off the default branch", config, map, sourceWorkflows, (c) => { c["heavy:cli"].rules[1].if = '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "heavy"'; });
expectRejected("heavy:cli runs from any schedule kind", config, map, sourceWorkflows, (c) => { c["heavy:cli"].rules[1].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule"'; });
expectRejected("heavy schedule never reaches heavy:cli", config, map, sourceWorkflows, (c) => { c["heavy:cli"].rules.pop(); });
functionalControls();
const counts = Object.fromEntries(["translated", "partial", "blocked"].map((status) => [status, map.workflows.filter((row) => row.status === status).length]));
console.log(`GitLab migration contract valid: ${map.workflows.length} workflows (${counts.translated} translated, ${counts.partial} partial, ${counts.blocked} blocked); 25 configuration and 10 functional negative/positive controls passed; ${scenarios} effective event/path scenarios checked`);

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseDocument } from "yaml";

const frozenCommit = "c432bb45a230b668d9ab0238eea61daead6704eb";
const automaticJobs = ["ci:migration-contract", "light:verify", "light:delivery", "policy:disclosure-and-conditional-scans"];
const automaticRules = [
  { if: '$CI_PIPELINE_SOURCE == "merge_request_event"' },
  { if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH' },
];
const selectorRules = new Map([
  ["heavy:cli", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "heavy-cli"'],
  ["heavy:calibration-and-recall", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "calibration-recall"'],
  ["heavy:conservation", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "conservation"'],
  ["heavy:dry-run-drift", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "dry-run-drift"'],
  ["manual:semantic-freshness", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "semantic-freshness"'],
  ["manual:osv-staleness", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "osv-staleness"'],
  ["manual:site-smoke", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "site-smoke"'],
  ["manual:supervised-declines-selftest", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "supervised-declines-selftest"'],
  ["security:semgrep-ast", '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "semgrep-ast"'],
  ["dependency:renovate", '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true" && ($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "renovate"'],
  ["macos:arm64-capability-preflight", '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && ($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "macos-arm64-preflight"'],
]);
const exactScripts = new Map([
  ["ci:migration-contract", ["node ci/gitlab/validate-migration.mjs"]],
  ["light:verify", ["pnpm verify"]],
  ["light:delivery", [
    "pnpm exec playwright install --with-deps chromium", "pnpm test:site-forms",
    'python3 -m venv "$CI_PROJECT_DIR/.report-pdf-venv"',
    '"$CI_PROJECT_DIR/.report-pdf-venv/bin/pip" install pypdf==6.10.0',
    'HARVEY_PDF_PYTHON="$CI_PROJECT_DIR/.report-pdf-venv/bin/python" node tools/report-pdf-acceptance.mjs "$CI_PROJECT_DIR/.report-pdf-acceptance"',
  ]],
  ["light:site-build", ["cd site", "pnpm run build"]],
  ["policy:disclosure-and-conditional-scans", [
    "pnpm exec tsx src/cli/validate-disclosure-venue.ts --list",
    'ci/gitlab/expect-failure.sh "disclosure venue seeded violation" pnpm exec tsx src/cli/validate-disclosure-venue.ts --seed-violation',
    "pnpm exec tsx src/cli/validate-conditional-scan.ts --list",
    'ci/gitlab/expect-failure.sh "conditional scan seeded omission" pnpm exec tsx src/cli/validate-conditional-scan.ts --seed-omission',
  ]],
  ["heavy:cli", ["source ci/gitlab/install-mechanical-binaries.sh", 'HARVEY_HEAVY_CLI_TESTS=1 ci/gitlab/run-heavy-shard.sh "$SHARD" 3']],
  ["heavy:calibration-and-recall", ["source ci/gitlab/install-mechanical-binaries.sh", "ci/gitlab/run-scored-source-gates.sh"]],
  ["heavy:conservation", [
    "source ci/gitlab/install-mechanical-binaries.sh", "source ci/gitlab/install-vitals.sh",
    "pnpm exec tsx src/cli/validate-conservation.ts", "HARVEY_CONSERVATION_E2E=1 pnpm exec vitest run src/cli/validate-conservation.test.ts",
    'ci/gitlab/expect-failure.sh "M7 seeded producer loss" pnpm exec tsx src/cli/validate-conservation.ts --seed-loss M7',
    'ci/gitlab/expect-failure.sh "seeded unaccounted delivery drop" pnpm exec tsx src/cli/validate-conservation.ts --seed-unaccounted',
  ]],
  ["heavy:dry-run-drift", [
    "source ci/gitlab/install-mechanical-binaries.sh",
    'pnpm exec tsx src/cli/dry-run.ts --target targets/calibration --out "$CI_PROJECT_DIR/.dry-run-regen"',
    'pnpm exec tsx src/cli/dry-run-drift.ts compare --committed dry-run --fresh "$CI_PROJECT_DIR/.dry-run-regen"',
  ]],
  ["manual:semantic-freshness", ["pnpm validate:semantic-freshness", "ci/gitlab/semantic-freshness-negative-control.sh"]],
  ["manual:osv-staleness", ["set -o pipefail; pnpm osv-staleness 2>&1 | tee osv-staleness.log"]],
  ["manual:site-smoke", ["pnpm site-smoke"]],
  ["manual:supervised-declines-selftest", ["pnpm exec tsx src/cli/validate-supervised-declines.ts --selftest"]],
  ["security:semgrep-ast", ["source ci/gitlab/install-mechanical-binaries.sh", "semgrep scan --strict --error --sarif --output semgrep.sarif --config src/scan/rules/semgrep src site tools"]],
  ["dependency:renovate", [
    'test -n "$RENOVATE_TOKEN"',
    'renovate "$CI_PROJECT_PATH" --platform=gitlab --endpoint="$CI_API_V4_URL" --token="$RENOVATE_TOKEN" --require-config=optional --onboarding=false --autodiscover=false --automerge=false --dependency-dashboard=true',
  ]],
  ["macos:arm64-capability-preflight", ["ci/gitlab/macos-arm64-preflight.sh"]],
  ["deploy:production", ["ci/gitlab/deploy-production.sh"]],
]);

function fail(message) { throw new Error(message); }
const same = (actual, expected) => JSON.stringify(actual) === JSON.stringify(expected);
function rulesFor(config, jobName) {
  const job = config[jobName];
  if (!job) fail(`missing GitLab job ${jobName}`);
  if (Array.isArray(job.rules)) return job.rules;
  const parent = typeof job.extends === "string" ? config[job.extends] : undefined;
  if (Array.isArray(parent?.rules)) return parent.rules;
  fail(`${jobName} has no effective rules`);
}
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

  const expectedWorkflowRules = [
    { if: '$CI_PIPELINE_SOURCE == "schedule"', when: "never" }, { if: '$CI_PIPELINE_SOURCE == "merge_request_event"' },
    { if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH' }, { if: '$CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api"' }, { when: "never" },
  ];
  if (!same(config.workflow?.rules, expectedWorkflowRules)) fail("workflow rules must exactly preserve the ordered migration event boundary");
  if (!same(config[".automatic"]?.rules, automaticRules)) fail("automatic rules must exactly require merge-request and default-branch jobs");
  for (const jobName of automaticJobs) {
    const job = config[jobName];
    if (job.allow_failure === true || !same(rulesFor(config, jobName), automaticRules)) fail(`${jobName} is not a blocking automatic MR/default-branch job`);
  }
  const siteRules = rulesFor(config, "light:site-build");
  if (siteRules.length !== 2 || siteRules[0]?.if !== automaticRules[0].if || siteRules[1]?.if !== automaticRules[1].if
    || !Array.isArray(siteRules[0].changes) || !same(siteRules[0].changes, siteRules[1].changes)) fail("site build must use symmetric MR/default path rules");

  for (const [jobName, expectedRule] of selectorRules) {
    const job = config[jobName];
    const inheritedInterruptible = typeof job.extends === "string" ? config[job.extends]?.interruptible : undefined;
    if (job.allow_failure === true || (job.interruptible !== false && inheritedInterruptible !== false)) fail(`${jobName} must be fail-closed and non-interruptible`);
    if (!same(rulesFor(config, jobName), [{ if: expectedRule }])) fail(`${jobName} must have its one exact controlled selector rule`);
  }
  for (const [jobName, expected] of exactScripts) if (!same(config[jobName]?.script, expected)) fail(`${jobName} executable script differs from the reviewed fail-closed contract`);

  const deploy = config["deploy:production"];
  const expectedDeployRule = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true" && ($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_DEPLOY == "true"';
  if (deploy?.stage !== "deploy" || !same(deploy?.rules, [{ if: expectedDeployRule, when: "manual", allow_failure: false }])) fail("production deployment must be an exact blocking manual protected-default rule in the deploy stage");
  if (deploy.environment?.name !== "production" || deploy.interruptible !== false || deploy.resource_group !== "harvey-production") fail("production deployment must be protected, serialized, and non-interruptible");
  const expectedNeeds = [
    { job: "ci:migration-contract" }, { job: "light:verify" }, { job: "light:delivery" },
    { job: "policy:disclosure-and-conditional-scans" }, { job: "light:site-build", optional: true },
  ];
  if (!same(deploy.needs, expectedNeeds)) fail("production deployment must need every blocking automatic acceptance gate; conditional site build is optional only when absent");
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
    const marker = join(root, "provider-reached");
    const deployEnv = { CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main", CI_COMMIT_REF_PROTECTED: "true", CI_COMMIT_SHA: "0".repeat(40), HARVEY_DEPLOY_COMMAND: `printf reached > '${marker}'` };
    if (run("ci/gitlab/deploy-production.sh", [], deployEnv).status === 0 || existsSync(marker)) fail("deployment reached the provider command with a mismatched checkout SHA");
  } finally { rmSync(root, { recursive: true, force: true }); }
}

const document = parseDocument(readFileSync(".gitlab-ci.yml", "utf8"), { prettyErrors: true, uniqueKeys: true });
if (document.errors.length) fail(document.errors.map((error) => error.message).join("\n"));
const config = document.toJS();
const map = JSON.parse(readFileSync("ci/gitlab/migration-map.json", "utf8"));
const sourceWorkflows = readdirSync(".github/workflows").filter((name) => name.endsWith(".yml")).map((name) => `.github/workflows/${name}`).sort();
validate(config, map, sourceWorkflows);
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
expectRejected("provider control disappears", config, map, sourceWorkflows, (_c, m) => { m.providerControls.pop(); });
functionalControls();
const counts = Object.fromEntries(["translated", "partial", "blocked"].map((status) => [status, map.workflows.filter((row) => row.status === status).length]));
console.log(`GitLab migration contract valid: ${map.workflows.length} workflows (${counts.translated} translated, ${counts.partial} partial, ${counts.blocked} blocked); 13 configuration and 8 functional negative/positive controls passed`);

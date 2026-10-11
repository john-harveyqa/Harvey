import { readFileSync, readdirSync } from "node:fs";
import { parseDocument } from "yaml";

const frozenCommit = "c432bb45a230b668d9ab0238eea61daead6704eb";
const automaticJobs = ["ci:migration-contract", "light:verify", "light:delivery", "policy:disclosure-and-conditional-scans"];
const controlledJobs = new Map([
  ["heavy:cli", "heavy-cli"], ["heavy:calibration-and-recall", "calibration-recall"],
  ["heavy:conservation", "conservation"], ["heavy:dry-run-drift", "dry-run-drift"],
  ["manual:semantic-freshness", "semantic-freshness"], ["manual:osv-staleness", "osv-staleness"],
  ["manual:site-smoke", "site-smoke"], ["manual:supervised-declines-selftest", "supervised-declines-selftest"],
  ["security:semgrep-ast", "semgrep-ast"], ["dependency:renovate", "renovate"],
]);
const requiredCommands = new Map([
  ["ci:migration-contract", ["node ci/gitlab/validate-migration.mjs"]],
  ["light:verify", ["pnpm verify"]],
  ["light:delivery", ["pnpm test:site-forms", "node tools/report-pdf-acceptance.mjs"]],
  ["policy:disclosure-and-conditional-scans", ["validate-disclosure-venue.ts --list", "--seed-violation", "validate-conditional-scan.ts --list", "--seed-omission"]],
  ["heavy:cli", ["source ci/gitlab/install-mechanical-binaries.sh", "heavy-shard.ts --shard"]],
  ["heavy:calibration-and-recall", ["pnpm validate:calibration", "pnpm validate:source-recall", "pentest.ts --mode=coverage"]],
  ["heavy:conservation", ["validate-conservation.ts", "--seed-loss M7", "--seed-unaccounted"]],
  ["heavy:dry-run-drift", ["dry-run.ts --target targets/calibration", "dry-run-drift.ts compare"]],
  ["manual:semantic-freshness", ["pnpm validate:semantic-freshness", "semantic-freshness-negative-control.sh"]],
  ["manual:osv-staleness", ["set -o pipefail; pnpm osv-staleness"]],
  ["manual:site-smoke", ["pnpm site-smoke"]],
  ["manual:supervised-declines-selftest", ["validate-supervised-declines.ts --selftest"]],
  ["security:semgrep-ast", ["source ci/gitlab/install-mechanical-binaries.sh", "semgrep scan --strict --error --sarif"]],
  ["dependency:renovate", ["test -n \"$RENOVATE_TOKEN\"", "renovate \"$CI_PROJECT_PATH\""]],
]);

function fail(message) { throw new Error(message); }
function rulesFor(config, jobName) {
  const job = config[jobName];
  if (!job) fail(`missing GitLab job ${jobName}`);
  if (Array.isArray(job.rules)) return job.rules;
  const parent = typeof job.extends === "string" ? config[job.extends] : undefined;
  if (Array.isArray(parent?.rules)) return parent.rules;
  fail(`${jobName} has no effective rules`);
}
function scriptText(config, jobName) {
  const script = config[jobName]?.script;
  if (!Array.isArray(script) || script.length === 0 || script.some((line) => typeof line !== "string")) fail(`${jobName} must have a nonempty string-array script`);
  if (script.every((line) => /^\s*(echo|printf)\b/.test(line))) fail(`${jobName} is an output-only placeholder`);
  return script.join("\n");
}
function validate(config, map, sourceWorkflows) {
  if (map.source.commit !== frozenCommit) fail("migration map is not bound to the frozen source commit");
  const rows = map.workflows;
  const mappedSources = rows.map((row) => row.source).sort();
  if (sourceWorkflows.length !== map.source.workflowCount || rows.length !== map.source.workflowCount) fail(`workflow count mismatch: source=${sourceWorkflows.length}, map=${rows.length}, declared=${map.source.workflowCount}`);
  if (new Set(mappedSources).size !== mappedSources.length || JSON.stringify(sourceWorkflows) !== JSON.stringify(mappedSources)) fail("migration map must contain every source workflow exactly once");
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

  const workflowRules = config.workflow?.rules;
  if (!Array.isArray(workflowRules) || workflowRules.length !== 5) fail("workflow rules must enumerate the migration event boundary exactly");
  if (workflowRules[0].if !== '$CI_PIPELINE_SOURCE == "schedule"' || workflowRules[0].when !== "never") fail("scheduled pipelines must remain fail-closed during migration");
  for (const expression of ["merge_request_event", "CI_DEFAULT_BRANCH", '"web"', '"api"']) if (!workflowRules.some((rule) => String(rule.if).includes(expression) && rule.when !== "never")) fail(`workflow rules omit ${expression}`);

  for (const jobName of automaticJobs) {
    const job = config[jobName];
    if (job.allow_failure === true) fail(`${jobName} may not allow failure`);
    const rules = rulesFor(config, jobName);
    if (!rules.some((rule) => String(rule.if).includes("merge_request_event") && rule.when !== "never" && rule.allow_failure !== true)) fail(`${jobName} is not required on merge requests`);
    if (!rules.some((rule) => String(rule.if).includes("CI_DEFAULT_BRANCH") && rule.when !== "never" && rule.allow_failure !== true)) fail(`${jobName} is not required on the default branch`);
  }
  for (const [jobName, selector] of controlledJobs) {
    const job = config[jobName];
    if (job.allow_failure === true || (job.interruptible !== false && config[job.extends]?.interruptible !== false)) fail(`${jobName} must be fail-closed and non-interruptible`);
    const rules = rulesFor(config, jobName);
    if (rules.length !== 1 || rules[0].when === "never" || rules[0].allow_failure === true) fail(`${jobName} must have one fail-closed selector rule`);
    for (const token of ["web", "api", "HARVEY_RUN_JOB", selector]) if (!String(rules[0].if).includes(token)) fail(`${jobName} selector omits ${token}`);
  }
  for (const [jobName, commands] of requiredCommands) {
    const script = scriptText(config, jobName);
    for (const command of commands) if (!script.includes(command)) fail(`${jobName} omits required execution seam: ${command}`);
  }

  const deploy = config["deploy:production"];
  const deployRule = deploy?.rules?.[0];
  if (deploy?.environment?.name !== "production" || deployRule?.when !== "manual" || deployRule?.allow_failure !== false) fail("production deployment must be a blocking manual production-environment job");
  for (const token of ["CI_DEFAULT_BRANCH", "CI_COMMIT_REF_PROTECTED", "web", "api", "HARVEY_DEPLOY"]) if (!String(deployRule.if).includes(token)) fail(`production deployment rule omits ${token}`);
  if (deploy.interruptible !== false || deploy.resource_group !== "harvey-production") fail("production deployment must be serialized and non-interruptible");
  const expectedNeeds = ["ci:migration-contract", "light:delivery", "light:verify"];
  if (!Array.isArray(deploy.needs) || JSON.stringify([...deploy.needs].sort()) !== JSON.stringify(expectedNeeds)) fail("production deployment must need all automatic acceptance gates");
  if (!scriptText(config, "deploy:production").includes("deploy-production.sh")) fail("production deployment lacks the guarded provider seam");
}
function expectRejected(label, config, map, sourceWorkflows, mutate) {
  const candidateConfig = JSON.parse(JSON.stringify(config));
  const candidateMap = JSON.parse(JSON.stringify(map));
  mutate(candidateConfig, candidateMap);
  try { validate(candidateConfig, candidateMap, sourceWorkflows); } catch { return; }
  fail(`validator negative control did not fire: ${label}`);
}

const document = parseDocument(readFileSync(".gitlab-ci.yml", "utf8"), { prettyErrors: true, uniqueKeys: true });
if (document.errors.length) fail(document.errors.map((error) => error.message).join("\n"));
const config = document.toJS();
const map = JSON.parse(readFileSync("ci/gitlab/migration-map.json", "utf8"));
const sourceWorkflows = readdirSync(".github/workflows").filter((name) => name.endsWith(".yml")).map((name) => `.github/workflows/${name}`).sort();

validate(config, map, sourceWorkflows);
expectRejected("commented-out/missing command", config, map, sourceWorkflows, (candidate) => { candidate["light:verify"].script = ["echo pnpm verify"]; });
expectRejected("required job disabled", config, map, sourceWorkflows, (candidate) => { candidate["light:verify"].rules = [{ if: '$CI_PIPELINE_SOURCE == "merge_request_event"', when: "never" }]; });
expectRejected("required job allowed to fail", config, map, sourceWorkflows, (candidate) => { candidate["light:verify"].allow_failure = true; });
expectRejected("controlled job allowed to fail", config, map, sourceWorkflows, (candidate) => { candidate["heavy:cli"].allow_failure = true; });
expectRejected("deploy bypasses acceptance", config, map, sourceWorkflows, (candidate) => { candidate["deploy:production"].needs = []; });
expectRejected("deploy loses protected ref", config, map, sourceWorkflows, (candidate) => { candidate["deploy:production"].rules[0].if = '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $HARVEY_DEPLOY == "true"'; });
expectRejected("provider control silently disappears", config, map, sourceWorkflows, (_candidate, candidateMap) => { candidateMap.providerControls.pop(); });

const counts = Object.fromEntries(["translated", "partial", "blocked"].map((status) => [status, map.workflows.filter((row) => row.status === status).length]));
console.log(`GitLab migration contract valid: ${map.workflows.length} workflows (${counts.translated} translated, ${counts.partial} partial, ${counts.blocked} blocked); 7 semantic negative controls fired`);

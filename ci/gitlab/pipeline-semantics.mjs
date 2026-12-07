// Deliberately finite GitLab semantics: unreviewed execution features fail closed.
// See https://docs.gitlab.com/ci/yaml/ and https://docs.gitlab.com/ci/jobs/job_rules/.
import { isDeepStrictEqual } from "node:util";

const stages = ["validate", "test", "heavy", "campaign", "deploy"];
const sitePaths = ["site/**/*", "src/**/*", ".nvmrc", "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".gitlab-ci.yml", "ci/gitlab/**/*"];
// #1503 ruling (c): the runtime table's date gate blocks only a merge request touching these files.
const runtimePaths = ["src/scan/runtime-version.ts", "src/scan/runtime-feeds.ts", "src/cli/runtime-feed-staleness.ts"];
const changeDomains = { "light:site-build": sitePaths, "light:runtime-freshness": runtimePaths };
// GitLab #1105: the only automatic jobs a merge request can omit, with the domains that decide it.
// validate-migration.mjs prints them so an absent job reads as path-filtered, never as a green
// no-op. light:verify is deliberately not among them: the light suite reads .gitlab-ci.yml and
// ci/gitlab/** (MEASURED 2026-10-27, 14 test files), so no diff is irrelevant to it.
export function pathFilteredJobs() {
  return Object.entries(changeDomains).map(([job, paths]) => ({ job, paths }));
}
const sources = ["merge_request_event", "push", "web", "api", "schedule", "parent_pipeline", "trigger", "pipeline", "external", "unknown"];
const selectors = {
  "heavy:cli": "heavy-cli",
  "heavy:calibration-and-recall": "calibration-recall",
  "heavy:conservation": "conservation",
  "heavy:render-fidelity": "render-fidelity",
  "heavy:journey-runners": "journey-runners",
  "heavy:dry-run-drift": "dry-run-drift",
  "heavy:prisma-cli-e2e": "prisma-cli-e2e",
  "heavy:connected": "connected",
  "manual:semantic-freshness": "semantic-freshness",
  "manual:osv-staleness": "osv-staleness",
  "manual:site-smoke": "site-smoke",
  "schedule:coverage-light": "coverage-light",
  "schedule:semgrep-fixture-drift": "semgrep-fixture-drift",
  "manual:supervised-declines-selftest": "supervised-declines-selftest",
  "security:semgrep-ast": "semgrep-ast",
  "dependency:renovate": "renovate",
  "macos:arm64-capability-preflight": "macos-arm64-preflight",
  "macos:sandbox-tests": "macos-sandbox",
};
const automatic = new Set(["ci:migration-contract", "light:verify", "light:delivery", "policy:disclosure-and-conditional-scans"]);
// GitLab #2375: on a merge request the full pipeline waits for this blocking manual job, which the supervisor
// plays once the reviews are clean. Main, schedules and Web/API pipelines have no gate, so the optional need
// lets the gated jobs start at once there. A blocked pipeline is never `success`, so it cannot satisfy
// only_allow_merge_if_pipeline_succeeds with only the cheap jobs run.
const readyGate = "ci:ready";
const gatedByReady = new Set(["light:verify", "light:delivery", "light:site-build"]);
// GitLab #2595: the whole-tree gate tests and the effectiveness digest run on every merge-request push, before
// ci:ready, so they never wait for it. Merge requests only: main's light:verify runs the same files in the full suite.
const pushGates = new Set(["light:push-gates", "light:push-digest"]);
// Jobs routed to the 1 CPU / 1200m owned-light runner (GitLab #1481); everything else keeps default.tags.
const lightRunnerJobs = new Set(["ci:migration-contract", "ci:ready", "policy:disclosure-and-conditional-scans", "light:site-build", "light:runtime-freshness", "light:push-gates", "schedule:freshness"]);
// Test-stage jobs start with the pipeline, not behind the validate stage (GitLab #1492); none consumes a validate artifact.
// schedule:coverage-light (GitLab #1121) also starts at once: it measures beside light:verify, not after it.
const noStageWait = new Set(["ci:ready", "light:verify", "light:delivery", "policy:disclosure-and-conditional-scans", "light:site-build", "light:push-gates", "light:push-digest", "schedule:coverage-light", "schedule:semgrep-fixture-drift"]);
const globalVariables = { GIT_DEPTH: "0", PNPM_STORE_DIR: "$CI_PROJECT_DIR/node_modules/.cache/pnpm" };
const setup = ["ci/gitlab/bootstrap-runtime.sh", "export COREPACK_HOME=/opt/harvey-corepack", "corepack enable pnpm", "corepack prepare pnpm@11.1.3 --activate", 'test "$(realpath "$(command -v yarn)")" = /opt/yarn-v1.22.22/bin/yarn', 'test "$(yarn --version)" = 1.22.22', "ci/gitlab/prepare-unprivileged.sh", 'ci/gitlab/run-unprivileged.sh pnpm config set store-dir "$PNPM_STORE_DIR"', 'ci/gitlab/run-unprivileged.sh git config --global url."https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.com/harvieux-enterprises-group/ci-infrastructure.git".insteadOf "https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git"', "MALLOC_MMAP_THRESHOLD_=65536 ci/gitlab/run-unprivileged.sh pnpm install --frozen-lockfile"];
// A stable key, not the lockfile hash: a lockfile change must restore the previous store, not start empty (GitLab #1523).
const cache = { key: "pnpm-store", paths: ["node_modules/.cache/pnpm/"], policy: "pull-push" };
// GitLab #1809: a job that sources the mechanical-binaries installer also keeps the assets it downloads
// (checksum-verified by the script before every use), keyed on the two files that pin them.
const binariesCache = {
  key: { files: ["ci/gitlab/install-mechanical-binaries.sh", "ci/gitlab/fetch-release-asset.sh"], prefix: "mechanical-binaries" },
  paths: [".harvey-tools/downloads/"], policy: "pull-push",
};
const sourcesMechanicalBinaries = (script) => script.some((entry) => /^source ci\/gitlab\/install-mechanical-binaries\.sh$/m.test(entry));
const deployNeeds = [
  { job: "ci:migration-contract" }, { job: "light:verify" }, { job: "light:delivery" },
  { job: "policy:disclosure-and-conditional-scans" }, { job: "light:site-build", optional: true },
];
const artifact = (expire_in, paths) => ({ when: "always", expire_in, paths });
const extras = {
  // GitLab #1688: the generated verification artifacts (census, census diff, test-deps manifest) are
  // never committed; main's full run publishes the manifest here for merge-request pipelines to fetch.
  // GitLab #2375: one light:verify at a time across the project, independent of the runners' limits.
  "light:verify": { artifacts: artifact("3 days", [".harvey-verify/"]), resource_group: "light-verify" },
  "ci:ready": { before_script: [], cache: [] },
  "light:delivery": { before_script: [...setup, "pnpm exec playwright install-deps chromium"], artifacts: artifact("7 days", [".report-pdf-acceptance/"]) },
  "security:semgrep-ast": { artifacts: artifact("30 days", ["semgrep.sarif"]) },
  "heavy:cli": {
    timeout: "30m", parallel: { matrix: [{ SHARD: ["1", "2", "3", "4", "5"] }] },
    artifacts: artifact("14 days", ["test-results/", ".vitest-heavy-shard-*.json", ".liveness-heavy-shard-*.receipt", ".heavy-shard-*.provenance.json"]),
  },
  "heavy:calibration-and-recall": {
    timeout: "30m", artifacts: artifact("14 days", [".vitest-shared-sources.json", ".liveness-scored-source-gates.receipt", ".scored-source-gates.provenance.json"]),
  },
  "heavy:conservation": { timeout: "30m" },
  // GitLab #2595: a bound on the push-time gates, so a hung vitest cannot hold an owned-light slot for the default hour.
  "light:push-gates": { timeout: "30m" },
  "light:push-digest": { timeout: "30m" },
  "heavy:render-fidelity": { timeout: "20m", artifacts: artifact("14 days", [".render-fidelity/"]) },
  // GitLab #1867: the real Cypress and WebdriverIO journey cases. Root installs the browsers' Linux libraries and Cypress's
  // newer libstdc++ after the shared setup (ci/gitlab/install-journey-runner-libs.sh); a second cache holds the Cypress binary, Chrome for Testing, the npm cache and the fixtures' modules.
  "heavy:journey-runners": {
    timeout: "20m",
    before_script: [...setup, "ci/gitlab/install-journey-runner-libs.sh"],
    cache: [cache, { key: "journey-runners", paths: [".journey-runners/"], policy: "pull-push" }],
  },
  "heavy:dry-run-drift": { timeout: "20m", artifacts: artifact("14 days", [".dry-run-regen/"]) },
  // The two jobs with a service: the runner allowlists exactly this privileged dind-rootless image.
  "heavy:prisma-cli-e2e": {
    timeout: "20m", artifacts: artifact("14 days", [".vitest-prisma-cli.json"]),
    services: [{ name: "docker:28.5.1-dind-rootless", alias: "docker" }],
    variables: { ...globalVariables, DOCKER_HOST: "tcp://docker:2375", DOCKER_TLS_CERTDIR: "", HARVEY_DOCKER_PUBLISH_ADDRESS: "0.0.0.0" },
  },
  // GitLab #887: the live-tier corpus gate stands its Supabase stack up inside the same dind service
  // and connects to it at the service alias.
  "heavy:connected": {
    timeout: "30m",
    services: [{ name: "docker:28.5.1-dind-rootless", alias: "docker" }],
    variables: { ...globalVariables, DOCKER_HOST: "tcp://docker:2375", DOCKER_TLS_CERTDIR: "", HARVEY_CONNECTED_DB_HOST: "docker" },
  },
  "manual:osv-staleness": { artifacts: artifact("14 days", ["osv-staleness.log"]) },
  "schedule:freshness": { artifacts: artifact("30 days", ["osv-staleness.log", "runtime-feed-staleness.log"]) },
  // GitLab #1036: the daily live-OSV observation keeps its receipt and the live-built family for the refresh-rate series.
  "schedule:dry-run-advisory": { timeout: "20m", artifacts: artifact("30 days", [".dry-run-advisory/"]) },
  // GitLab #1121: every coverage artifact (raw map, summary, LCOV, HTML, receipt, ratchet report) under a head-named archive.
  "schedule:coverage-light": { timeout: "60m", artifacts: { name: "coverage-light-$CI_COMMIT_SHORT_SHA", ...artifact("30 days", ["coverage/"]) } },
  "schedule:semgrep-fixture-drift": { timeout: "20m" },
  "dependency:renovate": { image: "renovate/renovate:44.88.0@sha256:3fd0987719c6c7a59c5e6d74f77735b6f3e1d1f657a8208c83bdf0935e94cf84", tags: ["owned-build-4g"], before_script: [], cache: [], environment: { name: "dependency-maintenance", action: "verify" } },
  "macos:arm64-capability-preflight": { image: undefined, tags: ["harvey-macos-arm64"], before_script: [], cache: [] },
  // GitLab #2456: the macOS sandbox tests, on the same shell runner tag, weekly on main.
  "macos:sandbox-tests": { image: undefined, tags: ["harvey-macos-arm64"], before_script: [], cache: [], timeout: "45m", artifacts: artifact("30 days", [".macos-sandbox-tests/"]) },
  "deploy:production": {
    image: undefined, tags: ["harvey-production"], before_script: [], cache: [], resource_group: "harvey-production",
    environment: { name: "production", url: "https://harvey-qa.com" }, needs: deployNeeds,
    manual_confirmation: "Deploy this exact default-branch commit to Harvey production?",
  },
};
const executionKeys = ["stage", "image", "tags", "interruptible", "before_script", "script", "after_script", "cache", "variables", "timeout", "parallel", "artifacts", "resource_group", "environment", "needs", "manual_confirmation", "services"];
const rawJobKeys = new Set([...executionKeys, "extends", "inherit", "rules", "when", "allow_failure"]);
const defaultKeys = new Set(["image", "tags", "interruptible", "before_script", "after_script", "cache", "artifacts"]);
const globalKeys = new Set(["workflow", "stages", "variables", "default"]);
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
function fail(message) { throw new Error(message); }
function keys(value, allowed, label) {
  if (!object(value)) fail(`${label} must be a mapping`);
  for (const key of Object.keys(value)) if (!allowed.has(key)) fail(`${label} uses unsupported key ${key}`);
}
function equal(actual, expected, label) {
  if (!isDeepStrictEqual(actual, expected)) fail(`${label} differs from the reviewed effective execution contract`);
}
function merge(base, override) {
  if (!object(base) || !object(override)) return globalThis.structuredClone(override);
  const result = { ...base };
  for (const [key, value] of Object.entries(override)) {
    if (["__proto__", "constructor", "prototype"].includes(key)) fail(`unsupported mapping key ${key}`);
    result[key] = merge(result[key], value);
  }
  return result;
}
function inherited(selection, available, label) {
  if (selection === undefined || selection === true) return available;
  if (selection === false) return {};
  if (!Array.isArray(selection) || selection.some((key) => typeof key !== "string" || !Object.hasOwn(available, key))) fail(`${label} has an unsupported inheritance selection`);
  return Object.fromEntries(selection.map((key) => [key, available[key]]));
}

// Extends reverse-deep-merges maps; arrays replace. Defaults copy only missing
// keywords after the complete parent chain has resolved, never into each parent.
export function resolveJobs(config) {
  if (!object(config)) fail("GitLab configuration must be a mapping");
  keys(config.default ?? {}, defaultKeys, "default");
  const names = Object.keys(config).filter((name) => !globalKeys.has(name));
  for (const name of names) keys(config[name], rawJobKeys, name);
  const resolved = new Map();
  const depths = new Map();
  function resolve(name, ancestry = []) {
    if (!names.includes(name)) fail(`unknown extends target ${name}`);
    if (ancestry.includes(name) || ancestry.length > 11) fail(`invalid extends chain ${[...ancestry, name].join(" -> ")}`);
    if (resolved.has(name)) return resolved.get(name);
    const raw = config[name];
    const parents = raw.extends === undefined ? [] : Array.isArray(raw.extends) ? raw.extends : [raw.extends];
    let job = {};
    let depth = 0;
    for (const parent of parents) {
      if (typeof parent !== "string") fail(`${name} extends must name local jobs`);
      job = merge(job, resolve(parent, [...ancestry, name]));
      depth = Math.max(depth, 1 + depths.get(parent));
    }
    if (depth > 11) fail(`invalid extends chain: ${name} exceeds 11 levels`);
    const own = { ...raw }; delete own.extends;
    job = merge(job, own);
    resolved.set(name, job);
    depths.set(name, depth);
    return job;
  }
  // Validate even unused templates rather than accepting dead, unexamined syntax.
  for (const name of names) resolve(name);
  const jobs = new Map();
  for (const name of names.filter((entry) => !entry.startsWith("."))) {
    const job = globalThis.structuredClone(resolved.get(name));
    keys(job.inherit ?? {}, new Set(["default", "variables"]), `${name}.inherit`);
    for (const [key, value] of Object.entries(inherited(job.inherit?.default, config.default ?? {}, name))) {
      if (!Object.hasOwn(job, key)) job[key] = globalThis.structuredClone(value);
    }
    job.variables = merge(inherited(job.inherit?.variables, config.variables ?? {}, name), job.variables ?? {});
    delete job.inherit;
    job.stage ??= "test";
    job.before_script ??= [];
    job.after_script ??= [];
    jobs.set(name, job);
  }
  return jobs;
}

const atomDomains = {
  CI_PIPELINE_SOURCE: sources,
  CI_COMMIT_REF_PROTECTED: ["true", "false", ""],
  HARVEY_RUN_JOB: ["", ...Object.values(selectors), "unknown"],
  HARVEY_DEPLOY: ["", "true", "false"],
  HARVEY_SCHEDULE_KIND: ["", "dependencies", "freshness", "heavy", "connected", "light", "macos-sandbox", "unknown"],
};
function compileCondition(expression) {
  if (typeof expression !== "string") fail("rule condition must be a string");
  const tokens = []; const token = /\s*(\$[A-Z_]+|"[^"\\]*"|==|&&|\|\||\(|\))/y;
  let offset = 0;
  while (offset < expression.trimEnd().length) {
    token.lastIndex = offset;
    const match = token.exec(expression);
    if (!match) fail(`unsupported rule expression: ${expression}`);
    tokens.push(match[1]); offset = token.lastIndex;
  }
  let index = 0;
  function primary() {
    if (tokens[index] === "(") {
      index++; const inside = or();
      if (tokens[index++] !== ")") fail(`unbalanced rule expression: ${expression}`);
      return inside;
    }
    const left = tokens[index++]; const operator = tokens[index++]; const right = tokens[index++];
    if (operator !== "==" || !left?.startsWith("$") || !right) fail(`unsupported comparison: ${expression}`);
    if (left === "$CI_COMMIT_BRANCH" && right === "$CI_DEFAULT_BRANCH") return (vars) => vars.CI_COMMIT_BRANCH === vars.CI_DEFAULT_BRANCH;
    const name = left.slice(1);
    if (!right.startsWith('"') || !atomDomains[name]?.includes(JSON.parse(right))) fail(`comparison lies outside the finite event contract: ${expression}`);
    const literal = JSON.parse(right);
    return (vars) => vars[name] === literal;
  }
  function and() {
    let value = primary();
    while (tokens[index] === "&&") { index++; const left = value; const right = primary(); value = (vars) => left(vars) && right(vars); }
    return value;
  }
  function or() {
    let value = and();
    while (tokens[index] === "||") { index++; const left = value; const right = and(); value = (vars) => left(vars) || right(vars); }
    return value;
  }
  const condition = or();
  if (index !== tokens.length) fail(`unconsumed rule expression: ${expression}`);
  return condition;
}
function blocking(value, label) {
  // GitLab supports exit_codes objects, but every permitted exit code would open
  // a success path through a required gate. No allow-failure variant is allowed.
  if (value !== undefined && value !== false) fail(`${label} must block every failure`);
}
function when(value, label) {
  if (value !== undefined && !["on_success", "manual", "never"].includes(value)) fail(`${label} uses unsupported when ${String(value)}`);
}
function compileRules(rules, job, name) {
  if (!Array.isArray(rules) || !rules.length) fail(`${name} must have effective rules`);
  blocking(job.allow_failure, name); when(job.when, name);
  const compiled = rules.map((rule) => {
    keys(rule, new Set(["if", "changes", "when", "allow_failure", ...(name === "workflow" ? ["auto_cancel"] : [])]), `${name}.rule`);
    if (rule.auto_cancel !== undefined) {
      keys(rule.auto_cancel, new Set(["on_new_commit"]), `${name}.rule.auto_cancel`);
      if (rule.auto_cancel.on_new_commit !== "none") fail(`${name}.rule.auto_cancel.on_new_commit must be none`);
    }
    blocking(rule.allow_failure, `${name}.rule`); when(rule.when, `${name}.rule`);
    if (rule.changes !== undefined) {
      if (!Object.hasOwn(changeDomains, name) || !Array.isArray(rule.changes)) fail(`${name} has unreviewed change paths`);
      equal([...rule.changes].sort(), [...changeDomains[name]].sort(), `${name} change domains`);
    }
    return { ...rule, condition: rule.if === undefined ? () => true : compileCondition(rule.if) };
  });
  return (vars, path) => {
    for (const rule of compiled) {
      if (!rule.condition(vars)) continue;
      if (rule.changes && ["push", "merge_request_event"].includes(vars.CI_PIPELINE_SOURCE) && !changedIn(changeDomains[name], path)) continue;
      const defaultFailure = rule.when === "manual" ? false : job.when === "manual";
      return { autoCancel: rule.auto_cancel?.on_new_commit, when: rule.when ?? job.when ?? "on_success", allowFailure: rule.allow_failure ?? job.allow_failure ?? defaultFailure };
    }
    return { when: "never", allowFailure: false };
  };
}
// A `dir/**/*` glob matches every path under dir/; any other entry matches exactly one path.
function changedIn(domain, path) {
  return path !== null && domain.some((glob) => (glob.endsWith("/**/*") ? path.startsWith(glob.slice(0, -"**/*".length)) : path === glob));
}
const siteChanged = (path) => changedIn(sitePaths, path);
function stageFor(name) {
  if (name === "ci:migration-contract") return "validate";
  if (automatic.has(name) || Object.hasOwn(changeDomains, name) || name === readyGate || pushGates.has(name)) return "test";
  if (name.startsWith("heavy:") || name === "security:semgrep-ast") return "heavy";
  return name === "deploy:production" ? "deploy" : "campaign";
}
export function validateEffectivePipeline(config, scripts) {
  equal(config.stages, stages, "stage order");
  equal(config.variables, globalVariables, "global variables");
  keys(config.workflow, new Set(["rules"]), "workflow");
  const jobs = resolveJobs(config);
  equal([...jobs.keys()].sort(), [...scripts.keys()].sort(), "destination job population");
  const evaluators = new Map();
  for (const [name, job] of jobs) {
    const expected = {
      stage: stageFor(name), image: "node:24.19.0-bookworm", tags: lightRunnerJobs.has(name) ? ["owned-light"] : ["owned-linux", "linux", "docker"],
      interruptible: automatic.has(name) || Object.hasOwn(changeDomains, name) || name === readyGate || pushGates.has(name), before_script: setup,
      script: scripts.get(name), after_script: [], cache, variables: globalVariables, ...extras[name],
    };
    if (sourcesMechanicalBinaries(scripts.get(name))) expected.cache = [cache, binariesCache];
    if (noStageWait.has(name)) expected.needs = gatedByReady.has(name) ? [{ job: readyGate, optional: true }] : [];
    for (const key of executionKeys) equal(job[key], expected[key], `${name}.${key}`);
    evaluators.set(name, compileRules(job.rules, job, name));
  }
  const workflow = compileRules(config.workflow.rules, {}, "workflow");
  const pathCases = [null, "site/index.ts", "site/components/button.tsx", "src/index.ts", "src/nested/check.ts", "ci/gitlab/check.mjs", ...sitePaths.filter((path) => !path.includes("*")), ...runtimePaths, "src/scan/runtime-version.test.ts", "docs/unrelated.md", "site-other/file.ts"];
  let scenarios = 0;
  for (const defaultBranch of ["main", "trunk"]) for (const source of sources) for (const branch of [defaultBranch, "topic", ""]) {
    for (const protectedRef of atomDomains.CI_COMMIT_REF_PROTECTED) for (const selector of atomDomains.HARVEY_RUN_JOB) for (const deploy of atomDomains.HARVEY_DEPLOY) for (const scheduleKind of atomDomains.HARVEY_SCHEDULE_KIND) for (const path of pathCases) {
      const vars = { CI_DEFAULT_BRANCH: defaultBranch, CI_PIPELINE_SOURCE: source, CI_COMMIT_BRANCH: source === "merge_request_event" ? "" : branch, CI_COMMIT_REF_PROTECTED: protectedRef, HARVEY_RUN_JOB: selector, HARVEY_DEPLOY: deploy, HARVEY_SCHEDULE_KIND: scheduleKind };
      const defaultRef = vars.CI_COMMIT_BRANCH === defaultBranch;
      const selected = ["web", "api"].includes(source);
      const scheduled = source === "schedule";
      // Only the six reviewed schedule kinds may run; every other schedule is inert.
      const admitted = scheduled ? ["dependencies", "freshness", "heavy", "connected", "light", "macos-sandbox"].includes(scheduleKind) : (source === "merge_request_event" || defaultRef || selected);
      const label = `${source}/${vars.CI_COMMIT_BRANCH}/${defaultBranch}/${protectedRef}/${selector}/${deploy}/${scheduleKind}/${path}`;
      const actualWorkflow = workflow(vars, path);
      if ((actualWorkflow.when !== "never") !== admitted || actualWorkflow.allowFailure) fail(`workflow first-match mismatch: ${label}`);
      // GitLab #1740: only scheduled and API pipelines opt out of redundant-pipeline auto-cancel, whatever the branch.
      if (admitted && actualWorkflow.autoCancel !== (scheduled || source === "api" ? "none" : undefined)) fail(`workflow auto-cancel mismatch: ${label}`);
      scenarios++;
      if (!admitted) continue;
      const automaticEvent = source === "merge_request_event" || (defaultRef && !scheduled);
      const outcomes = new Map();
      for (const [name, evaluate] of evaluators) {
        let expected = "never";
        if (automatic.has(name) && automaticEvent) expected = "on_success";
        // GitLab #2375: blocking manual on every merge request, absent everywhere else.
        if (name === readyGate && source === "merge_request_event") expected = "manual";
        // GitLab #2595: the push-time gates run on every merge-request push and nowhere else.
        if (pushGates.has(name) && source === "merge_request_event") expected = "on_success";
        if (name === "light:site-build" && automaticEvent && (!["push", "merge_request_event"].includes(source) || siteChanged(path))) expected = "on_success";
        // Merge requests only, and only those touching the runtime table or its check (#1503 ruling (c)).
        if (name === "light:runtime-freshness" && source === "merge_request_event" && changedIn(runtimePaths, path)) expected = "on_success";
        // GitLab #1613: the weekly full light suite, on main only, from its own schedule kind.
        if (name === "light:verify" && scheduled && scheduleKind === "light" && defaultRef) expected = "on_success";
        if (name === "schedule:freshness" && scheduled && scheduleKind === "freshness" && defaultRef) expected = "on_success";
        // GitLab #1036: the live-OSV measurement against the dry-run's pinned snapshot rides the same daily schedule.
        if (name === "schedule:dry-run-advisory" && scheduled && scheduleKind === "freshness" && defaultRef) expected = "on_success";
        // GitLab #1121: the coverage ratchet rides the weekly light schedule beside light:verify, on main only.
        if (name === "schedule:coverage-light" && scheduled && scheduleKind === "light" && defaultRef) expected = "on_success";
        // GitLab #1676: the full Semgrep corpus drift rebuild rides the same weekly light schedule, on main only.
        if (name === "schedule:semgrep-fixture-drift" && scheduled && scheduleKind === "light" && defaultRef) expected = "on_success";
        if (name === "heavy:cli" && scheduled && scheduleKind === "heavy" && defaultRef) expected = "on_success";
        // GitLab #1041: the render-seam check over a real deliverable rides the same nightly schedule.
        if (name === "heavy:render-fidelity" && scheduled && scheduleKind === "heavy" && defaultRef) expected = "on_success";
        // GitLab #1867: the real-framework journey cases ride the same nightly heavy schedule, on main only.
        if (name === "heavy:journey-runners" && scheduled && scheduleKind === "heavy" && defaultRef) expected = "on_success";
        // GitLab #887: the live-tier corpus gate has a schedule kind of its own, on main only.
        if (name === "heavy:connected" && scheduled && scheduleKind === "connected" && defaultRef) expected = "on_success";
        if (selectors[name] === selector && selected) {
          if (name !== "dependency:renovate" && name !== "macos:arm64-capability-preflight" && name !== "macos:sandbox-tests") expected = "on_success";
          if ((name === "macos:arm64-capability-preflight" || name === "macos:sandbox-tests") && defaultRef) expected = "on_success";
          if (name === "dependency:renovate" && defaultRef && protectedRef === "true") expected = "on_success";
        }
        // GitLab #2456: the macOS sandbox tests have a schedule kind of their own, on main only.
        if (name === "macos:sandbox-tests" && scheduled && scheduleKind === "macos-sandbox" && defaultRef) expected = "on_success";
        if (name === "dependency:renovate" && scheduled && scheduleKind === "dependencies" && defaultRef && protectedRef === "true") expected = "on_success";
        if (name === "deploy:production" && selected && defaultRef && protectedRef === "true" && deploy === "true") expected = "manual";
        const actual = evaluate(vars, path); outcomes.set(name, actual);
        if (actual.when !== expected || actual.allowFailure) fail(`${name} first-match mismatch: expected blocking ${expected} for ${label}`);
      }
      if (outcomes.get("deploy:production").when !== "never") {
        for (const need of deployNeeds) {
          const gate = outcomes.get(need.job);
          const siteRequired = need.job !== "light:site-build" || !["push", "merge_request_event"].includes(source) || siteChanged(path);
          if ((siteRequired && gate.when !== "on_success") || gate.allowFailure || stages.indexOf(jobs.get(need.job).stage) >= stages.indexOf(jobs.get("deploy:production").stage)) fail(`deployment can bypass ${need.job}: ${label}`);
        }
      }
    }
  }
  return scenarios;
}

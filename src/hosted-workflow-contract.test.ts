// GitLab #2725: each job of the hosted workflow (.github/workflows/ci.yml) repeats the body of the GitLab job it
// mirrors (.gitlab-ci.yml), and nothing held the two together: a change to one host's gate commands left the
// other host running the old ones, and a hosted job could stay green without running its command at all.
//
// This is the contract, read from both files on every run:
//   1. Every hosted job is named in MIRRORS and every row names a hosted job and a GitLab job that exist.
//   2. The command the hosted job runs equals the command the GitLab job runs, line for line, after the
//      DOCUMENTED differences are taken out, each of which is written below and holds only as long as the
//      file still has the shape it describes:
//        - GitLab's memory readout around the command (sampler, `|| status=$?`, report) is absent on GitHub
//          (ci.yml header: the readout is sized for the owned runners). The GitLab side must still have that
//          exact frame, so a changed frame reads as drift, not as a pass.
//        - `$AS_NODE` is the hosted spelling of `ci/gitlab/run-unprivileged.sh`.
//        - light:push-digest's merge-request base arrives from GitHub's own base through an env prefix.
//        - light:runtime-freshness starts on a `changes:` rule on GitLab; the hosted job always starts and
//          decides from `git diff` over the same paths inside its heredoc, printing SKIPPED otherwise.
//        - light:delivery's `before_script` extra (browser libraries) is a step of its own on GitHub.
//   3. The hosted job passes only by running its command: the step exists once, has no `if`, no
//      `continue-on-error`, no `|| true`, runs under the same bash flags as GitLab's heredoc, follows the
//      checkout and the prepare action, and the job has no `if` or `continue-on-error` beyond the rows below.
//   4. The prepare action carries every line of GitLab's `default: before_script` verbatim, or through the one
//      written substitution for it, so the runtime a job gets stays in step too.
//   5. Every GitLab job that starts on its own on a merge request or on main (including one a `changes:` rule
//      filters) has a hosted mirror or a reasoned entry in AUTOMATIC_EXCLUSIONS, so a job added on GitLab
//      without a hosted counterpart fails here (the gap that first missed runtime-freshness, 518-R1-1).
// Rows are checked against both files, so removing a GitLab line or adding one fails here, whichever host moved.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse, stringify } from "yaml";
import { jobStart } from "./scored-gates.js";

interface Mirror {
  readonly hosted: string;
  readonly gitlab: string;
  /** The hosted step that runs the command. */
  readonly step: string;
  /** The job's reviewed timeout-minutes. */
  readonly timeout: number;
  /** The env assignment the hosted run may carry before `$AS_NODE`, which GitLab's job gets from the pipeline. */
  readonly env?: string;
  /** The only `if:` the hosted job may carry, and why. */
  readonly jobIf?: string;
  /** The hosted run decides from `git diff` over GitLab's `rules: changes:` paths, and prints SKIPPED when none changed. */
  readonly diffGuard?: boolean;
}

/** Automatic GitLab jobs with no hosted job, each with where it is tracked. None today. */
const AUTOMATIC_EXCLUSIONS: ReadonlyMap<string, string> = new Map();

const MIRRORS: readonly Mirror[] = [
  { hosted: "verify", gitlab: "light:verify", step: "pnpm verify", timeout: 75 },
  { hosted: "migration-contract", gitlab: "ci:migration-contract", step: "Migration contract", timeout: 20 },
  { hosted: "policy", gitlab: "policy:disclosure-and-conditional-scans", step: "Disclosure venue and conditional scans", timeout: 20 },
  { hosted: "site-build", gitlab: "light:site-build", step: "Site build", timeout: 30 },
  {
    hosted: "runtime-freshness",
    gitlab: "light:runtime-freshness",
    step: "Runtime feed freshness",
    timeout: 20,
    jobIf: "github.event_name == 'pull_request' || startsWith(github.ref, 'refs/heads/gh-ci/')",
    diffGuard: true,
  },
  { hosted: "delivery", gitlab: "light:delivery", step: "Shipping HTML and PDF acceptance", timeout: 45 },
  {
    hosted: "push-gates",
    gitlab: "light:push-gates",
    step: "Whole-tree gate tests",
    timeout: 30,
    jobIf: "github.event_name == 'pull_request' || startsWith(github.ref, 'refs/heads/gh-ci/')",
  },
  {
    hosted: "push-digest",
    gitlab: "light:push-digest",
    step: "Effectiveness digest",
    timeout: 30,
    env: 'CI_MERGE_REQUEST_DIFF_BASE_SHA="$HARVEY_TEST_SELECTION_BASE"',
    jobIf: "github.event_name == 'pull_request' || startsWith(github.ref, 'refs/heads/gh-ci/')",
  },
];

/** light:delivery's `before_script` line beyond the default, and the hosted step that carries it. */
const DELIVERY_EXTRA = { gitlab: "pnpm exec playwright install-deps chromium", hostedStep: "Browser system libraries" };

/** GitLab `default: before_script` lines the prepare action spells differently, with the spelling it uses. */
const BEFORE_SCRIPT_SUBSTITUTIONS: ReadonlyMap<string, string> = new Map([
  ['ci/gitlab/run-unprivileged.sh pnpm config set store-dir "$PNPM_STORE_DIR"', 'ci/gitlab/run-unprivileged.sh pnpm config set store-dir "$PWD/node_modules/.cache/pnpm"'],
  [
    'ci/gitlab/run-unprivileged.sh git config --global url."https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.com/harvieux-enterprises-group/ci-infrastructure.git".insteadOf "https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git"',
    'ci/gitlab/run-unprivileged.sh git config --global url."https://github.com/john-harveyqa/ci-infrastructure.git".insteadOf "https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git"',
  ],
]);

const HEREDOC = /^[^\n]*?\bbash (-\S+ pipefail|-\S+) <<'(\w+)'\n([\s\S]*?)\n\s*\2\s*$/;
const MEMORY_SAMPLE = [`peak_file=$(mktemp)`, `ci/gitlab/cgroup-memory-readout.sh sample "$peak_file" &`, `sampler=$!`, `status=0`];
const AS_NODE_PREFIX = "env -u GITHUB_OUTPUT -u GITHUB_ENV -u GITHUB_PATH -u GITHUB_STATE -u GITHUB_STEP_SUMMARY ci/gitlab/run-unprivileged.sh";

const CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9";
/** The reviewed top-level keys of the hosted workflow other than `jobs`; any other key, or another value, is unreviewed. */
const WORKFLOW_SHAPE: Readonly<Record<string, unknown>> = {
  name: "ci",
  on: { push: { branches: ["main", "gh-ci/**"] }, pull_request: null, workflow_dispatch: null },
  permissions: { contents: "read" },
  concurrency: { group: "ci-${{ github.ref }}", "cancel-in-progress": "${{ github.event_name == 'pull_request' }}" },
  defaults: { run: { shell: "bash" } },
  env: { AS_NODE: AS_NODE_PREFIX },
};
/** The reviewed prepare action, apart from its script text (which the before_script check reads). */
const ACTION_SHAPE = {
  name: "Prepare the Harvey runtime",
  description: "Runtime packages, pinned pnpm, the unprivileged user, the frozen install and the comparison base.",
  using: "composite",
  stepKeys: ["env", "run", "shell"],
  shell: "bash",
  env: { PR_BASE_SHA: "${{ github.event.pull_request.base.sha }}", PUSH_BEFORE: "${{ github.event.before }}" },
};

/** JSON with sorted keys, so two values compare by content and not by the order a file lists them in. */
function canon(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canon).join(",")}]`;
  if (isMapping(value)) return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canon(value[k])}`).join(",")}}`;
  return JSON.stringify(value) ?? "undefined";
}

/** Keys of `actual` the reviewed shape does not list, then whether the rest differs: an unknown key fails until it is reviewed and added here. */
function shapeDifference(actual: unknown, expected: Record<string, unknown>): string | undefined {
  if (!isMapping(actual)) return "is not a mapping";
  const unknown = Object.keys(actual).filter((k) => !(k in expected));
  if (unknown.length > 0) return `has unreviewed key(s) ${unknown.join(", ")}`;
  for (const [k, v] of Object.entries(expected)) {
    if (canon(actual[k]) !== canon(v)) return `differs from the reviewed shape at \`${k}\``;
  }
  return undefined;
}

type Mapping = Record<string, unknown>;
const isMapping = (value: unknown): value is Mapping => value !== null && typeof value === "object" && !Array.isArray(value);
const lines = (text: string): string[] => text.split("\n").map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
/** `a && b` and two lines are the same commands in the same order; the subshell parentheses GitLab writes are not a command. */
const commands = (core: string[]): string[] => core.flatMap((l) => l.replace(/^\((.*)\)$/, "$1").split(" && "));

interface GitlabCore {
  readonly flags: string;
  readonly commands: string[];
  readonly problems: string[];
}

/** The commands a GitLab job runs, with the memory readout frame removed when (and only when) it is exactly the documented one. */
function gitlabCore(job: string, spec: Mapping): GitlabCore {
  const problems: string[] = [];
  const script = Array.isArray(spec.script) ? spec.script : [];
  const entry = script[0];
  const heredoc = script.length === 1 && typeof entry === "string" ? HEREDOC.exec(entry) : null;
  if (!heredoc || !entry.startsWith("ci/gitlab/run-unprivileged.sh bash ")) {
    return { flags: "", commands: [], problems: [`${job}: its script is no longer one \`ci/gitlab/run-unprivileged.sh bash -euo pipefail <<'TAG'\` entry, which the hosted job mirrors`] };
  }
  let body = lines(heredoc[3]!);
  if (body[0] === MEMORY_SAMPLE[0]) {
    const tail = [`kill "$sampler" || true`, `ci/gitlab/cgroup-memory-readout.sh report ${job} "$peak_file" "$status"`, `exit "$status"`];
    const framed = MEMORY_SAMPLE.every((l, i) => body[i] === l) && tail.every((l, i) => body[body.length - 3 + i] === l);
    const inner = body.slice(4, body.length - 3);
    if (!framed || inner.length === 0 || !inner[inner.length - 1]!.endsWith(" || status=$?")) {
      problems.push(`${job}: the memory readout around its command no longer has the documented frame, so what the hosted job should mirror is unclear`);
      return { flags: heredoc[1]!, commands: [], problems };
    }
    inner[inner.length - 1] = inner[inner.length - 1]!.slice(0, -" || status=$?".length);
    body = inner;
  }
  return { flags: heredoc[1]!, commands: commands(body), problems };
}

interface Step {
  readonly name?: string;
  readonly run?: string;
  readonly uses?: string;
  readonly if?: unknown;
  readonly "continue-on-error"?: unknown;
  readonly with?: Mapping;
}

/** Every way the contract finds the three files out of step, one sentence each. Empty when they agree. */
function contractProblems(gitlabText: string, hostedText: string, actionText: string, mirrors: readonly Mirror[] = MIRRORS): string[] {
  const problems: string[] = [];
  const gitlab = parse(gitlabText) as Mapping;
  const hosted = parse(hostedText) as Mapping;
  const action = parse(actionText) as Mapping;
  const jobs = isMapping(hosted.jobs) ? hosted.jobs : {};
  const image = (gitlab.default as Mapping | undefined)?.image;

  const on = isMapping(hosted.on) ? Object.keys(hosted.on) : [];
  for (const event of ["push", "pull_request"]) if (!on.includes(event)) problems.push(`hosted workflow does not run on ${event}`);
  for (const key of Object.keys(hosted)) {
    if (key !== "jobs" && !(key in WORKFLOW_SHAPE)) problems.push(`hosted workflow has unreviewed top-level key ${key}: review it and add it to WORKFLOW_SHAPE`);
  }
  for (const [key, expected] of Object.entries(WORKFLOW_SHAPE)) {
    if (canon(hosted[key]) !== canon(expected)) problems.push(`hosted workflow \`${key}:\` is not the reviewed one (${key === "on" ? "exact triggers, main among the push branches, no paths or branches-ignore filter" : "a changed value can stop every job or run it without the wrapper"})`);
  }
  const asNode = isMapping(hosted.env) ? hosted.env.AS_NODE : undefined;
  if (asNode !== AS_NODE_PREFIX) problems.push(`hosted env.AS_NODE is \`${String(asNode)}\`, not the documented \`${AS_NODE_PREFIX}\``);

  for (const [name, spec] of Object.entries(gitlab)) {
    if (name.startsWith(".") || !isMapping(spec) || (spec.script === undefined && spec.extends === undefined && spec.trigger === undefined)) continue;
    const start = jobStart({ ".gitlab-ci.yml": gitlabText }, ".gitlab-ci.yml", name);
    if (typeof start === "string" || start.unreadable !== undefined) {
      problems.push(`GitLab job ${name} cannot be classified (${typeof start === "string" ? start : start.unreadable}), so whether it needs a hosted mirror is unknown: make it readable, or declare it`);
    } else if ((start.automatic || start.pathFiltered) && !mirrors.some((m) => m.gitlab === name) && !AUTOMATIC_EXCLUSIONS.has(name)) {
      problems.push(`GitLab job ${name} starts on its own on a merge request or main (or only when a \`changes:\` filter matches) and has no hosted mirror: add a MIRRORS row and a hosted job, or an AUTOMATIC_EXCLUSIONS entry naming where it is tracked`);
    }
  }
  for (const name of AUTOMATIC_EXCLUSIONS.keys()) {
    if (!isMapping(gitlab[name])) problems.push(`AUTOMATIC_EXCLUSIONS names GitLab job ${name}, which is gone`);
  }

  const actionShape = isMapping(action.runs) ? action.runs : {};
  const actionKeys = Object.keys(action).sort().join(",");
  const actionSteps = Array.isArray(actionShape.steps) ? (actionShape.steps as Mapping[]) : [];
  if (actionKeys !== "description,name,runs" || action.name !== ACTION_SHAPE.name || action.description !== ACTION_SHAPE.description) problems.push(`the prepare action's top-level keys or name are not the reviewed ones (${actionKeys})`);
  if (Object.keys(actionShape).sort().join(",") !== "steps,using" || actionShape.using !== ACTION_SHAPE.using) problems.push("the prepare action's `runs:` is not the reviewed `using: composite` with `steps:` only");
  if (actionSteps.length !== 1 || Object.keys(actionSteps[0]!).sort().join(",") !== ACTION_SHAPE.stepKeys.join(",") || actionSteps[0]!.shell !== ACTION_SHAPE.shell || canon(actionSteps[0]!.env) !== canon(ACTION_SHAPE.env)) {
    problems.push("the prepare action's step is not the reviewed one: exactly `shell: bash`, the two `env` values and `run`, with no other key");
  }

  for (const name of Object.keys(jobs)) {
    if (!mirrors.some((m) => m.hosted === name)) problems.push(`hosted job ${name} mirrors no GitLab job: add a row to MIRRORS or the job can drift unseen`);
  }

  for (const mirror of mirrors) {
    const at = `hosted job ${mirror.hosted} (GitLab ${mirror.gitlab})`;
    const job = jobs[mirror.hosted];
    const spec = gitlab[mirror.gitlab];
    if (!isMapping(job)) { problems.push(`${at}: the hosted job does not exist`); continue; }
    if (!isMapping(spec)) { problems.push(`${at}: the GitLab job does not exist`); continue; }

    const container = isMapping(job.container) ? job.container : {};
    if (container.image !== image) problems.push(`${at}: runs in image ${String(container.image)}, GitLab's default image is ${String(image)}`);
    if (job["continue-on-error"] !== undefined) problems.push(`${at}: sets continue-on-error, so it can pass whatever its command did`);
    if (job.if !== mirror.jobIf) problems.push(`${at}: job-level \`if\` is ${JSON.stringify(job.if)}, the row allows ${JSON.stringify(mirror.jobIf)}`);
    const jobShape = shapeDifference(job, { if: mirror.jobIf, "runs-on": "ubuntu-24.04", "timeout-minutes": mirror.timeout, container: { image, options: "--init" }, steps: job.steps });
    if (jobShape) problems.push(`${at}: the job ${jobShape}: a key the contract does not list (needs, env, shell, strategy, services, permissions, concurrency, working-directory, continue-on-error...) can stop the command from running or change what runs it`);

    const steps = (Array.isArray(job.steps) ? job.steps : []) as Step[];
    const preparedAt = steps.findIndex((s) => s.uses === "./.github/actions/prepare");
    const checkoutAt = steps.findIndex((s) => typeof s.uses === "string" && s.uses.startsWith("actions/checkout@"));
    if (checkoutAt !== 0 || steps[0]?.with?.["fetch-depth"] !== 0) problems.push(`${at}: its first step is not a full-history checkout`);
    if (preparedAt !== 1) problems.push(`${at}: its second step is not the prepare action`);
    const wanted: [string, Record<string, unknown>][] = [
      ["the full-history checkout", { uses: CHECKOUT, with: { "fetch-depth": 0, "persist-credentials": false } }],
      ["the prepare action", { uses: "./.github/actions/prepare" }],
      ...(mirror.hosted === "delivery" ? [[`step "${DELIVERY_EXTRA.hostedStep}"`, { name: DELIVERY_EXTRA.hostedStep, run: steps.find((x) => x.name === DELIVERY_EXTRA.hostedStep)?.run }] as [string, Record<string, unknown>]] : []),
      [`step "${mirror.step}"`, { name: mirror.step, run: steps.find((x) => x.name === mirror.step)?.run }],
      ...(mirror.hosted === "delivery"
        ? [["the artifact upload", { uses: UPLOAD, if: "always()", with: { name: "report-pdf-acceptance", path: steps[steps.length - 1]?.with?.path, "retention-days": 7, "if-no-files-found": "ignore" } }] as [string, Record<string, unknown>]]
        : []),
    ];
    if (steps.length !== wanted.length) problems.push(`${at}: has ${steps.length} steps, the reviewed job has ${wanted.length} (${wanted.map((w) => w[0]).join(", ")})`);
    for (const [i, [label, expected]] of wanted.entries()) {
      const difference = steps[i] === undefined ? "is missing" : shapeDifference(steps[i], expected);
      if (difference) problems.push(`${at}: step ${i}, ${label}, ${difference}: a key the contract does not list (env, shell, working-directory, if, continue-on-error...) can stop it from running or change what runs it`);
    }
    for (const [i, step] of steps.entries()) {
      const upload = typeof step.uses === "string" && step.uses.startsWith("actions/upload-artifact@");
      if (step["continue-on-error"] !== undefined) problems.push(`${at}: step ${i} sets continue-on-error`);
      if (step.if !== undefined && !(upload && step.if === "always()")) problems.push(`${at}: step ${i} has an \`if\` (${JSON.stringify(step.if)}), so it can be skipped`);
    }

    const core = gitlabCore(mirror.gitlab, spec);
    problems.push(...core.problems.map((p) => `${at}: ${p}`));
    const named = steps.filter((s) => s.name === mirror.step);
    if (named.length !== 1 || typeof named[0]!.run !== "string") {
      problems.push(`${at}: expected exactly one \`run\` step named "${mirror.step}", found ${named.length}`);
      continue;
    }
    if (steps.indexOf(named[0]!) <= preparedAt) problems.push(`${at}: step "${mirror.step}" does not follow the prepare action`);
    const run = named[0]!.run.trim();
    const heredoc = /^\$AS_NODE bash (-\S+(?: pipefail)?) <<'(\w+)'\n([\s\S]*?)\n\s*\2$/.exec(run);
    let ran: string[];
    if (heredoc) {
      if (heredoc[1] !== core.flags) problems.push(`${at}: its heredoc runs under bash ${heredoc[1]}, GitLab's under bash ${core.flags}`);
      ran = commands(lines(heredoc[3]!));
    } else {
      const prefix = mirror.env ? `${mirror.env} ` : "";
      if (!run.startsWith(`${prefix}$AS_NODE `) || run.includes("\n")) {
        problems.push(`${at}: step "${mirror.step}" is not \`${prefix}$AS_NODE <command>\` on one line (a run that skips the unprivileged wrapper or adds lines is a different job)`);
        continue;
      }
      ran = [run.slice(`${prefix}$AS_NODE `.length)];
    }
    if (/\|\|\s*(?:true|:)\b|;\s*true\b|\bset\s+\+e\b/.test(run)) problems.push(`${at}: step "${mirror.step}" swallows a failure (\`|| true\`, \`; true\` or \`set +e\`)`);
    let expected = core.commands;
    if (mirror.diffGuard) {
      const rules = Array.isArray(spec.rules) ? (spec.rules as Mapping[]) : [];
      const paths = rules.flatMap((r) => (Array.isArray(r.changes) ? (r.changes as string[]) : []));
      if (paths.length === 0) problems.push(`${at}: GitLab's job no longer starts on a \`changes:\` rule, so the documented diff guard has nothing to mirror`);
      expected = [
        `changed=$(git diff --name-only --no-renames "$HARVEY_TEST_SELECTION_BASE" HEAD -- ${paths.join(" ")})`,
        `if [[ -z "$changed" ]]; then`,
        `echo "runtime freshness: SKIPPED, not checked: this change touches neither the runtime table nor its check"`,
        `exit 0`,
        `fi`,
        `echo "runtime freshness: running, changed: \${changed//$'\\n'/, }"`,
        ...core.commands,
      ];
    }
    if (ran.join("\n") !== expected.join("\n")) {
      problems.push(`${at}: runs\n${ran.map((l) => `    ${l}`).join("\n")}\n  but GitLab runs\n${expected.map((l) => `    ${l}`).join("\n")}`);
    }

    if (mirror.hosted === "delivery") {
      const before = Array.isArray(spec.before_script) ? spec.before_script.filter((l): l is string => typeof l === "string") : [];
      const base = ((gitlab.default as Mapping | undefined)?.before_script ?? []) as string[];
      if (JSON.stringify(before) !== JSON.stringify([...base, DELIVERY_EXTRA.gitlab])) {
        problems.push(`${at}: GitLab's before_script is no longer the default plus \`${DELIVERY_EXTRA.gitlab}\``);
      }
      const extra = steps.filter((s) => s.name === DELIVERY_EXTRA.hostedStep);
      if (extra.length !== 1 || extra[0]!.run?.trim() !== `${DELIVERY_EXTRA.gitlab}` || steps.indexOf(extra[0]!) !== preparedAt + 1) {
        problems.push(`${at}: step "${DELIVERY_EXTRA.hostedStep}" is not exactly \`${DELIVERY_EXTRA.gitlab}\` right after the prepare action`);
      }
      const artifact = (spec.artifacts as Mapping | undefined)?.paths;
      const upload = steps.find((s) => typeof s.uses === "string" && s.uses.startsWith("actions/upload-artifact@"));
      const uploaded = upload?.with?.path;
      if (!Array.isArray(artifact) || artifact[0] !== uploaded) problems.push(`${at}: uploads ${String(uploaded)}, GitLab keeps ${JSON.stringify(artifact)}`);
    }
  }

  // The prepare action against the default before_script.
  const base = (((gitlab.default as Mapping | undefined)?.before_script ?? []) as unknown[]).filter((l): l is string => typeof l === "string");
  const composite = isMapping(action.runs) && Array.isArray(action.runs.steps) ? (action.runs.steps as Step[]) : [];
  const prepared = composite.flatMap((s) => (typeof s.run === "string" ? lines(s.run) : []));
  for (const line of base) {
    const wanted = BEFORE_SCRIPT_SUBSTITUTIONS.get(line) ?? line;
    if (!prepared.includes(wanted)) problems.push(`the prepare action lacks GitLab's default before_script line \`${wanted}\``);
  }
  for (const line of BEFORE_SCRIPT_SUBSTITUTIONS.keys()) {
    if (!base.includes(line)) problems.push(`BEFORE_SCRIPT_SUBSTITUTIONS names a GitLab line that is gone: \`${line}\``);
  }
  return problems;
}

const root = process.cwd();
const read = (file: string): string => readFileSync(join(root, file), "utf8");
const GITLAB = read(".gitlab-ci.yml");
const HOSTED = read(".github/workflows/ci.yml");
const ACTION = read(".github/actions/prepare/action.yml");

/** Replace exactly one occurrence, so a mutation that no longer applies fails the test instead of passing it. */
function mutate(text: string, from: string, to: string): string {
  expect(text.split(from).length - 1, `mutation target \`${from}\``).toBe(1);
  return text.replace(from, to);
}

describe("each hosted job is held to the GitLab job it mirrors (GitLab #2725)", () => {
  it("the real files agree", () => {
    expect(contractProblems(GITLAB, HOSTED, ACTION)).toEqual([]);
  });

  it("covers every hosted job and every row has both jobs, so the check has a population", () => {
    const jobs = Object.keys((parse(HOSTED) as Mapping).jobs as Mapping).sort();
    expect(jobs).toEqual(MIRRORS.map((m) => m.hosted).sort());
    expect(jobs.length).toBeGreaterThanOrEqual(8);
  });

  describe("a planted drift is reported, and only for the job it touches", () => {
    const cases: [string, (g: string, h: string, a: string) => [string, string, string], RegExp][] = [
      ["a gate line removed from a hosted job", (g, h, a) => [g, mutate(h, "          gate migration-contract-tests node --test ci/gitlab/validate-migration.test.mjs\n", ""), a], /hosted job migration-contract[^]*runs[^]*but GitLab runs/],
      ["a hosted gate command changed", (g, h, a) => [g, mutate(h, "gate conditional-scan tools/harvey-tsx", "gate conditional-scan-x tools/harvey-tsx"), a], /hosted job policy[^]*but GitLab runs/],
      ["a GitLab gate command changed", (g, h, a) => [mutate(g, "gate site-forms pnpm test:site-forms", "gate site-forms pnpm test:site-forms-v2"), h, a], /hosted job delivery[^]*but GitLab runs/],
      ["the GitLab command of a memory-framed job changed", (g, h, a) => [mutate(g, "ci/gitlab/run-push-time-gates.sh </dev/null || status=$?", "ci/gitlab/run-push-time-gates.sh --fast </dev/null || status=$?"), h, a], /hosted job push-gates[^]*but GitLab runs/],
      ["the GitLab memory frame no longer documented", (g, h, a) => [mutate(g, 'exit "$status"\n      HARVEY_CI_SCRIPT\n  # GitLab #1688', 'exit 0\n      HARVEY_CI_SCRIPT\n  # GitLab #1688'), h, a], /hosted job verify[^]*documented frame/],
      ["continue-on-error on the command step", (g, h, a) => [g, mutate(h, "      - name: pnpm verify\n", "      - name: pnpm verify\n        continue-on-error: true\n"), a], /hosted job verify[^]*continue-on-error/],
      ["an `if` that can skip the command step", (g, h, a) => [g, mutate(h, "      - name: Site build\n", "      - name: Site build\n        if: ${{ false }}\n"), a], /hosted job site-build[^]*can be skipped/],
      ["a failure swallowed with || true", (g, h, a) => [g, mutate(h, "run: $AS_NODE pnpm verify </dev/null", "run: $AS_NODE pnpm verify </dev/null || true"), a], /hosted job verify[^]*swallows a failure/],
      ["the command step deleted", (g, h, a) => [g, mutate(h, "      - name: Effectiveness digest\n        run: CI_MERGE_REQUEST_DIFF_BASE_SHA=\"$HARVEY_TEST_SELECTION_BASE\" $AS_NODE ci/gitlab/effectiveness-digest-gate.sh </dev/null\n", ""), a], /hosted job push-digest[^]*exactly one `run` step/],
      ["the unprivileged wrapper dropped", (g, h, a) => [g, mutate(h, "run: $AS_NODE ci/gitlab/run-push-time-gates.sh </dev/null", "run: ci/gitlab/run-push-time-gates.sh </dev/null"), a], /hosted job push-gates[^]*unprivileged wrapper/],
      ["heredoc bash flags weakened", (g, h, a) => [g, mutate(h, "          $AS_NODE bash -euo pipefail <<'HARVEY_CI_SCRIPT'\n          cd site", "          $AS_NODE bash -eu <<'HARVEY_CI_SCRIPT'\n          cd site"), a], /hosted job site-build[^]*heredoc runs under bash/],
      ["a job-level if added to a job that has none", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*job-level `if`/],
      ["a different image", (g, h, a) => [g, mutate(h, "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    container:\n      image: node:24.19.0-bookworm", "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    container:\n      image: node:24.20.0-bookworm"), a], /hosted job site-build[^]*image/],
      ["the diff guard's path list drifting from GitLab's changes rule", (g, h, a) => [mutate(g, "        - src/cli/runtime-feed-staleness.ts\n", "        - src/cli/runtime-feed-staleness.ts\n        - src/scan/runtime-extra.ts\n"), h, a], /hosted job runtime-freshness[^]*but GitLab runs/],
      ["the SKIPPED branch removed from the freshness job", (g, h, a) => [g, mutate(h, "            exit 0\n", "            true\n"), a], /hosted job runtime-freshness[^]*but GitLab runs/],
      ["a new automatic GitLab job with no hosted mirror", (g, h, a) => [`${g}\nlight:new-automatic:\n  extends: .automatic\n  stage: test\n  script:\n    - echo hi\n`, h, a], /GitLab job light:new-automatic starts on its own[^]*no hosted mirror/],
      ["a new path-filtered automatic GitLab job with no hosted mirror", (g, h, a) => [`${g}\nlight:new-filtered:\n  extends: .automatic\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      changes:\n        - src/**/*\n`, h, a], /GitLab job light:new-filtered starts on its own/],
      ["needs on a job that is skipped, so the dependent job is skipped with it (520-R1-2)", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    needs: push-gates\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*unreviewed key\(s\) needs/],
      ["main removed from the push branches", (g, h, a) => [g, mutate(h, '      - main\n      - "gh-ci/**"', '      - "gh-ci/**"'), a], /hosted workflow `on:` is not the reviewed one/],
      ["a paths filter on pull_request", (g, h, a) => [g, mutate(h, "  pull_request:\n  workflow_dispatch:", "  pull_request:\n    paths:\n      - nothing/**\n  workflow_dispatch:"), a], /hosted workflow `on:` is not the reviewed one/],
      ["job env setting AS_NODE to an empty string", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", '  policy:\n    env:\n      AS_NODE: ""\n    runs-on: ubuntu-24.04\n'), a], /hosted job policy[^]*unreviewed key\(s\) env/],
      ["job env setting AS_NODE to true", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", '  policy:\n    env:\n      AS_NODE: "true"\n    runs-on: ubuntu-24.04\n'), a], /hosted job policy[^]*unreviewed key\(s\) env/],
      ["step env setting AS_NODE to true", (g, h, a) => [g, mutate(h, "      - name: Site build\n", '      - name: Site build\n        env:\n          AS_NODE: "true"\n'), a], /hosted job site-build[^]*step 2[^]*unreviewed key\(s\) env/],
      ["a step shell override of `true {0}`", (g, h, a) => [g, mutate(h, "      - name: Site build\n", '      - name: Site build\n        shell: "true {0}"\n'), a], /hosted job site-build[^]*step 2[^]*unreviewed key\(s\) shell/],
      ["an unknown job key that no earlier check names (services)", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    services: {}\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*unreviewed key\(s\) services/],
      ["an unknown top-level workflow key", (g, h, a) => [g, mutate(h, "defaults:\n  run:\n    shell: bash\n", "defaults:\n  run:\n    shell: bash\n  # reviewed\nrun-name: x\n"), a], /unreviewed top-level key run-name/],
      ["a changed workflow permission", (g, h, a) => [g, mutate(h, "  contents: read\n", "  contents: write\n"), a], /hosted workflow `permissions:` is not the reviewed one/],
      ["a changed timeout", (g, h, a) => [g, mutate(h, "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30", "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 1"), a], /hosted job site-build[^]*timeout-minutes/],
      ["an extra step in a job", (g, h, a) => [g, mutate(h, "      - name: Site build\n", "      - name: Extra\n        run: true\n      - name: Site build\n"), a], /hosted job site-build[^]*steps, the reviewed job has/],
      ["a key added to the prepare action's step", (g, h, a) => [g, h, mutate(a, "    - shell: bash\n      env:", '    - shell: bash\n      working-directory: /tmp\n      env:')], /prepare action's step is not the reviewed one/],
      ["a job shaped like light:site-build (changes on both rules) with no hosted mirror (520-R1-1)", (g, h, a) => [`${g}\nlight:new-filtered-both:\n  extends: .automatic\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      changes:\n        - src/**/*\n    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'\n      changes:\n        - src/**/*\n`, h, a], /GitLab job light:new-filtered-both starts on its own/],
      ["a GitLab job whose extends cannot be resolved", (g, h, a) => [`${g}\nlight:new-broken:\n  extends: .no-such-template\n  stage: test\n  script:\n    - echo hi\n`, h, a], /GitLab job light:new-broken cannot be classified/],
      ["a hosted job with no GitLab counterpart", (g, h, a) => [g, `${h}\n  extra:\n    runs-on: ubuntu-24.04\n    steps: []\n`, a], /hosted job extra mirrors no GitLab job/],
      ["the prepare action skipped", (g, h, a) => [g, mutate(h, "      - uses: ./.github/actions/prepare\n      - name: Migration contract", "      - name: Migration contract"), a], /hosted job migration-contract[^]*prepare action/],
      ["a new default before_script line", (g, h, a) => [mutate(g, "  interruptible: true\n  before_script:\n", "  interruptible: true\n  before_script:\n    - corepack prepare yarn@1 --activate\n"), h, a], /prepare action lacks[^]*yarn@1/],
      ["the delivery extra dropped from the hosted job", (g, h, a) => [g, mutate(h, "      - name: Browser system libraries\n        run: pnpm exec playwright install-deps chromium\n", ""), a], /hosted job delivery[^]*Browser system libraries/],
      ["the delivery artifact path changed", (g, h, a) => [g, mutate(h, "          path: .report-pdf-acceptance/", "          path: .elsewhere/"), a], /hosted job delivery[^]*uploads/],
    ];

    it.each(cases)("%s", (_name, apply, expected) => {
      const [g, h, a] = apply(GITLAB, HOSTED, ACTION);
      const found = contractProblems(g, h, a);
      expect(found.length).toBeGreaterThan(0);
      expect(found.join("\n")).toMatch(expected);
    });

    it("dropping a mirrored job's MIRRORS row together with its hosted job is reported (520-R1-1)", () => {
      const doc = parse(HOSTED) as Mapping;
      delete (doc.jobs as Mapping)["site-build"];
      const found = contractProblems(GITLAB, stringify(doc), ACTION, MIRRORS.filter((m) => m.hosted !== "site-build"));
      expect(found.join("\n")).toMatch(/GitLab job light:site-build starts on its own[^]*no hosted mirror/);
    });

    it("classifies the real light:site-build as path-filtered, the shape the message-text check missed", () => {
      const start = jobStart({ ".gitlab-ci.yml": GITLAB }, ".gitlab-ci.yml", "light:site-build");
      expect(typeof start).toBe("object");
      expect(start).toMatchObject({ pathFiltered: true });
    });

    it("a manual GitLab job needs no hosted mirror", () => {
      const manual = `${GITLAB}\nmanual:new-job:\n  extends: .manual-controlled-compute\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "web" && $HARVEY_RUN_JOB == "new-job"'\n`;
      expect(contractProblems(manual, HOSTED, ACTION)).toEqual([]);
    });

    it("names only the job a mutation touched, with the other jobs clean in the same run", () => {
      const found = contractProblems(GITLAB, mutate(HOSTED, "gate conditional-scan tools/harvey-tsx", "gate conditional-scan-x tools/harvey-tsx"), ACTION);
      expect(found.every((p) => p.startsWith("hosted job policy"))).toBe(true);
    });

    it("reports every drifted job when several drift in one run, whichever order they are planted in", () => {
      const planted: [string, string][] = [
        ["gate pg-controls pnpm test:pg-controls", "gate pg-controls pnpm test:pg-controls-x"],
        ["gate conditional-scan tools/harvey-tsx", "gate conditional-scan-x tools/harvey-tsx"],
        ["run: $AS_NODE pnpm verify </dev/null", "run: $AS_NODE pnpm verify </dev/null || true"],
      ];
      for (const order of [planted, [...planted].reverse()]) {
        const hosted = order.reduce((text, [from, to]) => mutate(text, from, to), HOSTED);
        const jobs = new Set(contractProblems(GITLAB, hosted, ACTION).map((p) => /^hosted job (\S+)/.exec(p)?.[1]));
        expect([...jobs].sort()).toEqual(["delivery", "policy", "verify"]);
      }
    });
  });
});

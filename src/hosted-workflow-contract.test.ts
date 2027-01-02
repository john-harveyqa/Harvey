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
//        - The diff base GitLab's pipeline supplies (CI_MERGE_REQUEST_DIFF_BASE_SHA) is resolved inside the
//          hosted heredoc of light:push-digest and light:runtime-freshness by `test-deps diff-base`, on the
//          reviewed BASE_LINES ahead of GitLab's commands, which stop the job when no base resolves (GitLab #2722).
//        - light:runtime-freshness starts on a `changes:` rule on GitLab; the hosted job always starts and
//          decides from `git diff` over the same paths inside its heredoc, printing SKIPPED otherwise.
//        - light:delivery's `before_script` extra (browser libraries) is a step of its own on GitHub.
//        - light:verify's one command, `pnpm verify`, is split over four hosted jobs (GitLab #3778): verify-plan selects
//          the tests, the verify-shard matrix runs them, verify-static runs the other steps, and verify is the verdict.
//          Each row pins its job's command (`part`), and item 7 holds the parts to the whole.
//        - verify-plan and verify read main's test-dependency manifest artifact on GitHub (`actions: read` and the
//          step's GITHUB_TOKEN), and verify uploads it on a push or manual run of main (MANIFEST_UPLOAD, GitLab #2722).
//   3. The hosted job passes only by running its command: the step exists once, has no `if`, no
//      `continue-on-error`, no `|| true`, runs under the same bash flags as GitLab's heredoc, follows the
//      checkout and the prepare action, and the job has no `if` or `continue-on-error` beyond the rows below.
//   4. The prepare action's script is exactly GitLab's `default: before_script` (verbatim, or through the written
//      substitutions) between the reviewed hosted-only lines, so the runtime a job gets stays in step too and an
//      extra line fails (GitLab #2733). A second workflow file is refused by src/acceptance-workflow-contract.test.ts
//      (REVIEWED_WORKFLOWS), the one list of workflow files.
//   5. Every GitLab job that starts on its own on a merge request or on main (including one a `changes:` rule
//      filters) has a hosted mirror or a reasoned entry in AUTOMATIC_EXCLUSIONS, so a job added on GitLab
//      without a hosted counterpart fails here (the gap that first missed runtime-freshness, 518-R1-1).
//   6. No GitLab job a hosted job mirrors (nor ci:ready, which has none) can be created by a GitLab pipeline of any
//      source (GitLab #2922). They stay in .gitlab-ci.yml only as the reference rows 2 and 4 read; a rule that starts one
//      again would put it back on a paused runner, in front of an on-demand job that waits behind it.
//   7. The split jobs together are `pnpm verify` (GitLab #3778): verify-static runs exactly the steps of package.json's
//      `verify:steps` other than the test step and the manifest copy, in their order; verify runs the manifest copy; the
//      matrix is 1 to the shard count verify-plan is given; and verify waits for every other part and runs whatever
//      became of them. That the shards together run the selection is checked on each run (`test-deps merge`).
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
  /** The reviewed `container.options`, where the job needs more than `--init`. */
  readonly containerOptions?: string;
  /** Reviewed lines the hosted heredoc runs before GitLab's commands to resolve the base GitLab's pipeline supplies. */
  readonly baseLines?: readonly string[];
  /** The job's reviewed `permissions:`, where it needs more than the workflow's. */
  readonly permissions?: Readonly<Record<string, string>>;
  /** The reviewed `env:` of the command step. */
  readonly stepEnv?: Readonly<Record<string, string>>;
  /** The job ends with the reviewed MANIFEST_UPLOAD step. */
  readonly manifestUpload?: true;
  /** The job runs this part of the GitLab job's command, not the whole of it (GitLab #3778). */
  readonly part?: string;
  /** The reviewed `needs:` and `strategy:`, where the job has one. */
  readonly needs?: string | readonly string[];
  readonly strategy?: Mapping;
  /** Reviewed steps between the checkout and the prepare action, and after the command, each with a label. */
  readonly beforePrepare?: readonly LabelledStep[];
  readonly afterCommand?: readonly LabelledStep[];
  /** The only `if:` the hosted job may carry, and why. */
  readonly jobIf?: string;
  /** The hosted run decides from `git diff` over these paths (the `changes:` paths GitLab's job had), and prints SKIPPED when none changed. */
  readonly diffPaths?: readonly string[];
}

/** Automatic GitLab jobs with no hosted job, each with where it is tracked. None today. */
const AUTOMATIC_EXCLUSIONS: ReadonlyMap<string, string> = new Map();

/** GitLab jobs that moved to GitHub with no hosted job of their own: ci:ready gated the light jobs on a merge request (GitLab #2375). */
const MOVED_WITHOUT_MIRROR: readonly string[] = ["ci:ready"];

/**
 * `test-deps diff-base` prints the base or exits 1 naming why. Each line is a plain assignment or an `export` of a
 * name already set, so under the heredoc's `bash -e` a failed lookup stops the job: an `export NAME=$(...)` in one
 * line, a `local`, or a `|| true` would turn no base into an empty one, and the check would compare against nothing.
 */
const DIFF_BASE = "$(tools/harvey-tsx src/cli/test-deps.ts diff-base </dev/null)";

/** The verdict job's last step: on a push or manual run of the default branch, the traced run's manifest becomes the run's artifact. */
const MANIFEST_UPLOAD = {
  name: "Publish the test-dependency manifest",
  // The same runs src/test-deps.ts publishReason publishes from; any other condition leaves main unpublished, and
  // every pull request then runs FULL with no failure anywhere.
  if: "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
  // `if-no-files-found: error` is what makes a main run that staged nothing fail instead of passing unpublished.
  with: { path: ".harvey-verify/test-deps-manifest.json.gz", archive: false, "include-hidden-files": true, "if-no-files-found": "error", "retention-days": 90 },
} as const;

/** GitLab #3296: without the memory, swap and process caps a runaway test takes the runner and the log with it. */
const CAPPED = "--init --memory=14g --memory-swap=14g --pids-limit=8192";
const CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9";
const DOWNLOAD = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333";
const SHARD_DIR = ".harvey-verify/shards";

/** What `pnpm verify` runs in the shards, and what verify runs itself; verify-static runs every other step. */
const TEST_STEP = "pnpm test:select";
const MANIFEST_COPY_STEP = "pnpm manifest:log";

const MIRRORS: readonly Mirror[] = [
  {
    hosted: "verify-plan",
    gitlab: "light:verify",
    step: "Select the tests and split them into shards",
    timeout: 15,
    part: "pnpm test-deps plan --shards 4 </dev/null",
    // GitLab #2722: the test selection lists and downloads main's manifest artifact, which takes `actions: read` and
    // the run's read-only token.
    permissions: { contents: "read", actions: "read" },
    stepEnv: { GITHUB_TOKEN: "${{ github.token }}" },
    afterCommand: [["the plan upload", { uses: UPLOAD, with: { name: "verify-plan", path: `${SHARD_DIR}/plan.json`, "include-hidden-files": true, "if-no-files-found": "error", overwrite: true, "retention-days": 7 } }]],
  },
  {
    hosted: "verify-shard",
    gitlab: "light:verify",
    step: "Run the tests of this shard",
    timeout: 60,
    part: 'pnpm exec verify-guard pnpm test-deps shard "$SHARD" </dev/null',
    containerOptions: CAPPED,
    needs: "verify-plan",
    strategy: { "fail-fast": false, matrix: { shard: [1, 2, 3, 4] } },
    stepEnv: { SHARD: "${{ matrix.shard }}" },
    beforePrepare: [["the plan download", { uses: DOWNLOAD, with: { name: "verify-plan", path: SHARD_DIR } }]],
    afterCommand: [["the record upload", { uses: UPLOAD, if: "always()", with: { name: "verify-shard-${{ matrix.shard }}", path: `${SHARD_DIR}/shard-\${{ matrix.shard }}.json`, "include-hidden-files": true, "if-no-files-found": "warn", overwrite: true, "retention-days": 7 } }]],
  },
  {
    hosted: "verify-static",
    gitlab: "light:verify",
    step: "Every verify step but the tests",
    timeout: 30,
    part: "node tools/verify-steps.mjs -- pnpm typecheck:measured -- pnpm validate:typecheck-memory -- pnpm lint -- pnpm knip -- pnpm test-only-exports -- pnpm validate:precision -- pnpm validate:doctrine -- pnpm validate:env-census </dev/null",
    containerOptions: CAPPED,
  },
  {
    hosted: "verify",
    gitlab: "light:verify",
    step: "Every job passed and every selected test ran in exactly one shard",
    timeout: 20,
    part: "pnpm test-deps merge </dev/null",
    needs: ["verify-plan", "verify-shard", "verify-static"],
    // A skipped job counts as passed for a required check, so the verdict runs whatever happened before it.
    jobIf: "always()",
    permissions: { contents: "read", actions: "read" },
    stepEnv: { GITHUB_TOKEN: "${{ github.token }}", VERIFY_NEEDS: "${{ toJSON(needs) }}" },
    beforePrepare: [["the download of the plan and the records", { uses: DOWNLOAD, with: { pattern: "verify-*", "merge-multiple": true, path: SHARD_DIR } }]],
    afterCommand: [["the manifest copy", { name: "Print the manifest copy", run: `$AS_NODE ${MANIFEST_COPY_STEP} </dev/null` }]],
    manifestUpload: true,
  },
  { hosted: "migration-contract", gitlab: "ci:migration-contract", step: "Migration contract", timeout: 20 },
  { hosted: "policy", gitlab: "policy:disclosure-and-conditional-scans", step: "Disclosure venue and conditional scans", timeout: 20 },
  { hosted: "site-build", gitlab: "light:site-build", step: "Site build", timeout: 30 },
  {
    hosted: "runtime-freshness",
    gitlab: "light:runtime-freshness",
    step: "Runtime feed freshness",
    timeout: 20,
    jobIf: "github.event_name == 'pull_request' || startsWith(github.ref, 'refs/heads/gh-ci/')",
    diffPaths: ["src/scan/runtime-version.ts", "src/scan/runtime-feeds.ts", "src/cli/runtime-feed-staleness.ts"],
    baseLines: [`base=${DIFF_BASE}`],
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
    baseLines: [`CI_MERGE_REQUEST_DIFF_BASE_SHA=${DIFF_BASE}`, "export CI_MERGE_REQUEST_DIFF_BASE_SHA"],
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

/** The reviewed top-level keys of the hosted workflow other than `jobs`; any other key, or another value, is unreviewed. */
const WORKFLOW_SHAPE: Readonly<Record<string, unknown>> = {
  name: "ci",
  on: { push: { branches: ["main", "gh-ci/**"] }, pull_request: null, workflow_dispatch: null },
  permissions: { contents: "read" },
  concurrency: { group: "ci-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}", "cancel-in-progress": "${{ github.event_name == 'pull_request' }}" },
  defaults: { run: { shell: "bash" } },
  env: { AS_NODE: AS_NODE_PREFIX },
};
/** The reviewed prepare action, apart from its script text (which the before_script check reads). */
const ACTION_SHAPE = {
  name: "Prepare the Harvey runtime",
  description: "Runtime packages, pinned pnpm, the unprivileged user and the frozen install.",
  using: "composite",
  // GitLab #2722: no `env`, and no comparison base: src/verify-artifacts.ts reads it from the event payload.
  stepKeys: ["run", "shell"],
  shell: "bash",
  env: undefined,
};
/**
 * The only lines the prepare action writes to GITHUB_ENV. HARVEY_TEST_SELECTION_BASE written there would win over the
 * payload in verifyDiffBase (src/verify-artifacts.ts) for every later step, the stopgap GitLab #2722 removed.
 */
const PREPARE_EXPORTS = ["{", 'echo "CI_PROJECT_DIR=${CI_PROJECT_DIR}"', 'echo "COREPACK_HOME=${COREPACK_HOME}"', '} >> "$GITHUB_ENV"'];

/**
 * MEASURED 2026-12-10 on a hosted run (GitLab #2733): a step that wrote `AS_NODE=<other>` to `$GITHUB_ENV` made
 * the next step see `<other>` in both `$AS_NODE` and the `env` context, over a workflow-level `env: AS_NODE`. So a
 * line in the prepare action that writes `AS_NODE` there would replace the unprivileged wrapper for every later
 * step; the exact pin below and the single reviewed `GITHUB_ENV` block (PREPARE_EXPORTS) are what refuse it.
 * Falsifier: a hosted run where the later step still prints the workflow-level value. Not measured: whether
 * `BASH_ENV` survives `ci/gitlab/run-unprivileged.sh`; the pin refuses the line either way.
 *
 * The prepare action's script lines that GitLab's `default: before_script` has no counterpart for, reviewed one by one:
 * the strict-mode line, and the project directory GitLab's runner exports itself. Any other extra line in the action
 * (a `BASH_ENV` or `AS_NODE` export, a second `pnpm` step) fails the exact comparison below until it is reviewed and
 * listed here.
 */
const PREPARE_HOSTED_ONLY_HEAD = ["set -euo pipefail", 'export CI_PROJECT_DIR="$PWD"'];
/** The one before_script line the action runs ahead of its position on GitLab: the corpus home is exported before `bootstrap-runtime.sh`. */
const PREPARE_HOISTED = "export COREPACK_HOME=/opt/harvey-corepack";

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
type LabelledStep = readonly [label: string, shape: Mapping];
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

/** Item 7: every way the jobs `pnpm verify` is split over fall short of it. */
function splitProblems(jobs: Mapping, scripts: Readonly<Record<string, string>>): string[] {
  const problems: string[] = [];
  const job = (name: string): Mapping => (isMapping(jobs[name]) ? jobs[name] : {});
  const runs = (name: string): string => ((job(name).steps ?? []) as Step[]).map((s) => s.run ?? "").join("\n");
  const steps = (command: string): string[] => command.replace(/ <\/dev\/null\s*$/, "").split(" -- ").slice(1);
  // The first step of the script is a notice to other sessions of one machine; a hosted job has none beside it.
  const whole = steps(scripts["verify:steps"] ?? "").filter((step) => !step.startsWith("node tools/local-yield.mjs --notice "));
  for (const step of [TEST_STEP, MANIFEST_COPY_STEP]) if (!whole.includes(step)) problems.push(`\`verify:steps\` has no step \`${step}\`, which the split verify jobs stand for`);
  const rest = whole.filter((step) => step !== TEST_STEP && step !== MANIFEST_COPY_STEP);
  const ran = steps(runs("verify-static").trim());
  if (ran.join("\n") !== rest.join("\n")) problems.push(`hosted job verify-static runs [${ran.join(", ")}], and the steps of \`verify:steps\` besides the test step and the manifest copy are [${rest.join(", ")}]`);
  if (!runs("verify").includes(MANIFEST_COPY_STEP)) problems.push(`hosted job verify does not run \`${MANIFEST_COPY_STEP}\``);

  const planned = Number(/ plan --shards (\d+) /.exec(runs("verify-plan"))?.[1] ?? 0);
  const matrix = ((job("verify-shard").strategy as Mapping | undefined)?.matrix as Mapping | undefined)?.shard;
  if (planned === 0 || canon(matrix) !== canon(Array.from({ length: planned }, (_, i) => i + 1))) problems.push(`hosted job verify-plan splits the tests over ${planned} shards and the verify-shard matrix runs ${canon(matrix)}`);

  const waitsFor = job("verify").needs;
  const others = Object.keys(jobs).filter((name) => name.startsWith("verify-")).sort();
  if (!Array.isArray(waitsFor) || canon([...waitsFor].sort()) !== canon(others)) problems.push(`hosted job verify waits for ${canon(waitsFor)}, and the other parts of \`pnpm verify\` are ${canon(others)}`);
  return problems;
}

/** Every way the contract finds the three files out of step, one sentence each. Empty when they agree. */
function contractProblems(gitlabText: string, hostedText: string, actionText: string, mirrors: readonly Mirror[] = MIRRORS, scripts: Readonly<Record<string, string>> = SCRIPTS): string[] {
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
  // 6. A job that moved to GitHub is created by no GitLab pipeline (GitLab #2922).
  for (const name of [...mirrors.map((m) => m.gitlab), ...MOVED_WITHOUT_MIRROR]) {
    if (!isMapping(gitlab[name])) continue;
    const start = jobStart({ ".gitlab-ci.yml": gitlabText }, ".gitlab-ci.yml", name);
    if (typeof start === "string" || start.unreadable !== undefined) continue;
    if (start.admitted || start.pathFiltered) {
      problems.push(`GitLab job ${name} moved to GitHub (a hosted job mirrors it, or it gated the hosted ones) but a GitLab pipeline can create it${start.schedules.length > 0 ? ` (from schedule kind ${start.schedules.join(", ")})` : start.selectors.length > 0 ? ` (on demand: ${start.selectors.join(", ")})` : ""}: a rule that starts it again waits on the paused owned-light runner, or duplicates the hosted check on the local runner (GitLab #2922)`);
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
    problems.push("the prepare action's step is not the reviewed one: exactly `shell: bash` and `run`, with no other key (an `env` would carry a comparison base the payload no longer needs)");
  }
  const preparedText = actionSteps.flatMap((s) => (typeof s.run === "string" ? lines(s.run) : []));
  const open = preparedText.indexOf(PREPARE_EXPORTS[0]!);
  const close = preparedText.indexOf(PREPARE_EXPORTS[PREPARE_EXPORTS.length - 1]!);
  const exportBlock = open >= 0 && close > open ? preparedText.slice(open, close + 1) : [];
  const envWrites = preparedText.filter((l) => l.includes("GITHUB_ENV"));
  if (exportBlock.join("\n") !== PREPARE_EXPORTS.join("\n") || envWrites.length !== 1 || preparedText.some((l) => l.includes("HARVEY_TEST_SELECTION_BASE"))) {
    problems.push(`the prepare action writes to GITHUB_ENV other than the reviewed CI_PROJECT_DIR and COREPACK_HOME, or names HARVEY_TEST_SELECTION_BASE, which would override the payload's base for every later step`);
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
    const jobShape = shapeDifference(job, {
      if: mirror.jobIf,
      "runs-on": "ubuntu-24.04",
      "timeout-minutes": mirror.timeout,
      container: { image, options: mirror.containerOptions ?? "--init" },
      steps: job.steps,
      ...(mirror.permissions ? { permissions: mirror.permissions } : {}),
      ...(mirror.needs ? { needs: mirror.needs } : {}),
      ...(mirror.strategy ? { strategy: mirror.strategy } : {}),
    });
    if (jobShape) problems.push(`${at}: the job ${jobShape}: a key the contract does not list (needs, env, shell, strategy, services, permissions, concurrency, working-directory, continue-on-error...) can stop the command from running or change what runs it`);

    const steps = (Array.isArray(job.steps) ? job.steps : []) as Step[];
    const preparedAt = steps.findIndex((s) => s.uses === "./.github/actions/prepare");
    const checkoutAt = steps.findIndex((s) => typeof s.uses === "string" && s.uses.startsWith("actions/checkout@"));
    if (checkoutAt !== 0 || steps[0]?.with?.["fetch-depth"] !== 0) problems.push(`${at}: its first step is not a full-history checkout`);
    const before = mirror.beforePrepare ?? [];
    if (preparedAt !== 1 + before.length) problems.push(`${at}: its ${before.length === 0 ? "second step" : `step ${1 + before.length}`} is not the prepare action`);
    const wanted: LabelledStep[] = [
      ["the full-history checkout", { uses: CHECKOUT, with: { "fetch-depth": 0, "persist-credentials": false } }],
      ...before,
      ["the prepare action", { uses: "./.github/actions/prepare" }],
      ...(mirror.hosted === "delivery" ? [[`step "${DELIVERY_EXTRA.hostedStep}"`, { name: DELIVERY_EXTRA.hostedStep, run: steps.find((x) => x.name === DELIVERY_EXTRA.hostedStep)?.run }] as [string, Record<string, unknown>]] : []),
      [`step "${mirror.step}"`, { name: mirror.step, run: steps.find((x) => x.name === mirror.step)?.run, ...(mirror.stepEnv ? { env: mirror.stepEnv } : {}) }],
      ...(mirror.hosted === "delivery"
        ? [["the artifact upload", { uses: UPLOAD, if: "always()", with: { name: "report-pdf-acceptance", path: steps[steps.length - 1]?.with?.path, "retention-days": 7, "if-no-files-found": "ignore" } }] as [string, Record<string, unknown>]]
        : []),
      ...(mirror.afterCommand ?? []),
      ...(mirror.manifestUpload ? [["the manifest upload", { ...MANIFEST_UPLOAD, uses: UPLOAD }] as [string, Record<string, unknown>]] : []),
    ];
    const reviewedIf = (i: number, step: Step): boolean => {
      const upload = typeof step.uses === "string" && step.uses.startsWith("actions/upload-artifact@");
      if (upload && step.if === "always()") return true;
      // The manifest upload's `if` holds only on the last step, where the shape check above pins the rest of it.
      return mirror.manifestUpload === true && i === steps.length - 1 && step.name === MANIFEST_UPLOAD.name && step.if === MANIFEST_UPLOAD.if;
    };
    if (steps.length !== wanted.length) problems.push(`${at}: has ${steps.length} steps, the reviewed job has ${wanted.length} (${wanted.map((w) => w[0]).join(", ")})`);
    for (const [i, [label, expected]] of wanted.entries()) {
      const difference = steps[i] === undefined ? "is missing" : shapeDifference(steps[i], expected);
      if (difference) problems.push(`${at}: step ${i}, ${label}, ${difference}: a key the contract does not list (env, shell, working-directory, if, continue-on-error...) can stop it from running or change what runs it`);
    }
    for (const [i, step] of steps.entries()) {
      if (step["continue-on-error"] !== undefined) problems.push(`${at}: step ${i} sets continue-on-error`);
      if (step.if !== undefined && !reviewedIf(i, step)) problems.push(`${at}: step ${i} has an \`if\` (${JSON.stringify(step.if)}), so it can be skipped`);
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
      if (!run.startsWith("$AS_NODE ") || run.includes("\n")) {
        problems.push(`${at}: step "${mirror.step}" is not \`$AS_NODE <command>\` on one line (a run that skips the unprivileged wrapper or adds lines is a different job)`);
        continue;
      }
      ran = [run.slice("$AS_NODE ".length)];
    }
    if (/\|\|\s*(?:true|:)\b|;\s*true\b|\bset\s+\+e\b/.test(run)) problems.push(`${at}: step "${mirror.step}" swallows a failure (\`|| true\`, \`; true\` or \`set +e\`)`);
    if (mirror.baseLines && !heredoc) problems.push(`${at}: step "${mirror.step}" resolves its diff base outside a \`bash -e\` heredoc, where a failed lookup need not stop it`);
    let expected = core.commands;
    if (mirror.part !== undefined) {
      if (core.commands.join("\n") !== "pnpm verify </dev/null") problems.push(`${at}: runs a part of \`pnpm verify </dev/null\`, and GitLab runs\n${core.commands.map((l) => `    ${l}`).join("\n")}`);
      expected = [mirror.part];
    }
    if (mirror.diffPaths) {
      const paths = mirror.diffPaths;
      expected = [
        `changed=$(git diff --name-only --no-renames "$base" HEAD -- ${paths.join(" ")})`,
        `if [[ -z "$changed" ]]; then`,
        `echo "runtime freshness: SKIPPED, not checked: this change touches neither the runtime table nor its check"`,
        `exit 0`,
        `fi`,
        `echo "runtime freshness: running, changed: \${changed//$'\\n'/, }"`,
        ...core.commands,
      ];
    }
    if (mirror.baseLines) expected = [...mirror.baseLines, ...expected];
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

  problems.push(...splitProblems(jobs, scripts));

  // The prepare action against the default before_script.
  const base = (((gitlab.default as Mapping | undefined)?.before_script ?? []) as unknown[]).filter((l): l is string => typeof l === "string");
  const composite = isMapping(action.runs) && Array.isArray(action.runs.steps) ? (action.runs.steps as Step[]) : [];
  const prepared = composite.flatMap((s) => (typeof s.run === "string" ? lines(s.run) : []));
  for (const line of base) {
    const wanted = BEFORE_SCRIPT_SUBSTITUTIONS.get(line) ?? line;
    if (!prepared.includes(wanted)) problems.push(`the prepare action lacks GitLab's default before_script line \`${wanted}\``);
  }
  const pinned = [...PREPARE_HOSTED_ONLY_HEAD, ...(base.includes(PREPARE_HOISTED) ? [PREPARE_HOISTED] : []), ...base.filter((l) => l !== PREPARE_HOISTED).map((l) => BEFORE_SCRIPT_SUBSTITUTIONS.get(l) ?? l), ...PREPARE_EXPORTS];
  if (prepared.join("\n") !== pinned.join("\n")) {
    const extra = prepared.filter((l) => !pinned.includes(l));
    problems.push(`the prepare action's script is not GitLab's before_script (after the documented substitutions) between the reviewed hosted-only lines${extra.length > 0 ? `; unreviewed line(s): ${extra.map((l) => `\`${l}\``).join(", ")}` : "; same lines, other order or count"}`);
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
const SCRIPTS = (JSON.parse(read("package.json")) as { scripts: Record<string, string> }).scripts;

/** Replace exactly one occurrence, so a mutation that no longer applies fails the test instead of passing it. */
function mutate(text: string, from: string, to: string): string {
  expect(text.split(from).length - 1, `mutation target \`${from}\``).toBe(1);
  return text.replace(from, to);
}

/**
 * The part of GitHub's expression language a concurrency group here may use: `||`, `&&`, `==`, `github.<name>` and
 * quoted strings, where `&&` and `||` yield an operand, not a boolean. Anything else throws.
 */
function evaluate(expression: string, github: Readonly<Record<string, string>>): string | boolean {
  const atom = (text: string): string => {
    const value = /^'([^']*)'$/.exec(text.trim())?.[1] ?? github[/^github\.(\w+)$/.exec(text.trim())?.[1] ?? ""];
    if (value === undefined) throw new Error(`unreviewed operand in a concurrency group: ${text.trim()}`);
    return value;
  };
  const equality = (text: string): string | boolean => {
    const [left = "", right, ...rest] = text.split("==");
    if (rest.length > 0) throw new Error(`unreviewed comparison in a concurrency group: ${text.trim()}`);
    return right === undefined ? atom(left) : atom(left).toLowerCase() === atom(right).toLowerCase();
  };
  const and = (text: string): string | boolean => text.split("&&").reduce<string | boolean>((held, part) => held && equality(part), true);
  return expression.split("||").reduce<string | boolean>((held, part) => held || and(part), false);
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

  // GitLab #3831: a queued run is replaced by a newer one of the same group, so a shared group for main left merges with no run of their own.
  it("groups runs of main per commit and runs of any other ref per ref", () => {
    const { group } = (parse(HOSTED) as { concurrency: { group: string } }).concurrency;
    const of = (ref: string, sha: string): string => group.replace(/\$\{\{(.*?)\}\}/g, (_, expression: string) => String(evaluate(expression, { ref, sha })));
    const [first, second] = ["a".repeat(40), "b".repeat(40)];

    expect(of("refs/heads/main", first)).not.toBe(of("refs/heads/main", second));
    expect(of("refs/heads/main", first)).toBe(of("refs/heads/main", first));
    for (const ref of ["refs/pull/7/merge", "refs/heads/gh-ci/probe", "refs/heads/main-next"]) {
      expect(of(ref, first), ref).toBe(of(ref, second));
    }
    expect(of("refs/pull/7/merge", first)).not.toBe(of("refs/pull/8/merge", first));
  });

  describe("a planted drift is reported, and only for the job it touches", () => {
    const cases: [string, (g: string, h: string, a: string) => [string, string, string], RegExp][] = [
      ["a gate line removed from a hosted job", (g, h, a) => [g, mutate(h, "          gate migration-contract-tests node --test ci/gitlab/validate-migration.test.mjs\n", ""), a], /hosted job migration-contract[^]*runs[^]*but GitLab runs/],
      ["a hosted gate command changed", (g, h, a) => [g, mutate(h, "gate conditional-scan tools/harvey-tsx", "gate conditional-scan-x tools/harvey-tsx"), a], /hosted job policy[^]*but GitLab runs/],
      ["a GitLab gate command changed", (g, h, a) => [mutate(g, "gate site-forms pnpm test:site-forms", "gate site-forms pnpm test:site-forms-v2"), h, a], /hosted job delivery[^]*but GitLab runs/],
      ["the GitLab command of a memory-framed job changed", (g, h, a) => [mutate(g, "ci/gitlab/run-push-time-gates.sh </dev/null || status=$?", "ci/gitlab/run-push-time-gates.sh --fast </dev/null || status=$?"), h, a], /hosted job push-gates[^]*but GitLab runs/],
      ["the GitLab memory frame no longer documented", (g, h, a) => [mutate(g, 'exit "$status"\n      HARVEY_CI_SCRIPT\n  # GitLab #1688', 'exit 0\n      HARVEY_CI_SCRIPT\n  # GitLab #1688'), h, a], /hosted job verify[^]*documented frame/],
      ["continue-on-error on the command step", (g, h, a) => [g, mutate(h, "      - name: Run the tests of this shard\n", "      - name: Run the tests of this shard\n        continue-on-error: true\n"), a], /hosted job verify-shard[^]*continue-on-error/],
      ["an `if` that can skip the command step", (g, h, a) => [g, mutate(h, "      - name: Site build\n", "      - name: Site build\n        if: ${{ false }}\n"), a], /hosted job site-build[^]*can be skipped/],
      ["a failure swallowed with || true", (g, h, a) => [g, mutate(h, "run: $AS_NODE pnpm test-deps merge </dev/null", "run: $AS_NODE pnpm test-deps merge </dev/null || true"), a], /hosted job verify [^]*swallows a failure/],
      ["the command step deleted", (g, h, a) => [g, mutate(h, "      - name: Effectiveness digest\n", "      - name: Effectiveness digest (gone)\n"), a], /hosted job push-digest[^]*exactly one `run` step/],
      ["the unprivileged wrapper dropped", (g, h, a) => [g, mutate(h, "run: $AS_NODE ci/gitlab/run-push-time-gates.sh </dev/null", "run: ci/gitlab/run-push-time-gates.sh </dev/null"), a], /hosted job push-gates[^]*unprivileged wrapper/],
      ["heredoc bash flags weakened", (g, h, a) => [g, mutate(h, "          $AS_NODE bash -euo pipefail <<'HARVEY_CI_SCRIPT'\n          cd site", "          $AS_NODE bash -eu <<'HARVEY_CI_SCRIPT'\n          cd site"), a], /hosted job site-build[^]*heredoc runs under bash/],
      ["a job-level if added to a job that has none", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*job-level `if`/],
      ["a different image", (g, h, a) => [g, mutate(h, "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    container:\n      image: node:24.19.0-bookworm", "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    container:\n      image: node:24.20.0-bookworm"), a], /hosted job site-build[^]*image/],
      ["the diff guard's path list drifting from the reviewed one", (g, h, a) => [g, mutate(h, "src/scan/runtime-feeds.ts src/cli/runtime-feed-staleness.ts)", "src/scan/runtime-feeds.ts src/cli/runtime-feed-staleness.ts src/scan/runtime-extra.ts)"), a], /hosted job runtime-freshness[^]*but GitLab runs/],
      ["the SKIPPED branch removed from the freshness job", (g, h, a) => [g, mutate(h, "            exit 0\n", "            true\n"), a], /hosted job runtime-freshness[^]*but GitLab runs/],
      ["a new automatic GitLab job with no hosted mirror", (g, h, a) => [`${g}\nlight:new-automatic:\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'\n`, h, a], /GitLab job light:new-automatic starts on its own[^]*no hosted mirror/],
      ["a new path-filtered automatic GitLab job with no hosted mirror", (g, h, a) => [`${g}\nlight:new-filtered:\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      changes:\n        - src/**/*\n`, h, a], /GitLab job light:new-filtered starts on its own/],
      ["needs on a job that is skipped, so the dependent job is skipped with it (520-R1-2)", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    needs: push-gates\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*unreviewed key\(s\) needs/],
      ["main removed from the push branches", (g, h, a) => [g, mutate(h, '      - main\n      - "gh-ci/**"', '      - "gh-ci/**"'), a], /hosted workflow `on:` is not the reviewed one/],
      ["a paths filter on pull_request", (g, h, a) => [g, mutate(h, "  pull_request:\n  workflow_dispatch:", "  pull_request:\n    paths:\n      - nothing/**\n  workflow_dispatch:"), a], /hosted workflow `on:` is not the reviewed one/],
      ["job env setting AS_NODE to an empty string", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", '  policy:\n    env:\n      AS_NODE: ""\n    runs-on: ubuntu-24.04\n'), a], /hosted job policy[^]*unreviewed key\(s\) env/],
      ["job env setting AS_NODE to true", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", '  policy:\n    env:\n      AS_NODE: "true"\n    runs-on: ubuntu-24.04\n'), a], /hosted job policy[^]*unreviewed key\(s\) env/],
      ["step env setting AS_NODE to true", (g, h, a) => [g, mutate(h, "      - name: Site build\n", '      - name: Site build\n        env:\n          AS_NODE: "true"\n'), a], /hosted job site-build[^]*step 2[^]*unreviewed key\(s\) env/],
      ["a step shell override of `true {0}`", (g, h, a) => [g, mutate(h, "      - name: Site build\n", '      - name: Site build\n        shell: "true {0}"\n'), a], /hosted job site-build[^]*step 2[^]*unreviewed key\(s\) shell/],
      ["an unknown job key that no earlier check names (services)", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    services: {}\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*unreviewed key\(s\) services/],
      ["an unknown top-level workflow key", (g, h, a) => [g, mutate(h, "defaults:\n  run:\n    shell: bash\n", "defaults:\n  run:\n    shell: bash\n  # reviewed\nrun-name: x\n"), a], /unreviewed top-level key run-name/],
      ["a changed workflow permission", (g, h, a) => [g, mutate(h, "permissions:\n  contents: read\n", "permissions:\n  contents: write\n"), a], /hosted workflow `permissions:` is not the reviewed one/],
      ...["--memory=14g", "--memory-swap=14g", "--pids-limit=8192"].map((limit): (typeof cases)[number] => [
        `a shard's container without ${limit} (GitLab #3296)`,
        (g, h, a) => [g, mutate(h, `runner down.\n      options: ${CAPPED}`, `runner down.\n      options: ${CAPPED.replace(` ${limit}`, "")}`), a],
        /hosted job verify-shard[^]*differs from the reviewed shape at `container`/,
      ]),
      ["a changed timeout", (g, h, a) => [g, mutate(h, "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30", "  site-build:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 1"), a], /hosted job site-build[^]*timeout-minutes/],
      ["an extra step in a job", (g, h, a) => [g, mutate(h, "      - name: Site build\n", "      - name: Extra\n        run: true\n      - name: Site build\n"), a], /hosted job site-build[^]*steps, the reviewed job has/],
      ["a key added to the prepare action's step", (g, h, a) => [g, h, mutate(a, "    - shell: bash\n      run: |", "    - shell: bash\n      working-directory: /tmp\n      run: |")], /prepare action's step is not the reviewed one/],
      // GitLab #2722: each pin below admits something main's contract did not, so each has a way to pass it must refuse.
      ["the prepare action given back an env for a comparison base", (g, h, a) => [g, h, mutate(a, "    - shell: bash\n      run: |", "    - shell: bash\n      env:\n        PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}\n      run: |")], /prepare action's step is not the reviewed one/],
      ["the prepare action writing HARVEY_TEST_SELECTION_BASE into the job environment", (g, h, a) => [g, h, mutate(a, '          echo "COREPACK_HOME=${COREPACK_HOME}"\n', '          echo "COREPACK_HOME=${COREPACK_HOME}"\n          echo "HARVEY_TEST_SELECTION_BASE=HEAD"\n')], /prepare action writes to GITHUB_ENV/],
      ["the prepare action exporting another variable to every later step", (g, h, a) => [g, h, mutate(a, '          echo "COREPACK_HOME=${COREPACK_HOME}"\n', '          echo "COREPACK_HOME=${COREPACK_HOME}"\n          echo "CI_MERGE_REQUEST_DIFF_BASE_SHA=HEAD"\n')], /prepare action writes to GITHUB_ENV/],
      ["a second write to GITHUB_ENV from the prepare action", (g, h, a) => [g, h, mutate(a, '        } >> "$GITHUB_ENV"\n', '        } >> "$GITHUB_ENV"\n        echo "X=1" >> "$GITHUB_ENV"\n')], /prepare action writes to GITHUB_ENV/],
      ["push-digest's diff-base exported in one line, so a failed lookup exports an empty base", (g, h, a) => [g, mutate(h, "          CI_MERGE_REQUEST_DIFF_BASE_SHA=$(tools/harvey-tsx src/cli/test-deps.ts diff-base </dev/null)\n          export CI_MERGE_REQUEST_DIFF_BASE_SHA\n", "          export CI_MERGE_REQUEST_DIFF_BASE_SHA=$(tools/harvey-tsx src/cli/test-deps.ts diff-base </dev/null)\n"), a], /hosted job push-digest[^]*but GitLab runs/],
      ["push-digest's base back on the unset stopgap variable", (g, h, a) => [g, mutate(h, "          CI_MERGE_REQUEST_DIFF_BASE_SHA=$(tools/harvey-tsx src/cli/test-deps.ts diff-base </dev/null)\n", '          CI_MERGE_REQUEST_DIFF_BASE_SHA="$HARVEY_TEST_SELECTION_BASE"\n'), a], /hosted job push-digest[^]*but GitLab runs/],
      ["runtime-freshness's failed lookup swallowed", (g, h, a) => [g, mutate(h, "          base=$(tools/harvey-tsx src/cli/test-deps.ts diff-base </dev/null)\n", "          base=$(tools/harvey-tsx src/cli/test-deps.ts diff-base </dev/null || true)\n"), a], /hosted job runtime-freshness[^]*swallows a failure/],
      ["runtime-freshness diffing against a fallback when no base resolves", (g, h, a) => [g, mutate(h, '--no-renames "$base" HEAD', '--no-renames "${base:-HEAD}" HEAD'), a], /hosted job runtime-freshness[^]*but GitLab runs/],
      ["the manifest upload's condition changed so main never publishes", (g, h, a) => [g, mutate(h, "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)\n", "github.ref == 'refs/heads/master'\n"), a], /hosted job verify [^]*manifest upload[^]*differs from the reviewed shape at `if`/],
      ["the manifest upload allowed to find no file", (g, h, a) => [g, mutate(h, "          if-no-files-found: error\n          retention-days: 90\n", "          if-no-files-found: warn\n          retention-days: 90\n"), a], /hosted job verify [^]*manifest upload[^]*differs from the reviewed shape at `with`/],
      ["the manifest upload's condition moved onto the verdict's command", (g, h, a) => [g, mutate(h, "      - name: Every job passed and every selected test ran in exactly one shard\n", "      - name: Every job passed and every selected test ran in exactly one shard\n        if: (github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)\n"), a], /hosted job verify [^]*step 3 has an `if`/],
      ["the manifest upload removed", (g, h, a) => [g, mutate(h, "      - name: Publish the test-dependency manifest\n", "      - name: Something else\n"), a], /hosted job verify [^]*manifest upload[^]*differs from the reviewed shape at `name`/],
      ["the plan step's env given another variable", (g, h, a) => [g, mutate(h, "          GITHUB_TOKEN: ${{ github.token }}\n        run: $AS_NODE pnpm test-deps plan", "          GITHUB_TOKEN: ${{ github.token }}\n          HARVEY_TEST_SELECTION_BASE: HEAD\n        run: $AS_NODE pnpm test-deps plan"), a], /hosted job verify-plan[^]*step 2[^]*differs from the reviewed shape at `env`/],
      ["the run's token handed to the tests of a shard", (g, h, a) => [g, mutate(h, "          SHARD: ${{ matrix.shard }}\n", "          SHARD: ${{ matrix.shard }}\n          GITHUB_TOKEN: ${{ github.token }}\n"), a], /hosted job verify-shard[^]*differs from the reviewed shape at `env`/],
      ["the plan job's permissions widened", (g, h, a) => [g, mutate(h, "      actions: read\n    container:\n      image: node:24.19.0-bookworm\n      options: --init\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          fetch-depth: 0\n          persist-credentials: false\n      - uses: ./.github/actions/prepare\n", "      actions: write\n    container:\n      image: node:24.19.0-bookworm\n      options: --init\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          fetch-depth: 0\n          persist-credentials: false\n      - uses: ./.github/actions/prepare\n"), a], /hosted job verify-plan[^]*differs from the reviewed shape at `permissions`/],
      ["job permissions on a job that has none reviewed", (g, h, a) => [g, mutate(h, "  policy:\n    runs-on: ubuntu-24.04\n", "  policy:\n    permissions:\n      actions: read\n    runs-on: ubuntu-24.04\n"), a], /hosted job policy[^]*unreviewed key\(s\) permissions/],
      ["a job shaped like light:site-build (changes on both rules) with no hosted mirror (520-R1-1)", (g, h, a) => [`${g}\nlight:new-filtered-both:\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      changes:\n        - src/**/*\n    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'\n      changes:\n        - src/**/*\n`, h, a], /GitLab job light:new-filtered-both starts on its own/],
      ["a GitLab job whose extends cannot be resolved", (g, h, a) => [`${g}\nlight:new-broken:\n  extends: .no-such-template\n  stage: test\n  script:\n    - echo hi\n`, h, a], /GitLab job light:new-broken cannot be classified/],
      // GitLab #3778: each way the split verify could go green without having run all of `pnpm verify`.
      ["a shard dropped from the matrix", (g, h, a) => [g, mutate(h, "shard: [1, 2, 3, 4]", "shard: [1, 2, 3]"), a], /splits the tests over 4 shards and the verify-shard matrix runs \[1,2,3\]/],
      ["a plan over more shards than the matrix runs", (g, h, a) => [g, mutate(h, "plan --shards 4", "plan --shards 5"), a], /splits the tests over 5 shards/],
      ["a step dropped from the static job", (g, h, a) => [g, mutate(h, " -- pnpm lint", ""), a], /hosted job verify-static runs \[pnpm typecheck:measured, pnpm validate:typecheck-memory, pnpm knip/],
      ["the verdict not waiting for the static job", (g, h, a) => [g, mutate(h, "needs: [verify-plan, verify-shard, verify-static]", "needs: [verify-plan, verify-shard]"), a], /hosted job verify waits for \["verify-plan","verify-shard"\]/],
      ["the verdict skipped when a job before it failed", (g, h, a) => [g, mutate(h, "    if: always()\n    runs-on", "    runs-on"), a], /hosted job verify [^]*job-level `if` is undefined, the row allows "always\(\)"/],
      ["the verdict skipped when the run is cancelled", (g, h, a) => [g, mutate(h, "    if: always()\n    runs-on", "    if: ${{ !cancelled() }}\n    runs-on"), a], /hosted job verify [^]*the row allows "always\(\)"/],
      ["the verdict no longer told what the other jobs did", (g, h, a) => [g, mutate(h, "          VERIFY_NEEDS: ${{ toJSON(needs) }}\n", ""), a], /hosted job verify [^]*differs from the reviewed shape at `env`/],
      ["the manifest copy dropped", (g, h, a) => [g, mutate(h, "run: $AS_NODE pnpm manifest:log </dev/null", "run: $AS_NODE true"), a], /hosted job verify does not run `pnpm manifest:log`/],
      ["GitLab's verify running something other than `pnpm verify`", (g, h, a) => [mutate(g, "pnpm verify </dev/null || status=$?", "pnpm verify:changed </dev/null || status=$?"), h, a], /hosted job verify-shard[^]*runs a part of `pnpm verify <\/dev\/null`, and GitLab runs/],
      ["a hosted job with no GitLab counterpart", (g, h, a) => [g, `${h}\n  extra:\n    runs-on: ubuntu-24.04\n    steps: []\n`, a], /hosted job extra mirrors no GitLab job/],
      ["the prepare action skipped", (g, h, a) => [g, mutate(h, "      - uses: ./.github/actions/prepare\n      - name: Migration contract", "      - name: Migration contract"), a], /hosted job migration-contract[^]*prepare action/],
      ["a new default before_script line", (g, h, a) => [mutate(g, "  interruptible: true\n  before_script:\n", "  interruptible: true\n  before_script:\n    - corepack prepare yarn@1 --activate\n"), h, a], /prepare action lacks[^]*yarn@1/],
      ["an unreviewed line added to the prepare action's script (BASH_ENV for every later step)", (g, h, a) => [g, h, mutate(a, "        corepack enable pnpm\n", "        corepack enable pnpm\n        export BASH_ENV=/tmp/evil.sh\n")], /prepare action's script is not GitLab's before_script[^]*unreviewed line\(s\): `export BASH_ENV=\/tmp\/evil\.sh`/],
      ["two reviewed prepare lines swapped, so the order differs from GitLab's", (g, h, a) => [g, h, mutate(a, "        corepack enable pnpm\n        corepack prepare pnpm@11.1.3 --activate\n", "        corepack prepare pnpm@11.1.3 --activate\n        corepack enable pnpm\n")], /prepare action's script is not GitLab's before_script[^]*other order or count/],
      ["the hosted-only strict-mode line removed from the prepare action", (g, h, a) => [g, h, mutate(a, "        set -euo pipefail\n", "")], /prepare action's script is not GitLab's before_script/],
      ["the delivery extra dropped from the hosted job", (g, h, a) => [g, mutate(h, "      - name: Browser system libraries\n        run: pnpm exec playwright install-deps chromium\n", ""), a], /hosted job delivery[^]*Browser system libraries/],
      ["the delivery artifact path changed", (g, h, a) => [g, mutate(h, "          path: .report-pdf-acceptance/", "          path: .elsewhere/"), a], /hosted job delivery[^]*uploads/],
    ];

    it.each(cases)("%s", (_name, apply, expected) => {
      const [g, h, a] = apply(GITLAB, HOSTED, ACTION);
      const found = contractProblems(g, h, a);
      expect(found.length).toBeGreaterThan(0);
      expect(found.join("\n")).toMatch(expected);
    });

    // GitLab #2922: the moved jobs start in no pipeline, so a hosted mirror dropped together with its row is no longer
    // visible through item 5; a job shaped like light:site-build that starts again is what rows 5 and 6 still refuse.
    const siteBuildStartsOnMain = (g: string): string => mutate(g, "light:site-build:\n  extends: .moved-to-github\n  stage: test\n", "light:site-build:\n  extends: .moved-to-github\n  stage: test\n  rules:\n    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'\n      changes:\n        - site/**/*\n");

    it("dropping a mirrored job's MIRRORS row together with its hosted job, while its GitLab job starts again, is reported (520-R1-1)", () => {
      const doc = parse(HOSTED) as Mapping;
      delete (doc.jobs as Mapping)["site-build"];
      const found = contractProblems(siteBuildStartsOnMain(GITLAB), stringify(doc), ACTION, MIRRORS.filter((m) => m.hosted !== "site-build"));
      expect(found.join("\n")).toMatch(/GitLab job light:site-build starts on its own[^]*no hosted mirror/);
    });

    it("classifies every moved GitLab job as started by no pipeline of any source (GitLab #2922)", () => {
      for (const name of [...MIRRORS.map((m) => m.gitlab), ...MOVED_WITHOUT_MIRROR]) {
        const start = jobStart({ ".gitlab-ci.yml": GITLAB }, ".gitlab-ci.yml", name);
        expect(typeof start, name).toBe("object");
        expect(start, name).toMatchObject({ admitted: false, automatic: false, pathFiltered: false, startsWithoutSchedule: false, schedules: [], selectors: [] });
      }
    });

    describe("a moved GitLab job that a pipeline can create again is reported, and only that job (GitLab #2922)", () => {
      const moved: [string, string][] = [
        ["on the default branch, where an API or web pipeline lands", "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"],
        ["on a merge request", '$CI_PIPELINE_SOURCE == "merge_request_event"'],
        ["on an API pipeline", '$CI_PIPELINE_SOURCE == "api"'],
      ];
      it.each(moved)("light:push-digest started %s", (_label, condition) => {
        const g = mutate(GITLAB, "light:push-digest:\n  extends: .moved-to-github\n  stage: test\n", `light:push-digest:\n  extends: .moved-to-github\n  stage: test\n  rules:\n    - if: '${condition}'\n`);
        const found = contractProblems(g, HOSTED, ACTION);
        expect(found).toHaveLength(1);
        expect(found[0]).toMatch(/^GitLab job light:push-digest moved to GitHub[^]*a GitLab pipeline can create it/);
      });

      it("ci:ready, which has no hosted job, is held the same way", () => {
        const g = mutate(GITLAB, "ci:ready:\n  extends: .moved-to-github\n", "ci:ready:\n  extends: .moved-to-github\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == \"merge_request_event\"'\n      when: manual\n");
        expect(contractProblems(g, HOSTED, ACTION).join("\n")).toMatch(/GitLab job ci:ready moved to GitHub[^]*can create it/);
      });

      it("the shared template starting jobs on API pipelines reports every moved job at once, whatever order they are checked in", () => {
        const g = mutate(GITLAB, ".moved-to-github:\n  rules:\n    - when: never\n", ".moved-to-github:\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == \"api\"'\n");
        const named = contractProblems(g, HOSTED, ACTION).map((p) => /^GitLab job (\S+) moved to GitHub/.exec(p)?.[1]);
        expect(named.sort()).toEqual([...MIRRORS.map((m) => m.gitlab), ...MOVED_WITHOUT_MIRROR].sort());
      });

      it("a moved job on the retired weekly light schedule is not reported: the workflow rules make that schedule inert", () => {
        const g = mutate(GITLAB, "light:verify:\n  extends: .moved-to-github\n  stage: test\n", "light:verify:\n  extends: .moved-to-github\n  stage: test\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == \"schedule\" && $HARVEY_SCHEDULE_KIND == \"light\"'\n");
        expect(contractProblems(g, HOSTED, ACTION)).toEqual([]);
      });
    });

    it("a manual GitLab job needs no hosted mirror", () => {
      const manual = `${GITLAB}\nmanual:new-job:\n  extends: .manual-controlled-compute\n  stage: test\n  script:\n    - echo hi\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "web" && $HARVEY_RUN_JOB == "new-job"'\n`;
      expect(contractProblems(manual, HOSTED, ACTION)).toEqual([]);
    });

    it("a step added to `verify:steps` and not to the hosted jobs is reported (GitLab #3778)", () => {
      const grown = { ...SCRIPTS, "verify:steps": `${SCRIPTS["verify:steps"]!} -- pnpm validate:new-gate` };
      expect(contractProblems(GITLAB, HOSTED, ACTION, MIRRORS, grown).join("\n")).toMatch(/hosted job verify-static runs [^]*pnpm validate:env-census, pnpm validate:new-gate\]/);
    });

    it("names only the job a mutation touched, with the other jobs clean in the same run", () => {
      const found = contractProblems(GITLAB, mutate(HOSTED, "gate conditional-scan tools/harvey-tsx", "gate conditional-scan-x tools/harvey-tsx"), ACTION);
      expect(found.every((p) => p.startsWith("hosted job policy"))).toBe(true);
    });

    it("reports every drifted job when several drift in one run, whichever order they are planted in", () => {
      const planted: [string, string][] = [
        ["gate pg-controls pnpm test:pg-controls", "gate pg-controls pnpm test:pg-controls-x"],
        ["gate conditional-scan tools/harvey-tsx", "gate conditional-scan-x tools/harvey-tsx"],
        ["run: $AS_NODE pnpm test-deps merge </dev/null", "run: $AS_NODE pnpm test-deps merge </dev/null || true"],
      ];
      for (const order of [planted, [...planted].reverse()]) {
        const hosted = order.reduce((text, [from, to]) => mutate(text, from, to), HOSTED);
        const jobs = new Set(contractProblems(GITLAB, hosted, ACTION).map((p) => /^hosted job (\S+)/.exec(p)?.[1]));
        expect([...jobs].sort()).toEqual(["delivery", "policy", "verify"]);
      }
    });
  });
});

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
//        - light:delivery's `before_script` extra (browser libraries) is a step of its own on GitHub.
//   3. The hosted job cannot pass without running its command: the step exists once, has no `if`, no
//      `continue-on-error`, no `|| true`, runs under the same bash flags as GitLab's heredoc, follows the
//      checkout and the prepare action, and the job has no `if` or `continue-on-error` beyond the rows below.
//   4. The prepare action carries every line of GitLab's `default: before_script` verbatim, or through the one
//      written substitution for it, so the runtime a job gets cannot drift either.
// Rows are checked against both files, so removing a GitLab line or adding one fails here, whichever host moved.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

interface Mirror {
  readonly hosted: string;
  readonly gitlab: string;
  /** The hosted step that runs the command. */
  readonly step: string;
  /** The env assignment the hosted run may carry before `$AS_NODE`, which GitLab's job gets from the pipeline. */
  readonly env?: string;
  /** The only `if:` the hosted job may carry, and why. */
  readonly jobIf?: string;
}

const MIRRORS: readonly Mirror[] = [
  { hosted: "verify", gitlab: "light:verify", step: "pnpm verify" },
  { hosted: "migration-contract", gitlab: "ci:migration-contract", step: "Migration contract" },
  { hosted: "policy", gitlab: "policy:disclosure-and-conditional-scans", step: "Disclosure venue and conditional scans" },
  { hosted: "site-build", gitlab: "light:site-build", step: "Site build" },
  { hosted: "delivery", gitlab: "light:delivery", step: "Shipping HTML and PDF acceptance" },
  {
    hosted: "push-gates",
    gitlab: "light:push-gates",
    step: "Whole-tree gate tests",
    jobIf: "github.event_name == 'pull_request' || startsWith(github.ref, 'refs/heads/gh-ci/')",
  },
  {
    hosted: "push-digest",
    gitlab: "light:push-digest",
    step: "Effectiveness digest",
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
function contractProblems(gitlabText: string, hostedText: string, actionText: string): string[] {
  const problems: string[] = [];
  const gitlab = parse(gitlabText) as Mapping;
  const hosted = parse(hostedText) as Mapping;
  const action = parse(actionText) as Mapping;
  const jobs = isMapping(hosted.jobs) ? hosted.jobs : {};
  const image = (gitlab.default as Mapping | undefined)?.image;

  const on = isMapping(hosted.on) ? Object.keys(hosted.on) : [];
  for (const event of ["push", "pull_request"]) if (!on.includes(event)) problems.push(`hosted workflow does not run on ${event}`);
  const asNode = isMapping(hosted.env) ? hosted.env.AS_NODE : undefined;
  if (asNode !== AS_NODE_PREFIX) problems.push(`hosted env.AS_NODE is \`${String(asNode)}\`, not the documented \`${AS_NODE_PREFIX}\``);

  for (const name of Object.keys(jobs)) {
    if (!MIRRORS.some((m) => m.hosted === name)) problems.push(`hosted job ${name} mirrors no GitLab job: add a row to MIRRORS or the job can drift unseen`);
  }

  for (const mirror of MIRRORS) {
    const at = `hosted job ${mirror.hosted} (GitLab ${mirror.gitlab})`;
    const job = jobs[mirror.hosted];
    const spec = gitlab[mirror.gitlab];
    if (!isMapping(job)) { problems.push(`${at}: the hosted job does not exist`); continue; }
    if (!isMapping(spec)) { problems.push(`${at}: the GitLab job does not exist`); continue; }

    const container = isMapping(job.container) ? job.container : {};
    if (container.image !== image) problems.push(`${at}: runs in image ${String(container.image)}, GitLab's default image is ${String(image)}`);
    if (job["continue-on-error"] !== undefined) problems.push(`${at}: sets continue-on-error, so it can pass whatever its command did`);
    if (job.if !== mirror.jobIf) problems.push(`${at}: job-level \`if\` is ${JSON.stringify(job.if)}, the row allows ${JSON.stringify(mirror.jobIf)}`);
    if (typeof job["timeout-minutes"] !== "number") problems.push(`${at}: has no timeout-minutes`);

    const steps = (Array.isArray(job.steps) ? job.steps : []) as Step[];
    const preparedAt = steps.findIndex((s) => s.uses === "./.github/actions/prepare");
    const checkoutAt = steps.findIndex((s) => typeof s.uses === "string" && s.uses.startsWith("actions/checkout@"));
    if (checkoutAt !== 0 || steps[0]?.with?.["fetch-depth"] !== 0) problems.push(`${at}: its first step is not a full-history checkout`);
    if (preparedAt !== 1) problems.push(`${at}: its second step is not the prepare action`);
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
    if (ran.join("\n") !== core.commands.join("\n")) {
      problems.push(`${at}: runs\n${ran.map((l) => `    ${l}`).join("\n")}\n  but GitLab runs\n${core.commands.map((l) => `    ${l}`).join("\n")}`);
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
    expect(jobs.length).toBeGreaterThanOrEqual(7);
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

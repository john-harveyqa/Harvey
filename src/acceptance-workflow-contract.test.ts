// GitLab #2724 (522-S1-2): the hosted workflows are a reviewed list, and the two acceptance workflows are pinned
// value for value. .github/workflows/acceptance.yml is the only workflow that holds a secret (the read-only GitLab
// token, an environment secret of `acceptance-gate`), so its trigger and its `branches: [main]` filter, its
// environment, permissions, checkout, image, the step that receives the secret and the refusal of a pull request
// from another repository or into a branch other than the default one (522-S2-1) are exact values here: a change
// to any of them fails until it is reviewed and written below. src/hosted-workflow-contract.test.ts holds ci.yml to the GitLab jobs it mirrors;
// this file holds which workflows exist at all, which delivers the "refuse an unknown workflow file" half of
// GitLab #2733, where a secret may appear in any of them, and where the job's own token may be read (GitLab #2863).
//
// The rules, read from every file under .github/workflows/ on every run:
//   1. Every workflow file is on REVIEWED_WORKFLOWS, and every entry there exists.
//   2. acceptance.yml and acceptance-selftest.yml equal their reviewed documents, key for key (comments aside).
//   3. Across every workflow and the prepare action, `secrets` appears at exactly one place: the GITLAB_TOKEN env
//      of acceptance.yml's gate step.
//   4. No `run:` script of any workflow or of the prepare action interpolates a `${{ }}` expression: event text
//      (a title, a body, a branch name) reaches a script only through env.
//   5. The job's own token (`github.token` in any spelling, or the whole `github` context) is read at exactly the
//      places on TOKEN_AT, each as one step's env value `${{ github.token }}`: never in a workflow or job env, never
//      on another step, never in a script.
//   6. Only acceptance.yml runs on pull_request_target (GitLab#2876). Actions policy 28317 holds acceptance.yml TO that
//      event and says nothing of other files, so this rule is the half that keeps every other workflow off it.
//   7. Every action a workflow or the prepare action uses is local (`./`) or pinned by a full 40-hex commit sha
//      (GitLab#2876): a tag or branch can be moved to other code after review.
//   8. A job that runs `gh pr merge` turns auto-merge on only for the event's head commit (`--match-head-commit`), can
//      turn it off, holds no `uses:` step, and has no actor test in its condition (GitLab#2876, 88-S1-1, 88-R1-2).
// The workflows GitLab#2876 added (Dependabot automerge, the epic-builder-web build, main's ci watch) are pinned key for
// key too; their run scripts are pinned by sha256 (ScriptPin), and what each script does is tested by running it in
// src/dependabot-automerge-workflow.test.ts.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { readNamesSafe } from "./fs-walk.js";

const DIR = ".github/workflows";
const ACTION = ".github/actions/prepare/action.yml";
/** Each reviewed workflow and why it exists. A new file fails until it is listed here (GitLab #2733). */
const REVIEWED_WORKFLOWS: ReadonlyMap<string, string> = new Map([
  ["acceptance-selftest.yml", "the acceptance gate's negative control, from the pull request's code, no secret (GitLab #2724)"],
  ["acceptance.yml", "the acceptance gate, from main's code only, holding the read-only GitLab token (GitLab #2724)"],
  ["ci.yml", "the light checks, each mirroring a GitLab job (GitLab #2721, pinned by src/hosted-workflow-contract.test.ts)"],
  ["coverage-light.yml", "the weekly light-suite coverage ratchet, moved from GitLab's schedule:coverage-light, read-only, no secret (GitLab #2852)"],
  ["dependabot-automerge.yml", "turns on auto-merge (merge commit) for a Dependabot minor or patch update, on pull_request, no checkout, no secret; the write token on its one gh step (GitLab#2876)"],
  ["epic-builder-web.yml", "installs, typechecks, tests and builds epic-builder-web when a pull request changes what it compiles, read-only, no secret (GitLab#2876)"],
  ["freshness.yml", "the daily advisory and runtime-feed freshness check, moved from GitLab's schedule:freshness, read-only, no secret; the job's own token on its check step (GitLab #2852, #2863)"],
  ["main-ci-watch.yml", "hourly: starts main's ci run when its head has none (an automerged update's push starts none) and fails while it is red, no checkout, no secret; the job's own token on its one step (GitLab#2876)"],
  ["osv-staleness.yml", "the on-demand OSV staleness check, moved from GitLab's manual:osv-staleness, dispatch only, no secret; the job's own token on its check step (GitLab #2852, #2863)"],
  ["semantic-freshness.yml", "the on-demand semantic recall freshness gate, moved from GitLab's manual:semantic-freshness, dispatch only, no secret (GitLab #2852)"],
  ["semgrep-fixture-drift.yml", "the weekly Semgrep corpus rebuild comparison, moved from GitLab's schedule:semgrep-fixture-drift, read-only, no secret (GitLab #2852)"],
  ["site-smoke.yml", "the on-demand production smoke check, moved from GitLab's manual:site-smoke, dispatch only, no secret (GitLab #2852)"],
]);

const CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const IMAGE = "node:24.19.0-bookworm@sha256:4196d66a565c6f195728d9952f161f4adfe2ad753052a08b7ec7f1c5a6bda42b";
const AS_NODE = "env -u GITHUB_OUTPUT -u GITHUB_ENV -u GITHUB_PATH -u GITHUB_STATE -u GITHUB_STEP_SUMMARY ci/gitlab/run-unprivileged.sh";
const TYPES = ["opened", "edited", "synchronize", "reopened", "ready_for_review"];
const REFUSAL = [
  'if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then',
  "  printf 'Refused: the head branch of this pull request lives in %s, not %s. This job holds a GitLab credential and runs only for a branch of %s; push the branch there and open the pull request from it.\\n' \"$HEAD_REPO\" \"$GITHUB_REPOSITORY\" \"$GITHUB_REPOSITORY\"",
  "  exit 1",
  "fi",
  'if [ -z "$DEFAULT_BRANCH" ] || [ "$BASE_REF" != "$DEFAULT_BRANCH" ]; then',
  "  printf 'Refused: this pull request targets the branch %s, not the default branch %s. This job holds a GitLab credential and runs only code from the default branch; the gate runs once the pull request targets it.\\n' \"$BASE_REF\" \"$DEFAULT_BRANCH\"",
  "  exit 1",
  "fi",
  "",
].join("\n");
const REFUSAL_ENV = {
  HEAD_REPO: "${{ github.event.pull_request.head.repo.full_name }}",
  BASE_REF: "${{ github.event.pull_request.base.ref }}",
  DEFAULT_BRANCH: "${{ github.event.repository.default_branch }}",
};
/** The one place a secret may be named, as a path into acceptance.yml. */
const SECRET_AT = "acceptance.yml: jobs.acceptance.steps.3.env.GITLAB_TOKEN";
const SECRET = "${{ secrets.HARVEY_GITLAB_READ_TOKEN }}";
/**
 * Every place the job's own token may be read, as a path into its workflow. The three GITHUB_TOKEN rows call the GitHub
 * API for the acceptance gate and for the two manifest fetches of the split verify, its plan and its verdict (GitLab
 * #3778; the shards that run the tests hold none); the two HARVEY_GITHUB_ADVISORY_TOKEN rows lift
 * api.github.com's unauthenticated limit for the advisory checks (operator ruling 2026-12-12, GitLab #2863). The two
 * GH_TOKEN rows are the `gh` steps of GitLab#2876: the one that turns on auto-merge for a Dependabot update (its job
 * holds contents and pull-requests write) and the one that starts main's ci run (its job holds actions write).
 */
const TOKEN_AT: readonly string[] = [
  "acceptance.yml: jobs.acceptance.steps.3.env.GITHUB_TOKEN",
  "ci.yml: jobs.verify-plan.steps.2.env.GITHUB_TOKEN",
  "ci.yml: jobs.verify.steps.3.env.GITHUB_TOKEN",
  "dependabot-automerge.yml: jobs.automerge.steps.0.env.GH_TOKEN",
  "freshness.yml: jobs.freshness.steps.2.env.HARVEY_GITHUB_ADVISORY_TOKEN",
  "main-ci-watch.yml: jobs.main-ci-watch.steps.0.env.GH_TOKEN",
  "osv-staleness.yml: jobs.osv-staleness.steps.2.env.HARVEY_GITHUB_ADVISORY_TOKEN",
];
const WORKFLOW_TOKEN = "${{ github.token }}";
/** An expression that reads the token: `github.token` in any case or spacing, `github['token']`, or the whole context, as in `toJSON(github)`. */
const READS_TOKEN = /(?<![\w./-])github\b(?!\s*\.\s*(?!token\b)[a-z_])/i;
/**
 * The expression text of one YAML string: everything from its first `${{` to the end. It is not cut at a `}}`, because
 * the runner skips one inside a quoted literal (`${{ '}}' && github.token }}`), so cutting there would hide the read
 * after it (81-S1-1). An `if:` value is an expression whether or not it is wrapped.
 */
const expressionsIn = (path: string, text: string): string[] => /\.if$/.test(path) ? [text] : text.includes("${{") ? [text.slice(text.indexOf("${{"))] : [];

/** A run script pinned by its sha256: a change fails until its behaviour tests are re-read and the value re-pinned. */
class ScriptPin {
  constructor(readonly sha256: string) {}
}
const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
/** An action pinned by a full commit sha; a local action is `./`. */
const PINNED_ACTION = /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/;
/**
 * GitLab#2876: both automerge jobs run for a pull request Dependabot opened, from a branch here, into the default branch,
 * WHOEVER the run's actor is (88-S1-1, 88-R1-2): a push by anyone else must reach the decision job's turn-off path, so
 * the actor is tested inside its script, never in a job condition. The decision job also runs when the metadata job
 * failed (`!cancelled()`), for the same reason.
 */
const DEPENDABOT_AUTHORED = "github.event.pull_request.user.login == 'dependabot[bot]' && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.base.ref == github.event.repository.default_branch";
const FETCH_METADATA = "dependabot/fetch-metadata@25dd0e34f4fe68f24cc83900b1fe3fe149efef98";
/** The head commit the decision read, the only commit auto-merge may be turned on for (88-S1-1). */
const EVENT_HEAD = "${{ github.event.pull_request.head.sha }}";
const AUTOMERGE_SCRIPT = new ScriptPin("e663d8d3e358d3685957eaa0cea22be5f4f1b91eb6be28aeb525ca3a50af3b53");
const EPIC_BUILD_SCRIPT = new ScriptPin("709416c51f624b78dc8aed9e7d04957c8408c808f85fb4ec47c3ac8c4fa856ca");
const WATCH_SCRIPT = new ScriptPin("f1d590345596fb955343ac6b81378c1d713a849ab5bc2025eba5e597aa6045bc");

const REVIEWED: Readonly<Record<string, unknown>> = {
  "acceptance.yml": {
    name: "acceptance",
    on: { pull_request_target: { branches: ["main"], types: TYPES } },
    permissions: { contents: "read" },
    defaults: { run: { shell: "bash" } },
    env: { AS_NODE },
    jobs: {
      acceptance: {
        name: "every GitLab issue's acceptance criteria are accounted for",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 20,
        environment: "acceptance-gate",
        permissions: { contents: "read", "pull-requests": "read" },
        container: { image: IMAGE, options: "--init" },
        steps: [
          { name: "Refuse a pull request from another repository or into another branch", env: REFUSAL_ENV, run: REFUSAL },
          { uses: CHECKOUT, with: { ref: "${{ github.sha }}", "persist-credentials": false } },
          { uses: "./.github/actions/prepare" },
          {
            name: "Acceptance conservation",
            env: { GITHUB_TOKEN: "${{ github.token }}", GITLAB_TOKEN: SECRET, PR_NUMBER: "${{ github.event.pull_request.number }}" },
            run: '$AS_NODE tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo harvieux-enterprises-group/Harvey --github-repo "$GITHUB_REPOSITORY" --github-pr "$PR_NUMBER" </dev/null',
          },
        ],
      },
    },
  },
  "acceptance-selftest.yml": {
    name: "acceptance-selftest",
    on: { pull_request: { types: ["opened", "synchronize", "reopened", "ready_for_review"] } },
    permissions: { contents: "read" },
    defaults: { run: { shell: "bash" } },
    env: { AS_NODE },
    jobs: {
      selftest: {
        name: "the acceptance gate of this pull request passes and can still fail",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 20,
        container: { image: IMAGE, options: "--init" },
        steps: [
          { uses: CHECKOUT, with: { "persist-credentials": false } },
          { uses: "./.github/actions/prepare" },
          { name: "Acceptance self-test", run: "$AS_NODE tools/harvey-tsx src/cli/validate-acceptance.ts --selftest </dev/null" },
        ],
      },
    },
  },
  // GitLab#2876 (3b). pull_request, not pull_request_target: a Dependabot run's token is raised by `permissions`, and
  // the pull request's code is never checked out. The third-party action holds a read-only token; the write token
  // reaches only the gh step.
  "dependabot-automerge.yml": {
    name: "dependabot-automerge",
    on: { pull_request: { types: ["opened", "synchronize", "reopened"] } },
    permissions: {},
    concurrency: { group: "dependabot-automerge-${{ github.event.pull_request.number }}", "cancel-in-progress": true },
    defaults: { run: { shell: "bash" } },
    jobs: {
      metadata: {
        name: "read the Dependabot update",
        if: DEPENDABOT_AUTHORED,
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 5,
        permissions: { contents: "read", "pull-requests": "read" },
        outputs: {
          "update-type": "${{ steps.metadata.outputs.update-type }}",
          "dependency-names": "${{ steps.metadata.outputs.dependency-names }}",
          "dependency-group": "${{ steps.metadata.outputs.dependency-group }}",
        },
        steps: [{ id: "metadata", uses: FETCH_METADATA }],
      },
      automerge: {
        name: "auto-merge a minor or patch Dependabot update",
        needs: "metadata",
        if: `!cancelled() && ${DEPENDABOT_AUTHORED}`,
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 5,
        permissions: { contents: "write", "pull-requests": "write" },
        steps: [
          {
            name: "Turn on auto-merge for a pure minor or patch update, or leave it for review and turn auto-merge off",
            env: {
              GH_TOKEN: "${{ github.token }}",
              PR_URL: "${{ github.event.pull_request.html_url }}",
              PR_NUMBER: "${{ github.event.pull_request.number }}",
              HEAD_SHA: EVENT_HEAD,
              COMMIT_COUNT: "${{ github.event.pull_request.commits }}",
              CHANGED_FILES: "${{ github.event.pull_request.changed_files }}",
              BASE_REF: "${{ github.event.pull_request.base.ref }}",
              ACTOR: "${{ github.actor }}",
              METADATA_RESULT: "${{ needs.metadata.result }}",
              UPDATE_TYPE: "${{ needs.metadata.outputs.update-type }}",
              DEPENDENCY_NAMES: "${{ needs.metadata.outputs.dependency-names }}",
              DEPENDENCY_GROUP: "${{ needs.metadata.outputs.dependency-group }}",
            },
            run: AUTOMERGE_SCRIPT,
          },
        ],
      },
    },
  },
  // GitLab#2876 (3a): a required check that always reports on a pull request and decides inside its script.
  "epic-builder-web.yml": {
    name: "epic-builder-web",
    on: { pull_request: null, workflow_dispatch: null },
    permissions: { contents: "read" },
    concurrency: { group: "epic-builder-web-${{ github.ref }}", "cancel-in-progress": "${{ github.event_name == 'pull_request' }}" },
    defaults: { run: { shell: "bash" } },
    env: { AS_NODE },
    jobs: {
      "epic-builder-web": {
        name: "epic-builder-web",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 30,
        container: { image: "node:24.19.0-bookworm", options: "--init" },
        steps: [
          { uses: CHECKOUT, with: { "fetch-depth": 2, "persist-credentials": false } },
          { uses: "./.github/actions/prepare" },
          { name: "Install, typecheck, test and build epic-builder-web", env: { NEXT_TELEMETRY_DISABLED: "1" }, run: EPIC_BUILD_SCRIPT },
        ],
      },
    },
  },
  // GitLab#2876 (3d): what keeps main's post-merge ci run for a merge nobody watched.
  "main-ci-watch.yml": {
    name: "main-ci-watch",
    on: { schedule: [{ cron: "17 * * * *" }], workflow_dispatch: null },
    permissions: {},
    concurrency: { group: "main-ci-watch", "cancel-in-progress": false },
    defaults: { run: { shell: "bash" } },
    jobs: {
      "main-ci-watch": {
        name: "main's head has a ci run, and it is not red",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 5,
        permissions: { actions: "write", contents: "read" },
        steps: [{ name: "Read main's ci run, and start one when none exists", env: { GH_TOKEN: "${{ github.token }}" }, run: WATCH_SCRIPT }],
      },
    },
  },
};

/** The events a parsed workflow document runs on, whichever of the three `on:` spellings it uses. */
function triggers(doc: unknown): string[] {
  const on = isMapping(doc) ? doc.on : undefined;
  if (typeof on === "string") return [on];
  if (Array.isArray(on)) return on.filter((e): e is string => typeof e === "string");
  return isMapping(on) ? Object.keys(on) : [];
}

type Mapping = Record<string, unknown>;
const isMapping = (v: unknown): v is Mapping => v !== null && typeof v === "object" && !Array.isArray(v);

/** The first key path where `actual` and `expected` differ, or undefined when they are equal; an extra key is a difference. */
function firstDifference(actual: unknown, expected: unknown, path: string): string | undefined {
  if (expected instanceof ScriptPin) {
    if (typeof actual !== "string") return path;
    const found = sha256(actual);
    return found === expected.sha256 ? undefined : `${path} (its sha256 is ${found}, the reviewed script's is ${expected.sha256}: re-run its tests in src/dependabot-automerge-workflow.test.ts, then re-pin)`;
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual)) return path;
    if (actual.length !== expected.length) return `${path} (${actual.length} entries, the reviewed shape has ${expected.length})`;
    for (let i = 0; i < expected.length; i++) {
      const d = firstDifference(actual[i], expected[i], `${path}.${i}`);
      if (d) return d;
    }
    return undefined;
  }
  if (isMapping(expected)) {
    if (!isMapping(actual)) return path;
    const extra = Object.keys(actual).filter((k) => !(k in expected));
    if (extra.length > 0) return `${path}.${extra[0]} (an unreviewed key)`;
    for (const k of Object.keys(expected)) {
      const d = firstDifference(actual[k], expected[k], `${path}.${k}`);
      if (d) return d;
    }
    return undefined;
  }
  return actual === expected ? undefined : path;
}

/** Every string key and value of a parsed document with its dotted path. */
function strings(value: unknown, path: string, out: [string, string][] = []): [string, string][] {
  if (typeof value === "string") out.push([path, value]);
  else if (Array.isArray(value)) value.forEach((v, i) => strings(v, `${path}.${i}`, out));
  else if (isMapping(value)) {
    for (const [k, v] of Object.entries(value)) {
      out.push([`${path}.${k} (key)`, k]);
      strings(v, path ? `${path}.${k}` : k, out);
    }
  }
  return out;
}

/**
 * Rule 8 (GitLab#2876, 88-S1-1, 88-R1-2), over every job of every workflow whose script runs `gh pr merge`, apart from
 * the key-for-key pin: each `gh pr merge --auto` names `--match-head-commit "$HEAD_SHA"` with HEAD_SHA the event's head;
 * the job holds no `uses:` step (no checkout, no action) beside its write token; its condition has no actor test, so a
 * push by anyone reaches it; and its script can turn auto-merge off.
 */
function autoMergeProblems(parsed: ReadonlyMap<string, unknown>): string[] {
  const problems: string[] = [];
  for (const [name, doc] of parsed) {
    const jobs = isMapping(doc) && isMapping(doc.jobs) ? doc.jobs : {};
    for (const [id, job] of Object.entries(jobs)) {
      const steps = isMapping(job) && Array.isArray(job.steps) ? job.steps.filter(isMapping) : [];
      const merging = steps.filter((s) => typeof s.run === "string" && /gh pr merge\b/.test(s.run));
      if (merging.length === 0) continue;
      const at = `${DIR}/${name} job ${id}`;
      for (const step of merging) {
        const run = step.run as string;
        for (const line of run.split("\n").filter((l) => /gh pr merge\b/.test(l) && /--auto\b/.test(l))) {
          if (!line.includes('--match-head-commit "$HEAD_SHA"')) problems.push(`${at} turns on auto-merge without --match-head-commit "$HEAD_SHA": \`${line.trim()}\``);
        }
        if (/--auto\b/.test(run) && !(isMapping(step.env) && step.env.HEAD_SHA === EVENT_HEAD)) problems.push(`${at} turns on auto-merge, and its step's HEAD_SHA is not ${EVENT_HEAD}`);
        if (!run.includes("--disable-auto")) problems.push(`${at} runs gh pr merge and can never turn auto-merge off`);
      }
      if (steps.some((s) => "uses" in s)) problems.push(`${at} runs gh pr merge beside a \`uses:\` step; the job holding the write token checks out and runs nothing but gh`);
      const condition = isMapping(job) && typeof job.if === "string" ? job.if : "";
      if (/github\s*\.\s*actor|triggering_actor/i.test(condition)) problems.push(`${at} tests the actor in its condition, so a push by anyone else skips the job that turns auto-merge off`);
    }
  }
  return problems;
}

/** Every way the workflow files leave their reviewed shape, one sentence each. Empty when they agree. */
function workflowProblems(workflows: ReadonlyMap<string, string>, action: string): string[] {
  const problems: string[] = [];
  for (const name of workflows.keys()) {
    if (!REVIEWED_WORKFLOWS.has(name)) problems.push(`${DIR}/${name} is not a reviewed workflow: list it in REVIEWED_WORKFLOWS with why it exists, after review (GitLab #2733)`);
  }
  for (const name of REVIEWED_WORKFLOWS.keys()) {
    if (!workflows.has(name)) problems.push(`${DIR}/${name} is listed in REVIEWED_WORKFLOWS but does not exist`);
  }
  const parsed = new Map<string, unknown>();
  for (const [name, text] of workflows) {
    try {
      parsed.set(name, parse(text));
    } catch (e) {
      problems.push(`${DIR}/${name} does not parse as YAML: ${(e as Error).message.split("\n")[0]}`);
    }
  }
  for (const [name, expected] of Object.entries(REVIEWED)) {
    if (!parsed.has(name)) continue;
    const d = firstDifference(parsed.get(name), expected, "");
    if (d) problems.push(`${DIR}/${name} differs from its reviewed shape at \`${d.replace(/^\./, "")}\``);
  }
  const documents: [string, unknown][] = [...parsed, [ACTION, parse(action)]];
  const secretAt: string[] = [];
  const tokenAt: [string, string][] = [];
  for (const [name, doc] of documents) {
    for (const [path, text] of strings(doc, "")) {
      if (/secrets/i.test(text)) secretAt.push(`${name}: ${path}`);
      if (expressionsIn(path, text).some((e) => READS_TOKEN.test(e))) tokenAt.push([`${name}: ${path}`, text]);
      if (/\.run$/.test(path) && text.includes("${{")) problems.push(`${name}: \`${path}\` interpolates a \${{ }} expression into a script; pass the value through env and validate it in the command`);
    }
  }
  const allowed = secretAt.length === 1 && secretAt[0] === SECRET_AT && isMapping(parsed.get("acceptance.yml")) && strings(parsed.get("acceptance.yml"), "").some(([p, v]) => `acceptance.yml: ${p}` === SECRET_AT && v === SECRET);
  if (!allowed) problems.push(`a secret may be named at exactly one place, ${SECRET_AT}; found it at ${secretAt.length === 0 ? "none" : secretAt.join(", ")}`);
  for (const [at, text] of tokenAt) {
    if (!TOKEN_AT.includes(at)) problems.push(`${at} reads the job's own token; it may be read only at ${TOKEN_AT.join(", ")} (GitLab #2863)`);
    else if (text !== WORKFLOW_TOKEN) problems.push(`${at} reads the job's own token as \`${text}\`, not exactly ${WORKFLOW_TOKEN}`);
  }
  for (const at of TOKEN_AT) if (!tokenAt.some(([found]) => found === at)) problems.push(`${at} is a reviewed place for the job's own token but does not read it`);
  for (const [name, doc] of parsed) {
    if (name !== "acceptance.yml" && triggers(doc).includes("pull_request_target")) problems.push(`${DIR}/${name} runs on pull_request_target; only acceptance.yml may, and it checks out the default branch's commit (GitLab#2876)`);
  }
  for (const [name, doc] of documents) {
    for (const [path, text] of strings(doc, "")) {
      if (/(?:^|\.)uses$/.test(path) && !text.startsWith("./") && !PINNED_ACTION.test(text)) problems.push(`${name}: \`${path}\` uses \`${text}\`, which is not pinned by a full commit sha (GitLab#2876)`);
    }
  }
  problems.push(...autoMergeProblems(parsed));
  return problems;
}

const root = process.cwd();
const readWorkflows = (): Map<string, string> => new Map(readNamesSafe(join(root, DIR)).sort().map((n) => [n, readFileSync(join(root, DIR, n), "utf8")]));
const WORKFLOWS = readWorkflows();
const ACTION_TEXT = readFileSync(join(root, ACTION), "utf8");

/** Replace exactly one occurrence, so a mutation that no longer applies fails the test instead of passing it. */
function mutate(text: string, from: string, to: string): string {
  expect(text.split(from).length - 1, `mutation target \`${from}\``).toBe(1);
  return text.replace(from, to);
}
const ACCEPTANCE = WORKFLOWS.get("acceptance.yml") ?? "";
const SELFTEST = WORKFLOWS.get("acceptance-selftest.yml") ?? "";
const withFile = (name: string, text: string): Map<string, string> => new Map([...WORKFLOWS, [name, text]]);
const GATE_ENV = "          GITHUB_TOKEN: ${{ github.token }}\n          GITLAB_TOKEN: ${{ secrets.HARVEY_GITLAB_READ_TOKEN }}\n";
const GATE_ENV_WITHOUT_SECRET = "          GITHUB_TOKEN: ${{ github.token }}\n";
const FRESHNESS = WORKFLOWS.get("freshness.yml") ?? "";
const OSV_STALENESS = WORKFLOWS.get("osv-staleness.yml") ?? "";
const ADVISORY_ENV = "        env:\n          HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n";
const FRESHNESS_WITHOUT_TOKEN = (): string => mutate(FRESHNESS, ADVISORY_ENV, "");
/** site-smoke.yml with `value` read into its check step's env: a workflow that holds no token. */
const smokeReading = (value: string): Map<string, string> => withFile("site-smoke.yml", mutate(WORKFLOWS.get("site-smoke.yml")!, "      - name: Production smoke\n", `      - name: Production smoke\n        env:\n          LEAK: ${value}\n`));
const AUTOMERGE = WORKFLOWS.get("dependabot-automerge.yml") ?? "";
const EPIC = WORKFLOWS.get("epic-builder-web.yml") ?? "";
const WATCH = WORKFLOWS.get("main-ci-watch.yml") ?? "";
const PINNED_CHECKOUT_LINE = `uses: ${CHECKOUT} # v7.0.1`;

describe("the hosted workflows are a reviewed list, and the acceptance workflows are pinned (GitLab #2724, 522-S1-2)", () => {
  it("the real files agree", () => {
    expect(workflowProblems(WORKFLOWS, ACTION_TEXT)).toEqual([]);
  });

  it("reads a population: every reviewed workflow, and the secret at its one place", () => {
    expect([...WORKFLOWS.keys()]).toEqual([...REVIEWED_WORKFLOWS.keys()].sort());
    expect(ACCEPTANCE).toContain(SECRET);
    expect(FRESHNESS).toContain(ADVISORY_ENV);
    expect(OSV_STALENESS).toContain(ADVISORY_ENV);
    expect(AUTOMERGE).toContain(FETCH_METADATA);
    expect(EPIC).toContain("pnpm run build");
    expect(WATCH).toContain("gh workflow run ci.yml");
    // Rule 6 and 7 read something: acceptance.yml is on pull_request_target, and pinned third-party actions are used.
    expect(triggers(parse(ACCEPTANCE))).toEqual(["pull_request_target"]);
    expect([...WORKFLOWS.values()].join("\n").match(/uses: [\w.-]+\/[\w./-]+@[0-9a-f]{40}/g)?.length).toBeGreaterThan(10);
  });

  it("does not count another github property as the token", () => {
    for (const value of ["${{ github.ref }}", "${{ github.event.pull_request.number }}", "${{ github.tokenless }}", "${{ hashFiles('.github/workflows/ci.yml') }}"]) {
      expect(workflowProblems(smokeReading(value), ACTION_TEXT), value).toEqual([]);
    }
  });

  const cases: [string, () => [Map<string, string>, string], RegExp][] = [
    ["an extra workflow file", () => [withFile("deploy.yml", "name: deploy\non: push\njobs: {}\n"), ACTION_TEXT], /\.github\/workflows\/deploy\.yml is not a reviewed workflow/],
    ["a listed workflow deleted", () => [new Map([...WORKFLOWS].filter(([n]) => n !== "acceptance-selftest.yml")), ACTION_TEXT], /acceptance-selftest\.yml is listed in REVIEWED_WORKFLOWS but does not exist/],
    ["pull_request_target with the default checkout (the ref dropped)", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "          ref: ${{ github.sha }}\n", "")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.1\.with/],
    ["pull_request_target checking out the head", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "ref: ${{ github.sha }}", "ref: ${{ github.event.pull_request.head.sha }}")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.1\.with\.ref`/],
    ["pull_request_target back on the event's base commit, which can be older than main (GitLab#3883)", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "ref: ${{ github.sha }}", "ref: ${{ github.event.pull_request.base.sha }}")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.1\.with\.ref`/],
    ["checkout credentials persisted", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "          persist-credentials: false\n      - uses: ./.github/actions/prepare\n      - name: Acceptance conservation", "          persist-credentials: true\n      - uses: ./.github/actions/prepare\n      - name: Acceptance conservation")), ACTION_TEXT], /acceptance\.yml differs[^]*steps\.1\.with\.persist-credentials/],
    ["the token job moved to pull_request (the merge ref, the pull request's code)", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "  pull_request_target:\n", "  pull_request:\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `on\.pull_request /],
    ["the token moved to the job env", () => [withFile("acceptance.yml", mutate(mutate(ACCEPTANCE, GATE_ENV, GATE_ENV_WITHOUT_SECRET), "    runs-on: ubuntu-24.04\n", "    env:\n      GITLAB_TOKEN: ${{ secrets.HARVEY_GITLAB_READ_TOKEN }}\n    runs-on: ubuntu-24.04\n")), ACTION_TEXT], /found it at acceptance\.yml: jobs\.acceptance\.env\.GITLAB_TOKEN/],
    ["the token moved to the workflow env", () => [withFile("acceptance.yml", mutate(mutate(ACCEPTANCE, GATE_ENV, GATE_ENV_WITHOUT_SECRET), "env:\n  AS_NODE:", "env:\n  GITLAB_TOKEN: ${{ secrets.HARVEY_GITLAB_READ_TOKEN }}\n  AS_NODE:")), ACTION_TEXT], /found it at acceptance\.yml: env\.GITLAB_TOKEN/],
    ["the token on the install step", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "      - uses: ./.github/actions/prepare\n", "      - uses: ./.github/actions/prepare\n        env:\n          GITLAB_TOKEN: ${{ secrets.HARVEY_GITLAB_READ_TOKEN }}\n")), ACTION_TEXT], /found it at acceptance\.yml: jobs\.acceptance\.steps\.2\.env\.GITLAB_TOKEN, acceptance\.yml: jobs\.acceptance\.steps\.3\.env\.GITLAB_TOKEN/],
    ["the token handed to the self-test", () => [withFile("acceptance-selftest.yml", mutate(SELFTEST, "      - name: Acceptance self-test\n", "      - name: Acceptance self-test\n        env:\n          GITLAB_TOKEN: ${{ secrets.HARVEY_GITLAB_READ_TOKEN }}\n")), ACTION_TEXT], /found it at[^]*acceptance-selftest\.yml: jobs\.selftest\.steps\.2\.env\.GITLAB_TOKEN/],
    ["a second secret", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, GATE_ENV, `${GATE_ENV}          EXTRA: \${{ secrets.OTHER }}\n`)), ACTION_TEXT], /a secret may be named at exactly one place[^]*steps\.3\.env\.EXTRA/],
    ["a secret in ci.yml", () => [withFile("ci.yml", mutate(WORKFLOWS.get("ci.yml")!, "          GITHUB_TOKEN: ${{ github.token }}\n          VERIFY_NEEDS:", "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n          VERIFY_NEEDS:")), ACTION_TEXT], /found it at[^]*ci\.yml: jobs\.verify/],
    ["a secret in the prepare action", () => [WORKFLOWS, `${ACTION_TEXT}\nnote: \${{ secrets.X }}\n`], /found it at[^]*action\.yml: note/],
    ["the workflow permissions widened", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "permissions:\n  contents: read\n\ndefaults:", "permissions:\n  contents: write\n\ndefaults:")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `permissions\.contents`/],
    ["the job permissions widened", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "      pull-requests: read\n", "      pull-requests: write\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.permissions\.pull-requests`/],
    ["a paths filter", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    types: [opened, edited, synchronize, reopened, ready_for_review]\n", "    types: [opened, edited, synchronize, reopened, ready_for_review]\n    paths: [src/**]\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `on\.pull_request_target\.paths \(an unreviewed key\)`/],
    ["a job-level if", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    runs-on: ubuntu-24.04\n", "    if: github.event.pull_request.head.repo.full_name == github.repository\n    runs-on: ubuntu-24.04\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.if \(an unreviewed key\)`/],
    ["the head-repository refusal changed to a skip (exit 0)", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, '"$GITHUB_REPOSITORY" "$GITHUB_REPOSITORY"\n            exit 1\n', '"$GITHUB_REPOSITORY" "$GITHUB_REPOSITORY"\n            exit 0\n')), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.0\.run`/],
    ["the base-branch refusal changed to a skip (exit 0)", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, '"$BASE_REF" "$DEFAULT_BRANCH"\n            exit 1\n', '"$BASE_REF" "$DEFAULT_BRANCH"\n            exit 0\n')), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.0\.run`/],
    ["the refusal step given an if", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "      - name: Refuse a pull request from another repository or into another branch\n", "      - name: Refuse a pull request from another repository or into another branch\n        if: false\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.0\.if \(an unreviewed key\)`/],
    ["the refusal removed", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, ACCEPTANCE.slice(ACCEPTANCE.indexOf("      - name: Refuse"), ACCEPTANCE.indexOf("      - uses: actions/checkout")), "")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps \(3 entries, the reviewed shape has 4\)`/],
    ["the branches filter removed (522-S2-1)", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    branches: [main]\n", "")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `on\.pull_request_target\.branches`/],
    ["the branches filter widened", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    branches: [main]\n", "    branches: [main, 'release/**']\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `on\.pull_request_target\.branches \(2 entries/],
    ["the branches filter swapped for branches-ignore", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    branches: [main]\n", "    branches-ignore: [gh-pages]\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `on\.pull_request_target\.branches-ignore \(an unreviewed key\)`/],
    ["the base-branch refusal removed", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, ACCEPTANCE.slice(ACCEPTANCE.indexOf('          if [ -z "$DEFAULT_BRANCH" ]'), ACCEPTANCE.indexOf("      - uses: actions/checkout")), "")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.0\.run`/],
    ["the base branch read from the head instead", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "BASE_REF: ${{ github.event.pull_request.base.ref }}", "BASE_REF: ${{ github.event.pull_request.head.ref }}")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.steps\.0\.env\.BASE_REF`/],
    ["the environment removed", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    environment: acceptance-gate\n", "")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.environment`/],
    ["the environment renamed", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, "    environment: acceptance-gate\n", "    environment: ci\n")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.environment`/],
    ["the image back on a tag", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, `image: ${IMAGE}`, "image: node:24.19.0-bookworm")), ACTION_TEXT], /acceptance\.yml differs from its reviewed shape at `jobs\.acceptance\.container\.image`/],
    ["event text interpolated into a script", () => [withFile("acceptance.yml", mutate(ACCEPTANCE, '--github-pr "$PR_NUMBER"', '--github-pr ${{ github.event.pull_request.number }}')), ACTION_TEXT], /acceptance\.yml: `jobs\.acceptance\.steps\.3\.run` interpolates a \$\{\{ \}\} expression/],
    ["a pull request title in a ci.yml script", () => [withFile("ci.yml", mutate(WORKFLOWS.get("ci.yml")!, "run: $AS_NODE pnpm test-deps merge </dev/null", 'run: echo "${{ github.event.pull_request.title }}"; $AS_NODE pnpm test-deps merge </dev/null')), ACTION_TEXT], /ci\.yml: `jobs\.verify\.steps\.\d+\.run` interpolates/],
    ["the self-test given the secret's trigger", () => [withFile("acceptance-selftest.yml", mutate(SELFTEST, "  pull_request:\n", "  pull_request_target:\n")), ACTION_TEXT], /acceptance-selftest\.yml differs from its reviewed shape at `on\.pull_request_target \(an unreviewed key\)`/],
    // GitLab #2863: the advisory checks' token is read on their one step each, and nowhere else.
    ["the advisory token on a third workflow's step", () => [withFile("semgrep-fixture-drift.yml", mutate(WORKFLOWS.get("semgrep-fixture-drift.yml")!, "      - name: Semgrep corpus rebuild compared in full\n", `      - name: Semgrep corpus rebuild compared in full\n${ADVISORY_ENV}`)), ACTION_TEXT], /semgrep-fixture-drift\.yml: jobs\.semgrep-fixture-drift\.steps\.2\.env\.HARVEY_GITHUB_ADVISORY_TOKEN reads the job's own token; it may be read only at/],
    ["the advisory token moved to the freshness workflow env", () => [withFile("freshness.yml", mutate(FRESHNESS_WITHOUT_TOKEN(), "env:\n  AS_NODE:", "env:\n  HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n  AS_NODE:")), ACTION_TEXT], /freshness\.yml: env\.HARVEY_GITHUB_ADVISORY_TOKEN reads the job's own token[^]*freshness\.yml: jobs\.freshness\.steps\.2\.env\.HARVEY_GITHUB_ADVISORY_TOKEN is a reviewed place for the job's own token but does not read it/],
    ["the advisory token moved to the freshness job env", () => [withFile("freshness.yml", mutate(FRESHNESS_WITHOUT_TOKEN(), "    runs-on: ubuntu-24.04\n", "    env:\n      HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n    runs-on: ubuntu-24.04\n")), ACTION_TEXT], /freshness\.yml: jobs\.freshness\.env\.HARVEY_GITHUB_ADVISORY_TOKEN reads the job's own token/],
    ["the advisory token also on the freshness install step", () => [withFile("freshness.yml", mutate(FRESHNESS, "      - uses: ./.github/actions/prepare\n", `      - uses: ./.github/actions/prepare\n${ADVISORY_ENV}`)), ACTION_TEXT], /freshness\.yml: jobs\.freshness\.steps\.1\.env\.HARVEY_GITHUB_ADVISORY_TOKEN reads the job's own token/],
    ["the advisory token interpolated into the freshness script", () => [withFile("freshness.yml", mutate(FRESHNESS, "          tools/harvey-tsx src/cli/osv-staleness.ts", "          HARVEY_GITHUB_ADVISORY_TOKEN=${{ github.token }} tools/harvey-tsx src/cli/osv-staleness.ts")), ACTION_TEXT], /freshness\.yml: `jobs\.freshness\.steps\.2\.run` interpolates[^]*freshness\.yml: jobs\.freshness\.steps\.2\.run reads the job's own token/],
    ["the advisory token dropped from osv-staleness", () => [withFile("osv-staleness.yml", mutate(OSV_STALENESS, ADVISORY_ENV, "")), ACTION_TEXT], /osv-staleness\.yml: jobs\.osv-staleness\.steps\.2\.env\.HARVEY_GITHUB_ADVISORY_TOKEN is a reviewed place for the job's own token but does not read it/],
    ["the advisory token read through another expression at its reviewed place", () => [withFile("osv-staleness.yml", mutate(OSV_STALENESS, "HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}", "HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token || 'none' }}")), ACTION_TEXT], /osv-staleness\.yml: jobs\.osv-staleness\.steps\.2\.env\.HARVEY_GITHUB_ADVISORY_TOKEN reads the job's own token as `\$\{\{ github\.token \|\| 'none' \}\}`, not exactly/],
    ["the token in index spelling", () => [smokeReading("${{ github['token'] }}"), ACTION_TEXT], /site-smoke\.yml: jobs\.site-smoke\.steps\.2\.env\.LEAK reads the job's own token/],
    ["the token in upper case without spaces", () => [smokeReading("${{GITHUB.TOKEN}}"), ACTION_TEXT], /site-smoke\.yml: jobs\.site-smoke\.steps\.2\.env\.LEAK reads the job's own token/],
    ["the whole github context serialised", () => [smokeReading("${{ toJSON(github) }}"), ACTION_TEXT], /site-smoke\.yml: jobs\.site-smoke\.steps\.2\.env\.LEAK reads the job's own token/],
    // 81-S1-1: the runner does not end an expression at a `}}` inside a quoted literal, so the read after one counts.
    ["the token after a quoted `}}` literal", () => [smokeReading("${{ '}}' && github.token }}"), ACTION_TEXT], /site-smoke\.yml: jobs\.site-smoke\.steps\.2\.env\.LEAK reads the job's own token/],
    ["the token formatted through a brace-pair format string", () => [smokeReading("${{ format('{{ {0} }}', github.token) }}"), ACTION_TEXT], /site-smoke\.yml: jobs\.site-smoke\.steps\.2\.env\.LEAK reads the job's own token/],
    ["the token read by a step condition", () => [withFile("site-smoke.yml", mutate(WORKFLOWS.get("site-smoke.yml")!, "      - name: Production smoke\n", "      - name: Production smoke\n        if: github.token != ''\n")), ACTION_TEXT], /site-smoke\.yml: jobs\.site-smoke\.steps\.2\.if reads the job's own token/],
    // GitLab#2876: the safety properties of the Dependabot automerge, the epic-builder-web build and main's ci watch.
    ["the automerge author check dropped", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "    name: read the Dependabot update\n    if: github.event.pull_request.user.login == 'dependabot[bot]' && ", "    name: read the Dependabot update\n    if: ")), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `jobs\.metadata\.if`/],
    // 88-S1-1, 88-R1-2: a push by anyone, and a failed metadata job, must still reach the turn-off path.
    ["an actor test put back in the decision job's condition", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, `    if: "!cancelled() && github.event.pull_request.user.login`, `    if: "!cancelled() && github.actor == 'dependabot[bot]' && github.event.pull_request.user.login`)), ACTION_TEXT], /job automerge tests the actor in its condition, so a push by anyone else skips the job that turns auto-merge off/],
    ["the decision job skipped when the metadata job fails", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, `    if: "!cancelled() && github.event`, `    if: "github.event`)), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `jobs\.automerge\.if`/],
    ["auto-merge turned on without --match-head-commit", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, 'gh pr merge --auto --merge --match-head-commit "$HEAD_SHA" "$PR_URL"', 'gh pr merge --auto --merge "$PR_URL"')), ACTION_TEXT], /job automerge turns on auto-merge without --match-head-commit "\$HEAD_SHA": `gh pr merge --auto --merge "\$PR_URL"`/],
    ["the head pinned to another commit than the event's head", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "HEAD_SHA: ${{ github.event.pull_request.head.sha }}", "HEAD_SHA: ${{ github.sha }}")), ACTION_TEXT], /job automerge turns on auto-merge, and its step's HEAD_SHA is not/],
    ["the turn-off path removed", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, 'gh pr merge --disable-auto "$PR_URL" </dev/null || {', "true || {")), ACTION_TEXT], /job automerge runs gh pr merge and can never turn auto-merge off/],
    ["the automerge moved to pull_request_target", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "on:\n  pull_request:\n", "on:\n  pull_request_target:\n")), ACTION_TEXT], /dependabot-automerge\.yml differs[^\n]*on\.pull_request[^]*dependabot-automerge\.yml runs on pull_request_target; only acceptance\.yml may/],
    ["a checkout of the pull request's head in the automerge job", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "    steps:\n      - name: Turn on", `    steps:\n      - uses: ${CHECKOUT}\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - name: Turn on`)), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `jobs\.automerge\.steps \(2 entries, the reviewed shape has 1\)`[^]*job automerge runs gh pr merge beside a `uses:` step/],
    ["fetch-metadata on a movable tag", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, `${FETCH_METADATA} # v3.1.0`, "dependabot/fetch-metadata@v3")), ACTION_TEXT], /jobs\.metadata\.steps\.0\.uses`[^]*`jobs\.metadata\.steps\.0\.uses` uses `dependabot\/fetch-metadata@v3`, which is not pinned by a full commit sha/],
    ["the metadata job's token given write", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "      pull-requests: read\n", "      pull-requests: write\n")), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `jobs\.metadata\.permissions\.pull-requests`/],
    ["the automerge workflow's permissions widened", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "permissions: {}\n", "permissions: write-all\n")), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `permissions`/],
    ["the write token handed to the third-party action's job", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "      - id: metadata\n", "      - id: metadata\n        env:\n          GH_TOKEN: ${{ github.token }}\n")), ACTION_TEXT], /dependabot-automerge\.yml: jobs\.metadata\.steps\.0\.env\.GH_TOKEN reads the job's own token/],
    ["the merge commit swapped for a squash", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, 'gh pr merge --auto --merge --match-head-commit "$HEAD_SHA"', 'gh pr merge --auto --squash --match-head-commit "$HEAD_SHA"')), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `jobs\.automerge\.steps\.0\.run \(its sha256 is/],
    ["a major let through", () => [withFile("dependabot-automerge.yml", mutate(AUTOMERGE, "version-update:semver-minor | version-update:semver-patch)", "version-update:semver-major | version-update:semver-minor | version-update:semver-patch)")), ACTION_TEXT], /dependabot-automerge\.yml differs from its reviewed shape at `jobs\.automerge\.steps\.0\.run \(its sha256 is/],
    ["the epic-builder-web build given a paths filter", () => [withFile("epic-builder-web.yml", mutate(EPIC, "on:\n  pull_request:\n", "on:\n  pull_request:\n    paths: [epic-builder-web/**]\n")), ACTION_TEXT], /epic-builder-web\.yml differs from its reviewed shape at `on\.pull_request`/],
    ["the epic-builder-web build given a job-level if", () => [withFile("epic-builder-web.yml", mutate(EPIC, "    runs-on: ubuntu-24.04\n", "    if: github.event_name == 'workflow_dispatch'\n    runs-on: ubuntu-24.04\n")), ACTION_TEXT], /epic-builder-web\.yml differs from its reviewed shape at `jobs\.epic-builder-web\.if \(an unreviewed key\)`/],
    ["the epic-builder-web build handed the token", () => [withFile("epic-builder-web.yml", mutate(EPIC, '          NEXT_TELEMETRY_DISABLED: "1"\n', '          NEXT_TELEMETRY_DISABLED: "1"\n          GH_TOKEN: ${{ github.token }}\n')), ACTION_TEXT], /epic-builder-web\.yml: jobs\.epic-builder-web\.steps\.2\.env\.GH_TOKEN reads the job's own token/],
    ["main's ci watch handed a secret", () => [withFile("main-ci-watch.yml", mutate(WATCH, "GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ${{ secrets.OTHER }}")), ACTION_TEXT], /found it at[^\n]*main-ci-watch\.yml: jobs\.main-ci-watch\.steps\.0\.env\.GH_TOKEN/],
    ["main's ci watch given write to contents", () => [withFile("main-ci-watch.yml", mutate(WATCH, "      contents: read\n", "      contents: write\n")), ACTION_TEXT], /main-ci-watch\.yml differs from its reviewed shape at `jobs\.main-ci-watch\.permissions\.contents`/],
    ["an action on a tag in another workflow", () => [withFile("site-smoke.yml", mutate(WORKFLOWS.get("site-smoke.yml")!, PINNED_CHECKOUT_LINE, "uses: actions/checkout@v4")), ACTION_TEXT], /site-smoke\.yml: `jobs\.site-smoke\.steps\.0\.uses` uses `actions\/checkout@v4`, which is not pinned/],
    ["an action on a branch in the prepare action", () => [WORKFLOWS, `${ACTION_TEXT}\n    - uses: actions/cache@main\n`], /action\.yml: `runs\.steps\.\d+\.uses` uses `actions\/cache@main`, which is not pinned/],
    ["another reviewed workflow moved to pull_request_target", () => [withFile("site-smoke.yml", mutate(WORKFLOWS.get("site-smoke.yml")!, "on:\n  workflow_dispatch:\n", "on:\n  pull_request_target:\n")), ACTION_TEXT], /site-smoke\.yml runs on pull_request_target; only acceptance\.yml may/],
    ["pull_request_target in the list spelling", () => [withFile("deploy.yml", "name: deploy\non: [push, pull_request_target]\njobs: {}\n"), ACTION_TEXT], /deploy\.yml runs on pull_request_target/],
    ["pull_request_target in the bare spelling", () => [withFile("deploy.yml", "name: deploy\non: pull_request_target\njobs: {}\n"), ACTION_TEXT], /deploy\.yml runs on pull_request_target/],
  ];

  it.each(cases)("a planted %s is reported", (_name, apply, expected) => {
    const [workflows, action] = apply();
    const found = workflowProblems(workflows, action);
    expect(found.length).toBeGreaterThan(0);
    expect(found.join("\n")).toMatch(expected);
  });

  it("reports every file that drifted when several drift in one run, whichever order they are planted in", () => {
    const planted: [string, string][] = [
      ["deploy.yml", "name: deploy\non: push\njobs: {}\n"],
      ["acceptance.yml", mutate(ACCEPTANCE, "      pull-requests: read\n", "      pull-requests: write\n")],
      ["acceptance-selftest.yml", mutate(SELFTEST, "      - name: Acceptance self-test\n", "      - name: Acceptance self-test\n        env:\n          GITLAB_TOKEN: ${{ secrets.HARVEY_GITLAB_READ_TOKEN }}\n")],
    ];
    for (const order of [planted, [...planted].reverse()]) {
      const files = new Map(WORKFLOWS);
      for (const [name, text] of order) files.set(name, text);
      const found = workflowProblems(files, ACTION_TEXT).join("\n");
      expect(found).toMatch(/deploy\.yml is not a reviewed workflow/);
      expect(found).toMatch(/acceptance\.yml differs[^\n]*pull-requests/);
      expect(found).toMatch(/acceptance-selftest\.yml differs[^\n]*steps\.2\.env/);
      expect(found).toMatch(/found it at[^\n]*acceptance-selftest\.yml/);
    }
  });

  it("names every misplaced token read when several are planted in one run, whichever order they are planted in (GitLab #2863)", () => {
    const planted: [string, string][] = [
      ["semgrep-fixture-drift.yml", mutate(WORKFLOWS.get("semgrep-fixture-drift.yml")!, "      - name: Semgrep corpus rebuild compared in full\n", `      - name: Semgrep corpus rebuild compared in full\n${ADVISORY_ENV}`)],
      ["freshness.yml", mutate(FRESHNESS_WITHOUT_TOKEN(), "env:\n  AS_NODE:", "env:\n  HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n  AS_NODE:")],
      ["osv-staleness.yml", mutate(OSV_STALENESS, "      - name: OSV staleness\n", "      - name: OSV staleness\n        if: github.token != ''\n")],
    ];
    for (const order of [planted, [...planted].reverse()]) {
      const files = new Map(WORKFLOWS);
      for (const [name, text] of order) files.set(name, text);
      const found = workflowProblems(files, ACTION_TEXT).join("\n");
      expect(found).toMatch(/semgrep-fixture-drift\.yml: jobs\.semgrep-fixture-drift\.steps\.2\.env\.HARVEY_GITHUB_ADVISORY_TOKEN reads/);
      expect(found).toMatch(/freshness\.yml: env\.HARVEY_GITHUB_ADVISORY_TOKEN reads/);
      expect(found).toMatch(/freshness\.yml: jobs\.freshness\.steps\.2\.env\.HARVEY_GITHUB_ADVISORY_TOKEN is a reviewed place[^\n]*does not read it/);
      expect(found).toMatch(/osv-staleness\.yml: jobs\.osv-staleness\.steps\.2\.if reads/);
      expect(found).not.toMatch(/osv-staleness\.yml: jobs\.osv-staleness\.steps\.2\.env[^\n]*does not read it/);
    }
  });
});

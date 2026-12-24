import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { assessOutsiderChains, checkOutsiderChain, OUTSIDER_CHAIN_CLASS } from "./gha-outsider-chain.js";
import { checkWorkflowPermissions } from "./gha-permissions.js";
import { MechanicalScanContext } from "./mechanical-context.js";

const fixtures = fileURLToPath(new URL("./__fixtures__/gha-outsider-chain", import.meta.url));
const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })));

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-gha-chain-"));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}
/** A tree holding the named fixtures as its workflows; `as` renames one. */
function withFixtures(names: readonly string[], as: (name: string, index: number) => string = (name) => name): string {
  const root = tree({ ".github/workflows/.keep": "" });
  names.forEach((name, index) => cpSync(join(fixtures, `${name}.yml`), join(root, ".github", "workflows", `${as(name, index)}.yml`)));
  return root;
}
const workflow = (text: string, extra: Record<string, string> = {}): string => tree({ ".github/workflows/w.yml": text, ...extra });
const deciders = (root: string): string[][] => assessOutsiderChains(root).chains.map(({ decidedBy }) => decidedBy.map(({ decider }) => decider));

const REPORTED = {
  "comment-positive": [],
  "target-positive": ["event-policy"],
  "target-git-fetch": ["event-policy"],
  "target-secrets-read-only": ["event-policy"],
  "job-widens-token": ["event-policy"],
  "no-permissions-block": ["event-policy", "default-token-permission"],
} as const;
const SILENT = ["target-twin-no-head-checkout", "target-twin-read-only-token", "target-twin-pull-request", "target-twin-no-opt-in", "job-narrows-token", "comment-twin-members-only"];

describe("the fixtures of the outsider chain (GitLab #3500)", () => {
  it("has a row for every fixture", () => {
    expect(readdirSync(fixtures).sort()).toEqual([...Object.keys(REPORTED), ...SILENT].map((name) => `${name}.yml`).sort());
  });

  it.each(Object.entries(REPORTED))("%s is reported once, open on %j", (name, open) => {
    const { findings, chains } = assessOutsiderChains(withFixtures([name]));
    expect(findings).toHaveLength(1);
    expect(chains[0]!.decidedBy.map(({ decider }) => decider)).toEqual(open);
    expect(findings[0]!.precisionTier).toBe(open.length === 0 ? "high" : "review");
  });

  it.each(SILENT)("%s is silent and leaves nothing undecided", (name) => {
    const { findings, unresolved, jobsExamined } = assessOutsiderChains(withFixtures([name]));
    expect({ findings, unresolved, jobsExamined }).toEqual({ findings: [], unresolved: [], jobsExamined: 1 });
  });

  it("gives each workflow the same verdict when all are read in one run, in either order", () => {
    const names = [...Object.keys(REPORTED), ...SILENT];
    for (const order of [names, [...names].reverse()]) {
      const { findings } = assessOutsiderChains(withFixtures(order, (name, index) => `${String(index).padStart(2, "0")}-${name}`));
      const reported = findings.map(({ location }) => /\/\d\d-([\w-]+)\.yml/.exec(location)![1]!);
      expect(reported.sort()).toEqual(Object.keys(REPORTED).sort());
    }
  });

  it("reads the same through a scan context as from the directory", () => {
    const root = withFixtures([...Object.keys(REPORTED), ...SILENT]);
    const context = new MechanicalScanContext(root);
    expect(assessOutsiderChains(context)).toEqual(assessOutsiderChains(root));
    context.dispose();
  });
});

describe("what a chain finding says", () => {
  it("names each link, the secrets and id-token with file and line", () => {
    const [finding] = checkOutsiderChain(withFixtures(["comment-positive"]));
    const at = (line: number): string => `(.github/workflows/comment-positive.yml:${line})`;
    expect(finding).toMatchObject({ id: "CI-GHA-OUTSIDER-CHAIN-comment-positive.yml-preview", severity: "High", location: ".github/workflows/comment-positive.yml:21", taxonomy: OUTSIDER_CHAIN_CLASS.writeTaxonomy });
    expect(finding!.evidence).toContain(`\`issue_comment\` ${at(5)}`);
    expect(finding!.evidence).toContain(`\`actions/checkout\` ${at(21)}`);
    expect(finding!.evidence).toContain(`\`contents: write\` ${at(16)}`);
    expect(finding!.evidence).toContain(`\`id-token: write\` ${at(17)}`);
    expect(finding!.evidence).toContain(`\`NPM_TOKEN\` ${at(24)}`);
  });

  it("gives the line of the command inside a script", () => {
    expect(checkOutsiderChain(withFixtures(["target-git-fetch"]))[0]!.location).toBe(".github/workflows/target-git-fetch.yml:19");
  });

  it("names the setting that decides an open link, and asserts nothing", () => {
    const [finding] = checkOutsiderChain(withFixtures(["no-permissions-block"]));
    expect(finding!.title).toContain("may run");
    expect(finding!.evidence).toContain("Workflow permissions");
    expect(finding!.evidence).toContain("Actions event policy");
    expect(finding!.impact).toMatch(/^If the open points are confirmed/);
  });

  it("reports secrets in reach of a read-only token as their own finding, without claiming write access", () => {
    const [finding] = checkOutsiderChain(withFixtures(["target-secrets-read-only"]));
    expect(finding).toMatchObject({ id: "CI-GHA-OUTSIDER-SECRETS-target-secrets-read-only.yml-build", taxonomy: OUTSIDER_CHAIN_CLASS.secretsTaxonomy });
    expect(finding!.title).not.toContain("write access");
    expect(finding!.evidence).toContain("`NPM_TOKEN`");
  });

  it("points at the ids the token check gives the same file", () => {
    const root = workflow("on: pull_request_target\njobs:\n  a:\n    permissions: write-all\n    steps:\n      - run: gh pr checkout 1 && make\n");
    const ids = checkWorkflowPermissions(root).map(({ id }) => id);
    expect(ids).toHaveLength(1);
    expect(assessOutsiderChains(root).chains[0]!.tokenFindingIds).toEqual(ids);
    const unset = withFixtures(["no-permissions-block"]);
    expect(assessOutsiderChains(unset).chains[0]!.tokenFindingIds).toEqual(checkWorkflowPermissions(unset).map(({ id }) => id));
  });
});

const HEAD_SHA = "${{ github.event.pull_request.head.sha }}";
const target = (uses: string, withText: string): string => `on: pull_request_target
permissions: { contents: write }
jobs:
  build:
    steps:
      - uses: ${uses}
        with: { ${withText} }
      - run: make
`;

describe("the checkout action's own refusal", () => {
  it.each([
    ["actions/checkout@v1", ["event-policy"]],
    ["actions/checkout@v4.3.1", ["event-policy"]],
    ["actions/checkout@v6.0.3", ["event-policy"]],
    ["actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", ["event-policy", "checkout-version"]],
    ["actions/checkout@main", ["event-policy", "checkout-version"]],
  ])("%s without the opt-in is open on %j", (uses, open) => {
    expect(deciders(workflow(target(uses, `ref: "${HEAD_SHA}"`)))).toEqual([open]);
  });

  it.each(["v2", "v2.8.0", "v3.7.0", "v4.4.0", "v5.1.0", "v6.1.0", "v7.0.1", "v8"])("%s refuses a fork's code", (version) => {
    expect(deciders(workflow(target(`actions/checkout@${version}`, `ref: "${HEAD_SHA}"`)))).toEqual([]);
  });

  it("is open when the opt-in is computed", () => {
    expect(deciders(workflow(target("actions/checkout@v4", `ref: "${HEAD_SHA}", allow-unsafe-pr-checkout: "\${{ vars.UNSAFE }}"`)))).toEqual([["event-policy", "checkout-version"]]);
  });
});

describe("whose code the checkout names", () => {
  const opted = (ref: string): string => workflow(target("actions/checkout@v4", `${ref}, allow-unsafe-pr-checkout: true`));

  it.each([
    'ref: "refs/pull/${{ github.event.number }}/merge"',
    'ref: "${{ github.event.pull_request.head.sha || github.sha }}"',
    'ref: "${{ github.event_name == \'pull_request_target\' && github.event.pull_request.head.sha || github.ref }}"',
    'ref: "${{ format(\'refs/pull/{0}/head\', github.event.pull_request.number) }}"',
    'repository: "${{ github.event.pull_request.head.repo.full_name }}", ref: "${{ github.head_ref }}"',
  ])("%s is the contributor's", (ref) => expect(checkOutsiderChain(opted(ref))).toHaveLength(1));

  it.each([
    'ref: "${{ github.event.pull_request.base.sha }}"',
    'ref: "${{ github.sha || github.event.pull_request.head.sha }}"',
    'ref: "${{ github.event.workflow_run.head_sha }}"',
    'repository: acme/shared, ref: "${{ github.head_ref }}"',
  ])("%s is not", (ref) => {
    const { findings, unresolved } = assessOutsiderChains(opted(ref));
    expect([findings, unresolved]).toEqual([[], []]);
  });

  it.each(['ref: "${{ github.head_ref }}"', 'ref: "${{ steps.pr.outputs.sha }}"'])("%s is counted as undecided", (ref) => {
    const root = workflow(target("actions/checkout@v4.3.1", ref));
    expect(assessOutsiderChains(root)).toMatchObject({ findings: [], unresolved: [{ kind: "checkout-ref", location: ".github/workflows/w.yml:7", job: "build" }] });
  });
});

describe("who gets past the conditions", () => {
  const gated = (condition: string, job = ""): string => workflow(`on: { pull_request_target: { types: [opened, labeled] } }
permissions: { contents: write }
jobs:
  build:
    if: ${JSON.stringify(condition)}
${job}    steps:
      - run: gh pr checkout 1 && make
`);

  it.each([
    "github.event.pull_request.head.repo.full_name == github.repository",
    "${{ !github.event.pull_request.head.repo.fork }}",
    "github.event_name == 'push'",
    "always() && github.event.pull_request.user.login == 'dependabot[bot]'",
    "github.event.pull_request.author_association == 'MEMBER' || github.event.pull_request.author_association == 'OWNER'",
  ])("%s stops an outsider", (condition) => expect(checkOutsiderChain(gated(condition))).toEqual([]));

  it.each([
    "github.event.pull_request.head.repo.full_name != github.repository",
    "github.event.action != 'closed' && !github.event.pull_request.draft",
    "github.actor != 'dependabot[bot]'",
  ])("%s does not", (condition) => expect(deciders(gated(condition))).toEqual([["event-policy"]]));

  it.each(["contains(github.event.pull_request.labels.*.name, 'safe')", "vars.ENABLED == 'true'", "this is not an expression"])("%s is left open", (condition) => {
    expect(deciders(gated(condition))).toEqual([["event-policy", "condition"]]);
  });

  it("leaves a label-started job open on the person who labels", () => {
    expect(deciders(gated("github.event.action == 'labeled'"))).toEqual([["event-policy", "team-member-action"]]);
  });

  it("leaves an environment open on its protection rules, by name", () => {
    const { chains } = assessOutsiderChains(gated("true", "    environment: { name: preview }\n"));
    expect(chains[0]!.decidedBy[1]).toMatchObject({ decider: "environment-protection", name: "preview", at: ".github/workflows/w.yml:6" });
  });

  it("follows the jobs a job needs", () => {
    const needs = (condition: string, own = ""): string => workflow(`on: pull_request_target
permissions: { contents: write }
jobs:
  gate:
    if: ${condition}
    steps: [{ run: echo ok }]
  build:
    needs: gate
${own}    steps:
      - run: gh pr checkout 1 && make
`);
    const forkCheck = "github.event.pull_request.head.repo.fork == false";
    expect(checkOutsiderChain(needs(forkCheck))).toEqual([]);
    expect(checkOutsiderChain(needs(forkCheck, "    if: always()\n"))).toHaveLength(1);
  });
});

describe("workflow_run", () => {
  const follower = `on: { workflow_run: { workflows: [CI] } }
permissions: { contents: write }
jobs:
  report:
    steps:
      - uses: actions/checkout@v4
        with: { ref: "\${{ github.event.workflow_run.head_sha }}", allow-unsafe-pr-checkout: true }
      - run: make
`;
  const upstream = (on: string): Record<string, string> => ({ ".github/workflows/ci.yml": `name: CI\non: ${on}\njobs: { t: { steps: [{ run: make }] } }\n` });

  it("is open on the fork approval setting when it follows a pull_request workflow", () => {
    expect(deciders(workflow(follower, upstream("[push, pull_request]")))).toEqual([["fork-run-approval"]]);
  });
  it("is silent when the workflow it follows never runs for an outsider", () => {
    expect(deciders(workflow(follower, upstream("push")))).toEqual([]);
  });
  it("is open on the workflow it follows when the tree does not hold it", () => {
    expect(deciders(workflow(follower))).toEqual([["upstream-workflow"]]);
  });
  it("counts an artifact of the triggering run", () => {
    const root = workflow("on: { workflow_run: { workflows: [CI] } }\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - uses: actions/download-artifact@v4\n        with: { run-id: \"${{ github.event.workflow_run.id }}\" }\n", upstream("pull_request"));
    expect(assessOutsiderChains(root)).toMatchObject({ findings: [], unresolved: [{ kind: "artifact" }] });
  });
});

describe("reusable workflows and composite actions", () => {
  const caller = (permission: string, uses = "./.github/workflows/build.yml"): string => `on: pull_request_target
permissions: { ${permission} }
jobs:
  call:
    uses: ${uses}
    with: { ref: "${HEAD_SHA}" }
`;
  const called = { ".github/workflows/build.yml": `on: { workflow_call: { inputs: { ref: { type: string } } } }
permissions: { contents: write }
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with: { ref: "\${{ inputs.ref }}", allow-unsafe-pr-checkout: true }
      - run: make
` };

  it("follows a reusable workflow in the tree, with the caller's inputs", () => {
    expect(checkOutsiderChain(workflow(caller("contents: write"), called))).toMatchObject([{ id: "CI-GHA-OUTSIDER-CHAIN-w.yml-call.build", location: ".github/workflows/build.yml:7" }]);
  });
  it("caps the called workflow's token at the caller's", () => {
    expect(checkOutsiderChain(workflow(caller("contents: read"), called))).toEqual([]);
  });
  it("counts a reusable workflow outside the tree", () => {
    const root = workflow(caller("contents: write", "acme/ci/.github/workflows/build.yml@v1"));
    expect(assessOutsiderChains(root)).toMatchObject({ findings: [], unresolved: [{ kind: "reusable-workflow", location: ".github/workflows/w.yml:5", job: "call" }] });
  });
  it("ends on a workflow that calls itself", () => {
    const root = workflow("on: [pull_request_target, workflow_call]\npermissions: { contents: write }\njobs: { again: { uses: ./.github/workflows/w.yml } }\n");
    expect(assessOutsiderChains(root)).toMatchObject({ findings: [], unresolved: [{ kind: "reusable-workflow" }] });
  });
  it("follows a composite action in the tree", () => {
    const root = workflow("on: pull_request_target\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/get\n      - run: make\n", {
      ".github/actions/get/action.yml": "runs:\n  using: composite\n  steps:\n    - run: gh pr checkout ${{ github.event.number }}\n",
    });
    expect(checkOutsiderChain(root)).toMatchObject([{ location: ".github/actions/get/action.yml:4" }]);
  });
  it("counts a third-party action, and only where the job has something to lose", () => {
    const uses = (permission: string): string => workflow(`on: pull_request_target\npermissions: { contents: ${permission} }\njobs:\n  a:\n    steps:\n      - uses: acme/checkout-pr@v1\n      - uses: actions/setup-node@v4\n`);
    expect(assessOutsiderChains(uses("write")).unresolved).toMatchObject([{ kind: "action", location: ".github/workflows/w.yml:6" }]);
    expect(assessOutsiderChains(uses("read")).unresolved).toEqual([]);
  });
});

describe("scripts", () => {
  const script = (run: string): string => workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - run: |\n${run.split("\n").map((line) => `          ${line}`).join("\n")}\n`);
  const FETCH = "git fetch origin refs/pull/${{ github.event.issue.number }}/head";

  it("is firm when the fetched commit is checked out and a command follows", () => {
    expect(deciders(script(`${FETCH}\ngit checkout FETCH_HEAD\nnpm ci`))).toEqual([[]]);
  });
  it("is open when nothing puts the commit in the working tree, or nothing runs after it", () => {
    expect(deciders(script(`${FETCH}\nnpm run lint`))).toEqual([["code-execution"]]);
    expect(deciders(script("gh pr checkout 1\necho done"))).toEqual([["code-execution"]]);
  });
  it("does not read a comment or a printed message as a command", () => {
    expect(checkOutsiderChain(script('# gh pr checkout 1\necho "run gh pr checkout 1"\nmake'))).toEqual([]);
  });
  it("is open when an earlier step checks the commenter's access", () => {
    expect(deciders(script("gh api repos/o/r/collaborators/x/permission\ngh pr checkout 1\nmake"))).toEqual([["access-check"]]);
  });
});

describe("a workflow file that is not readable as one", () => {
  it.each([
    ["a syntax error", "on: [push\njobs: }"],
    ["a list", "- a\n- b\n"],
    ["an alias that multiplies", `a: &a [${"x,".repeat(400)}]\nb: &b [${"*a,".repeat(400)}]\nc: [${"*b,".repeat(400)}]\n`],
    ["deep nesting", `on: ${"[".repeat(5000)}${"]".repeat(5000)}\n`],
  ])("counts %s and still reads the next file", (_name, text) => {
    const root = withFixtures(["comment-positive"]);
    writeFileSync(join(root, ".github", "workflows", "a.yml"), text);
    const { findings, unresolved, workflowsExamined } = assessOutsiderChains(root);
    expect(unresolved).toMatchObject([{ kind: "workflow-not-read", location: ".github/workflows/a.yml" }]);
    expect(findings).toHaveLength(1);
    expect(workflowsExamined).toEqual([".github/workflows/comment-positive.yml"]);
  });
});

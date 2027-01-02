import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Alias, parseDocument, YAMLMap } from "yaml";
import type { Finding } from "../findings.js";
import { readNamesSafe } from "../fs-walk.js";
import { assessOutsiderChains, checkOutsiderChain, linkOutsiderChains, OUTSIDER_CHAIN_CLASS } from "./gha-outsider-chain.js";
import { checkWorkflowPermissions } from "./gha-permissions.js";
import { sourceOf } from "./gha-expression.js";
import { shellStatements } from "./gha-shell.js";
import { redactedPath } from "./evidence-label.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { parseSemgrepFindings } from "./semgrep.js";

vi.mock("yaml", async (original) => {
  const real = await original<typeof import("yaml")>();
  return { ...real, parseDocument: vi.fn(real.parseDocument) };
});

vi.mock("./evidence-label.js", async (original) => {
  const real = await original<typeof import("./evidence-label.js")>();
  return { ...real, redactedPath: vi.fn(real.redactedPath) };
});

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
    expect(readNamesSafe(fixtures).sort()).toEqual([...Object.keys(REPORTED), ...SILENT].map((name) => `${name}.yml`).sort());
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

});

// Semgrep's own row for a checkout step, through the adapter that writes it: the match starts at the step's line.
const checkoutRow = (path: string, line: number): Finding => parseSemgrepFindings({ results: [{
  check_id: "yaml.github-actions.security.pull-request-target-code-checkout.pull-request-target-code-checkout",
  path, start: { line, col: 9 }, end: { line: line + 3, col: 1 }, extra: { severity: "ERROR", message: "m", metadata: {} },
}] } as never)[0]!;

describe("the rows that report one link of a chain on their own", () => {
  const W = ".github/workflows/w.yml";
  const job = (id: string, permission: string): string => `  ${id}:
    permissions: ${permission}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: "${"${{ github.event.pull_request.head.sha }}"}"
          allow-unsafe-pr-checkout: true
      - run: make
`;
  const linked = (root: string, extra: Finding[] = [], reversed = false): Record<string, string> => {
    const rows = [...checkOutsiderChain(root), ...checkWorkflowPermissions(root), ...extra];
    return Object.fromEntries(linkOutsiderChains(reversed ? rows.reverse() : rows).map(({ id, evidence }) => [id, /Also reported as .*$/.exec(evidence)?.[0] ?? ""]));
  };

  it("names the token's row and the checkout's row, once each, and changes neither", () => {
    const root = workflow(`on: pull_request_target\njobs:\n${job("a", "write-all")}`);
    const components = [...checkWorkflowPermissions(root), checkoutRow(W, 6)];
    const rows = linkOutsiderChains([...checkOutsiderChain(root), ...components]);
    expect(rows.slice(1)).toEqual(components);
    expect(rows[0]!.evidence).toMatch(/Also reported as rows of their own: CI-GHA-WRITE-ALL-w\.yml \(the token's permission, \.github\/workflows\/w\.yml:4\) and SEM-1 \(the checkout, \.github\/workflows\/w\.yml:6\)\. Each describes one link of this chain, so count them as one exposure\.$/);
  });

  it("names the row for a missing permissions block", () => {
    const text = linked(withFixtures(["no-permissions-block"]))["CI-GHA-OUTSIDER-CHAIN-no-permissions-block.yml-build"];
    expect(text).toContain("a row of its own: CI-GHA-NO-PERMISSIONS-no-permissions-block.yml");
  });

  // Several jobs and files in one scan, in both orders: each chain names its own links and no other job's.
  it.each([false, true])("keeps two jobs and two files apart (reversed: %s)", (reversed) => {
    const root = workflow(`on: pull_request_target\njobs:\n${job("a", "write-all")}${job("b", "{ contents: write }")}`, {
      ".github/workflows/x.yml": `on: pull_request_target\npermissions: write-all\njobs: { a: { steps: [{ run: gh pr checkout 1 && make }] } }\n`,
    });
    const rows = linked(root, [{ ...checkoutRow(W, 6), id: "SEM-1" }, { ...checkoutRow(W, 14), id: "SEM-2" }], reversed);
    expect(rows["CI-GHA-OUTSIDER-CHAIN-w.yml-a"]).toMatch(/CI-GHA-WRITE-ALL-w\.yml .* and SEM-1 /);
    expect(rows["CI-GHA-OUTSIDER-CHAIN-w.yml-b"]).toMatch(/^Also reported as a row of its own: SEM-2 /);
    expect(rows["CI-GHA-OUTSIDER-CHAIN-x.yml-a"]).toMatch(/^Also reported as a row of its own: CI-GHA-WRITE-ALL-x\.yml /);
  });

  it("masks the path of each of Semgrep's rows once, however many chains there are", () => {
    const jobs = Array.from({ length: 20 }, (_, index) => job(`j${index}`, "{ contents: write }")).join("");
    const chains = checkOutsiderChain(workflow(`on: pull_request_target\njobs:\n${jobs}`));
    const others = Array.from({ length: 30 }, (_, index) => ({ ...checkoutRow(".github/workflows/other.yml", index + 1), id: `SEM-${index}` }));
    vi.mocked(redactedPath).mockClear();
    linkOutsiderChains([...chains, ...others]);
    expect(vi.mocked(redactedPath).mock.calls.filter(([text]) => text === ".github/workflows/other.yml")).toHaveLength(30);
  });

  it("says nothing when no other row reports a link", () => {
    expect(linked(withFixtures(["comment-positive"]))).toEqual({ "CI-GHA-OUTSIDER-CHAIN-comment-positive.yml-preview": "" });
  });
});

describe("the row that counts what was not resolved", () => {
  const THIRD_PARTY = "on: pull_request_target\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - uses: acme/checkout-pr@v1\n";

  it("names each place, with its job and reason, as a step the check did not complete", () => {
    const root = workflow(THIRD_PARTY, { ".github/workflows/broken.yml": "on: [push\njobs: }" });
    const [row, ...rest] = checkOutsiderChain(root);
    expect(rest).toEqual([]);
    expect(row).toMatchObject({ id: "CI-GHA-OUTSIDER-00", confidence: "N/A", severity: "Info", coverageClass: "core-not-run", category: OUTSIDER_CHAIN_CLASS.category, taxonomy: OUTSIDER_CHAIN_CLASS.unresolvedTaxonomy });
    expect(row!.title).toMatch(/^2 place\(s\)/);
    for (const said of ["1 workflow file(s) not read in full, 1 action(s) whose own code", ".github/workflows/broken.yml: the workflow file was not read", ".github/workflows/w.yml:6 (job `a`): the job runs the action `acme/checkout-pr@v1`"]) expect(row!.evidence).toContain(said);
  });

  it("is delivered beside a chain, and says how many places it did not name", () => {
    const steps = Array.from({ length: 23 }, (_, index) => `      - uses: acme/a${index}@v1\n`).join("");
    const root = withFixtures(["comment-positive"]);
    writeFileSync(join(root, ".github", "workflows", "w.yml"), `on: issue_comment\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n${steps}`);
    const [chain, row] = checkOutsiderChain(root);
    expect(chain!.id).toContain("OUTSIDER-CHAIN");
    expect(row!.title).toMatch(/^23 place\(s\)/);
    expect(row!.evidence).toMatch(/acme\/a19@v1.*; and 3 more\.$/);
    expect(row!.evidence).not.toContain("acme/a20@v1");
  });

  it("is absent when every job was decided", () => {
    expect(checkOutsiderChain(withFixtures(SILENT))).toEqual([]);
  });
});

describe("the registered producer (GitLab #3500)", () => {
  const scan = (root: string) => {
    const context = new MechanicalScanContext(root);
    try {
      return runRegisteredConfigurationDetectors({ context });
    } finally {
      context.dispose();
    }
  };

  it("runs as M11's over the shared context and records the workflow files it examined", () => {
    const { findings, records } = scan(withFixtures(["comment-positive", "target-twin-pull-request"]));
    expect(records.find(({ detector }) => detector === "outsider-chain")).toMatchObject({
      module: "M11", status: "ran", findings: 1, unitsExamined: 2,
      examinedUnitIdentities: [".github/workflows/comment-positive.yml", ".github/workflows/target-twin-pull-request.yml"].map((identity) => ({ producer: "outsider-chain", kind: "target-path", identity })),
    });
    expect(findings.map(({ id }) => id)).toContain("CI-GHA-OUTSIDER-CHAIN-comment-positive.yml-preview");
  });

  it("records a target with no workflow file as not applicable", () => {
    expect(scan(tree({ "package.json": "{}" })).records.find(({ detector }) => detector === "outsider-chain")).toMatchObject({ status: "not-applicable", unitsExamined: 0, findings: 0 });
  });

  it("gets its cross-reference and its CWE in the normalization phase", () => {
    const configuration = scan(withFixtures(["no-permissions-block"])).findings;
    const { findings } = runRegisteredNormalizationEngines({ findings: configuration, readLockfile: () => undefined, sources: [], directDeps: new Set() });
    const chain = findings.find(({ id }) => id.startsWith("CI-GHA-OUTSIDER-CHAIN"))!;
    expect(chain.evidence).toContain("Also reported as a row of its own: CI-GHA-NO-PERMISSIONS-no-permissions-block.yml");
    expect(JSON.stringify(chain.cwe)).toContain("829");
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

describe("the bound on a quoted value", () => {
  it("gives the credential patterns no more than 4000 characters of one", () => {
    vi.mocked(redactedPath).mockClear();
    const [row] = checkOutsiderChain(workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - uses: acme/${"a".repeat(10_000)}\n`));
    expect(row!.evidence).toContain("`acme/aaaa");
    expect(Math.max(...vi.mocked(redactedPath).mock.calls.map(([text]) => text.length))).toBe(4000);
  });
});

const pr = (on: string, body: string): string => `on: ${on}
permissions: { contents: write }
jobs:
  build:
${body}`;
const checkoutThen = (ref: string, rest = "      - run: make\n", extra = ""): string => `    steps:
      - uses: actions/checkout@v4
        with: { ref: "${ref}", allow-unsafe-pr-checkout: true${extra} }
${rest}`;
const COMMENT_REF = "refs/pull/${{ github.event.issue.number }}/merge";

describe("payload keys an event really sends (GitLab #3500 review 0-R1-1)", () => {
  it.each([
    ["[labeled]", "github.event.label.name == 'safe to test'", ["event-policy", "team-member-action", "condition"]],
    ["[opened, labeled]", "github.event.label.name == 'safe to test'", ["event-policy", "team-member-action", "condition"]],
    ["[review_requested]", "github.event.requested_team.name == 'ci'", ["event-policy", "team-member-action", "condition"]],
    ["[assigned]", "github.event.assignee.login == 'bot'", ["event-policy", "team-member-action", "condition"]],
    ["[edited]", "github.event.changes.base.ref.from == 'main'", ["event-policy", "condition"]],
    ["[opened]", "github.event.somethingnew == 'x'", ["event-policy", "condition"]],
  ])("with types %s, `%s` on the job or the step is left open", (types, condition, open) => {
    const on = `{ pull_request_target: { types: ${types} } }`;
    const onJob = pr(on, `    if: ${JSON.stringify(condition)}\n${checkoutThen(HEAD_SHA)}`);
    const onStep = pr(on, `    steps:\n      - uses: actions/checkout@v4\n        if: ${JSON.stringify(condition)}\n        with: { ref: "${HEAD_SHA}", allow-unsafe-pr-checkout: true }\n      - run: make\n`);
    for (const text of [onJob, onStep]) expect(deciders(workflow(text))).toEqual([open]);
  });

  it("reads a key that only another activity sends as empty", () => {
    expect(checkOutsiderChain(workflow(pr("{ pull_request_target: { types: [opened] } }", `    if: github.event.label.name == 'x'\n${checkoutThen(HEAD_SHA)}`)))).toEqual([]);
  });

  it.each(["github.event.after", "github.event.before"])("reads %s on synchronize as the contributor's commit", (name) => {
    expect(deciders(workflow(pr("{ pull_request_target: { types: [synchronize] } }", checkoutThen(`\${{ ${name} }}`))))).toEqual([["event-policy"]]);
    expect(checkOutsiderChain(workflow(pr("{ pull_request_target: { types: [opened] } }", checkoutThen(`\${{ ${name} }}`))))).toEqual([]);
  });
});

describe("a repository's bare name (GitLab #3500 review 0-R1-2)", () => {
  const gated = (condition: string): string => workflow(pr("pull_request_target", `    if: ${JSON.stringify(condition)}\n${checkoutThen(HEAD_SHA)}`));
  it.each([
    "github.event.pull_request.head.repo.name == github.event.repository.name",
    "github.event.pull_request.head.repo.name == 'app'",
    "github.event.repository.name == github.event.pull_request.head.repo.name",
    "github.event.pull_request.head.repo.name != github.event.repository.name",
    "contains(github.event.pull_request.head.repo.name, 'app')",
  ])("%s does not stop an outsider", (condition) => expect(deciders(gated(condition))).toEqual([["event-policy"]]));
  it.each([
    "github.event.pull_request.head.repo.owner.login == github.repository_owner",
    "github.event.pull_request.head.repo.id == github.repository_id",
    "github.event.pull_request.head.repo.owner.login == 'acme'",
  ])("%s does", (condition) => expect(checkOutsiderChain(gated(condition))).toEqual([]));
});

describe("a repository written as plain text (GitLab #3500 review 0-R1-3)", () => {
  const named = (ref: string): string => workflow(pr("pull_request_target", checkoutThen(ref, undefined, ", repository: acme/app")));
  it.each([HEAD_SHA, "refs/pull/${{ github.event.number }}/merge"])("with ref %s is open on whether it is this one", (ref) => {
    expect(deciders(named(ref))).toEqual([["event-policy", "named-repository"]]);
  });
  it("counts a computed ref as undecided", () => {
    expect(assessOutsiderChains(named("${{ steps.x.outputs.sha }}"))).toMatchObject({ findings: [], unresolved: [{ kind: "checkout-ref" }] });
  });
  it.each(["main", "${{ github.head_ref }}"])("stays silent on the branch %s", (ref) => {
    const { findings, unresolved } = assessOutsiderChains(named(ref));
    expect([findings, unresolved]).toEqual([[], []]);
  });
});

describe("whether a later command runs the fetched files (GitLab #3500 review 0-R1-4)", () => {
  const checkout = (rest: string): string => workflow(pr("issue_comment", checkoutThen(COMMENT_REF, rest)));
  const script = (steps: string): string => workflow(pr("issue_comment", `    steps:\n${steps}`));
  const conditional = "      - if: steps.x.outputs.ok == 'true'\n        run: make\n";

  it.each([
    ["echo done", "      - run: echo done\n", ["code-execution"]],
    ["a gh comment", "      - run: gh pr comment 1 --body ok\n", ["code-execution"]],
    ["a conditional build", conditional, ["condition"]],
    ["a conditional build and an unconditional one", `${conditional}      - run: make\n`, []],
  ])("after actions/checkout, %s is open on %j", (_name, rest, open) => {
    expect(deciders(checkout(rest))).toEqual([open]);
  });

  it.each([
    ["a conditional build", `      - run: gh pr checkout 1\n${conditional}`, ["condition"]],
    ["a conditional checkout of the fetched commit", "      - run: git fetch origin refs/pull/${{ github.event.issue.number }}/head\n      - if: steps.x.outputs.ok == 'true'\n        run: git checkout FETCH_HEAD\n      - run: make\n", ["condition"]],
    ["a checkout and a build", "      - run: git fetch origin refs/pull/${{ github.event.issue.number }}/head\n      - run: git checkout FETCH_HEAD\n      - run: make\n", []],
  ])("after a script fetch, %s is open on %j", (_name, steps, open) => {
    expect(deciders(script(steps))).toEqual([open]);
  });
});

describe("the access check of a job the chain needs (GitLab #3500 review 0-R1-5)", () => {
  const needing = (gate: string, extra: Record<string, string> = {}): string => workflow(`on: issue_comment
permissions: { contents: write }
jobs:
  authorize:
${gate}
  build:
    needs: authorize
${checkoutThen(COMMENT_REF)}`, extra);
  const reusable = (job: string): Record<string, string> => ({ ".github/workflows/auth.yml": `on: workflow_call\njobs:\n  check:\n${job}\n` });
  const LOCAL = "    uses: ./.github/workflows/auth.yml";
  const ACTION = "    steps:\n      - uses: actions-cool/check-user-permission@v2";

  it("is read inside a local reusable workflow", () => {
    expect(deciders(needing(LOCAL, reusable(ACTION)))).toEqual([["access-check"]]);
  });
  it("is open when the reusable workflow is not read", () => {
    const root = needing("    uses: acme/ci/.github/workflows/auth.yml@v1");
    expect(deciders(root)).toEqual([["access-check"]]);
    expect(assessOutsiderChains(root).unresolved).toMatchObject([{ kind: "reusable-workflow", job: "authorize" }]);
  });
  it("applies the called job's own condition", () => {
    const members = "    if: github.event.comment.author_association == 'MEMBER'\n    steps: [{ run: echo ok }]";
    expect(checkOutsiderChain(needing(LOCAL, reusable(members)))).toEqual([]);
  });
  it("knows the organisation members endpoint", () => {
    expect(deciders(needing("    steps:\n      - run: gh api orgs/acme/members/${{ github.actor }}"))).toEqual([["access-check"]]);
  });
  it("is open when the step bound cut the needed job's steps", () => {
    const filler = `    steps:\n${"      - run: echo ok\n".repeat(20_001)}`;
    expect(deciders(workflow(`on: issue_comment
permissions: { contents: write }
jobs:
  build:
    needs: authorize
${checkoutThen(COMMENT_REF)}  authorize:
${filler}`))).toEqual([["access-check"]]);
  });

  it("is firm when the needed job checks nothing", () => {
    expect(deciders(needing(LOCAL, reusable("    steps: [{ run: echo ok }]")))).toEqual([[]]);
  });
});

describe("an unread reusable workflow no outsider can start (GitLab #3500 review 0-R1-6)", () => {
  const calling = (condition: string): string => workflow(pr("pull_request_target", `    if: ${condition}\n    uses: acme/ci/.github/workflows/b.yml@v1\n`));
  it("is not counted", () => {
    expect(assessOutsiderChains(calling("github.event.pull_request.head.repo.full_name == github.repository")).unresolved).toEqual([]);
    expect(assessOutsiderChains(calling("github.event.pull_request.head.repo.full_name != github.repository")).unresolved).toMatchObject([{ kind: "reusable-workflow" }]);
  });
});

describe("the line of a command in a block scalar (GitLab #3500 review 0-R1-7)", () => {
  const block = (style: string): string => workflow(pr("issue_comment", `    steps:\n      - run: ${style}\n          echo a\n          b\n\n          gh pr checkout 1\n\n          make\n`));
  it("is the file's line in a literal block and the run key's in a folded one", () => {
    expect(checkOutsiderChain(block("|"))[0]!.location).toBe(".github/workflows/w.yml:10");
    expect(checkOutsiderChain(block(">"))[0]!.location).toBe(".github/workflows/w.yml:6");
  });
});

// GitLab #3500 review 0-S1-1: the audited project writes these files, so no shape of one may hold the scan.
describe("the bounds on the work a workflow file can ask for", () => {
  const bounded = (root: string) => assessOutsiderChains(root).unresolved.filter(({ reason }) => reason.includes("bound"));

  it("reads a long run of git -C options without backtracking over it", () => {
    const started = performance.now();
    checkOutsiderChain(workflow(pr("issue_comment", `    steps:\n      - run: git ${"-C ".repeat(38)}x\n`)));
    // Exponential before: about fifteen seconds at 38 words, doubling with each one or two more.
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it("leaves the repeated-key check of the library off, and still refuses a repeated key", () => {
    vi.mocked(parseDocument).mockClear();
    const { unresolved } = assessOutsiderChains(workflow("on: issue_comment\non: push\n"));
    expect(vi.mocked(parseDocument).mock.calls.map(([, options]) => options?.uniqueKeys)).toEqual([false]);
    expect(unresolved).toMatchObject([{ kind: "workflow-not-read", reason: "the workflow file was not read: a YAML syntax error at line 2" }]);
    expect(assessOutsiderChains(workflow("x: !!omap [ {a: 1}, {a: 2} ]\n")).unresolved).toMatchObject([{ kind: "workflow-not-read" }]);
  });

  it("finds what aliases name in one walk of the document", () => {
    const resolve = vi.spyOn(Alias.prototype, "resolve");
    const { findings } = assessOutsiderChains(workflow(`on: issue_comment\npermissions: { contents: write }\nx: &make make\nlist: [${"*make,".repeat(2000)}]\njobs:\n  a:\n    steps:\n      - run: gh pr checkout 1\n      - run: *make\n`));
    expect(findings).toHaveLength(1);
    expect(resolve).not.toHaveBeenCalled();
    resolve.mockRestore();
  });

  const repeated = (script: string, times: number, env = ""): string => workflow(`on: issue_comment
permissions: { contents: write }
${env}jobs:
  a:
    steps:
      - run: &s |
${script}
${"      - run: *s\n".repeat(times)}`, { ".github/workflows/x.yml": "on: issue_comment\npermissions: { contents: write }\njobs: { b: { steps: [{ run: gh pr checkout 1 && make }] } }\n" });

  it("counts one script repeated across steps, and names every file left unjudged", () => {
    const script = "          echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".repeat(1000);
    expect(bounded(repeated(script, 400)).map(({ location }) => location)).toEqual([".github/workflows/w.yml", ".github/workflows/x.yml"]);
    expect(bounded(repeated(script, 10))).toEqual([]);
  });

  it("counts what substitution writes in, across commands", () => {
    const env = `env: { A: ${"a".repeat(1000)} }\n`;
    const script = `          ${"$A;".repeat(12_000)}`;
    expect(bounded(repeated(script, 0, env))).not.toEqual([]);
  });

  it("counts reusable workflows that call one another many times over", () => {
    const calls = (file: string): string => `jobs:\n${Array.from({ length: 30 }, (_, index) => `  j${index}: { uses: ./.github/workflows/${file} }\n`).join("")}`;
    const root = workflow(`on: issue_comment\npermissions: { contents: write }\n${calls("b.yml")}`, {
      ".github/workflows/b.yml": `on: workflow_call\n${calls("c.yml")}`,
      ".github/workflows/c.yml": `on: workflow_call\n${calls("d.yml")}`,
      ".github/workflows/d.yml": "on: workflow_call\njobs: { e: { steps: [{ run: gh pr checkout 1 && make }] } }\n",
    });
    const assessment = assessOutsiderChains(root);
    expect(assessment.findings.length).toBeLessThanOrEqual(2000);
    expect(assessment.unresolved.map(({ reason }) => reason)).toContainEqual(expect.stringContaining("bound"));
  });

  it("builds only the ten write scopes a finding prints", () => {
    const scopes = Array.from({ length: 100 }, (_, index) => `s${index}: write`).join(", ");
    const jobs = Array.from({ length: 20 }, (_, index) => `  j${index}: { steps: [{ run: gh pr checkout 1 && make }] }\n`).join("");
    vi.mocked(redactedPath).mockClear();
    const findings = checkOutsiderChain(workflow(`on: issue_comment\npermissions: { ${scopes} }\njobs:\n${jobs}`));
    expect(findings).toHaveLength(20);
    expect(findings[0]!.evidence).toContain("and 90 more");
    expect(vi.mocked(redactedPath).mock.calls.filter(([text]) => /^s\d+: write$/.test(text))).toHaveLength(10);
  });

  it("does not build a collection key's text again for each alias", () => {
    const entries = Array.from({ length: 200 }, (_, index) => `k${index}: v`).join(", ");
    const toString = vi.spyOn(YAMLMap.prototype, "toString");
    const { workflowsExamined, unresolved } = assessOutsiderChains(workflow(`x: &m\n  ? { ${entries} }\n  : 1\n  ? [a, b]\n  : 2\nlist: [${"*m,".repeat(500)}]\non: push\n`));
    expect([workflowsExamined.length, unresolved]).toEqual([1, []]);
    expect(toString).not.toHaveBeenCalled();
    toString.mockRestore();
  });

  it("builds a binary value's text once for all its aliases", () => {
    const joined = vi.spyOn(Uint8Array.prototype, "toString");
    const byteJoins = vi.spyOn(Buffer.prototype, "toString");
    assessOutsiderChains(workflow(`x: &b !!binary ${"QUJD".repeat(100)}\nlist: [${"*b,".repeat(500)}]\non: push\n`));
    expect(joined.mock.calls.length + byteJoins.mock.calls.filter((args) => args.length === 0).length).toBeLessThan(10);
    joined.mockRestore();
    byteJoins.mockRestore();
  });

  it("reads a permissions block once for all the jobs under it", () => {
    const trim = vi.spyOn(String.prototype, "trim");
    const blank = " ".repeat(90);
    const jobs = Array.from({ length: 200 }, (_, index) => `  j${index}: { steps: [] }\n`).join("");
    assessOutsiderChains(workflow(`on: issue_comment\npermissions: "${blank}"\njobs:\n${jobs}`));
    expect(trim.mock.contexts.filter((text) => String(text) === blank)).toHaveLength(1);
    trim.mockRestore();
  });

  it("does not trim a long uses value for each step and event", () => {
    const trim = vi.spyOn(String.prototype, "trim");
    assessOutsiderChains(workflow(`on: [issue_comment, pull_request_target]\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - uses: &u "${" ".repeat(100_000)}"\n${"      - uses: *u\n".repeat(50)}`));
    expect(Math.max(...trim.mock.contexts.map((text) => String(text).length))).toBeLessThanOrEqual(100_000);
    expect(trim.mock.contexts.filter((text) => String(text).length === 100_000).length).toBeLessThan(5);
    trim.mockRestore();
  });

  it("lists a called workflow's jobs once however often it is called", () => {
    const calls = Array.from({ length: 40 }, (_, index) => `  c${index}: { uses: ./.github/workflows/b.yml }\n`).join("");
    const many = Array.from({ length: 700 }, (_, index) => `  j${index}: 1\n`).join("");
    const iterate = vi.spyOn(Map.prototype, Symbol.iterator);
    assessOutsiderChains(workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n${calls}`, { ".github/workflows/b.yml": `on: workflow_call\njobs:\n${many}` }));
    expect(iterate.mock.contexts.filter((map) => (map as Map<string, unknown>).has("j699"))).toHaveLength(1);
    iterate.mockRestore();
  });

  it("charges the steps that are no mapping", () => {
    const { unresolved } = assessOutsiderChains(workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n  a:\n    steps: [${"x,".repeat(20_001)}]\n`));
    expect(unresolved).toContainEqual(expect.objectContaining({ reason: expect.stringContaining("not every step was read") }));
  });

  it("charges each statement of a script, however short", () => {
    expect(bounded(repeated("          x\n".repeat(2000), 400))).not.toEqual([]);
  });

  it("reads a needed job's cut steps once, whatever the number of events", () => {
    const iterate = vi.spyOn(Array.prototype, "flatMap");
    assessOutsiderChains(workflow(`on: pull_request_target\npermissions: { contents: write }\njobs:\n  build:\n    needs: gate\n    steps: [{ run: gh pr checkout 1 && make }]\n  gate:\n    steps: [${"x,".repeat(25_000)}]\n`));
    expect(iterate.mock.contexts.filter((items) => (items as unknown[]).length === 25_000)).toHaveLength(1);
    iterate.mockRestore();
  });

  it("charges the inputs of each call", () => {
    const inputs = Array.from({ length: 20_000 }, (_, index) => `i${index}: ""`).join(", ");
    const calls = Array.from({ length: 450 }, (_, index) => `  c${index}: { uses: ./.github/workflows/b.yml }\n`).join("");
    const root = workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n${calls}`, {
      ".github/workflows/b.yml": `on: workflow_call\njobs: { d: { uses: ./.github/workflows/c.yml, with: { ${inputs} } } }\n`,
      ".github/workflows/c.yml": "on: workflow_call\njobs: { e: { steps: [{ run: gh pr checkout 1 && make }] } }\n",
    });
    expect(bounded(root)).not.toEqual([]);
  });

  // Each shape made a pass over the script that started again from many places in it.
  it.each([
    ["unclosed expressions", "${{ ".repeat(200_000)],
    ["substitutions behind a long run of brackets", `${"(".repeat(100_000)}${" $(a)".repeat(50_000)}`],
    ["brackets closing inside a word", `x ${")".repeat(200_000)}y)`],
    ["open braces before many statements", `${"{ ".repeat(100_000)}${"a;".repeat(100_000)}`],
    ["many heredocs on one line", `a ${"<<E ".repeat(100_000)}\n${"E\n".repeat(100_000)}`],
  ])("reads %s once", (_name, text) => {
    const started = performance.now();
    shellStatements(text);
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it("counts the lines of many names on one long line once", () => {
    const search = vi.spyOn(String.prototype, "indexOf");
    assessOutsiderChains(workflow(`on: issue_comment\npermissions: { contents: read }\njobs:\n  a:\n    steps:\n      - run: echo\n        env: { T: "\${{ ${"secrets.A ".repeat(500)}}}\\n" }\n`));
    expect(search.mock.calls.filter(([needle]) => needle === "\n").length).toBeLessThan(100);
    search.mockRestore();
  });

  it("reads an env map once however often its workflow is called", () => {
    const env = Array.from({ length: 5000 }, (_, index) => `E${index}: v`).join(", ");
    const calls = Array.from({ length: 100 }, (_, index) => `  c${index}: { uses: ./.github/workflows/b.yml }\n`).join("");
    const spread = vi.spyOn(Map.prototype, "values");
    assessOutsiderChains(workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n${calls}`, { ".github/workflows/b.yml": `on: workflow_call\nenv: { ${env} }\njobs: { e: { steps: [{ run: make }] } }\n` }));
    expect(spread.mock.contexts.filter((map) => (map as Map<string, unknown>).has("E4999")).length).toBeLessThanOrEqual(2);
    spread.mockRestore();
  });

  it("joins a long run of continued lines once", () => {
    const started = performance.now();
    checkOutsiderChain(workflow(pr("issue_comment", `    steps:\n      - run: |\n${"          a \\\n".repeat(60_000)}          b\n`)));
    expect(performance.now() - started).toBeLessThan(5000);
  });
});

const commentScript = (run: string): string => workflow(`on: issue_comment
permissions: { contents: write }
jobs:
  a:
    steps:
      - uses: actions/checkout@v4
        with: { ref: "${COMMENT_REF}" }
      - run: |
${run.split("\n").map((line) => `          ${line}`).join("\n")}
`);

describe("only a command known to run the checkout's files makes a chain firm (GitLab #3500 review 0-R2-1)", () => {
  it.each([
    "SHA=$(git rev-parse HEAD)\necho $SHA",
    "SHA=abc",
    '[ -f package.json ] && echo ok',
    "test -d src",
    "cat VERSION",
    "ls -la",
    "jq .version package.json",
    "grep -q x y",
    "mkdir -p out",
    "sleep 5",
    "curl -X POST https://example.com",
    "git log -1 | head -1",
    "npm view left-pad version",
    "pip install requests",
    "npm install -g serverless",
    "node --version",
    "bash -c 'echo hi'",
    'gh pr comment 1 --body "built\nmake the rest by hand"',
    "gh pr comment 1 --body 'built; make it'",
    "echo done # ; make",
    "for f in a b; do\n  make $f\ndone",
    "while read line; do make; done < list",
    'case "$X" in\n  a) make ;;\nesac',
    'if [ "$DEPLOY" = yes ]; then\n  make\nfi',
    'if [ -n "$X" ]; then npm ci; fi',
    '[ "$DEPLOY" = yes ] && make',
    '[ "$DEPLOY" = yes ] || exit 0\nmake',
    'test "$DEPLOY" = yes\nmake',
    'grep -q deploy flags && make',
    "git diff --quiet && make",
    "false || make",
    "deploy() {\n  make\n}",
    "cat <<EOF\nmake\nEOF",
    "cd /tmp\nmake",
    "bash /opt/build.sh",
    "npm ci --ignore-scripts",
    "yarn --ignore-scripts",
    "npm test --if-present",
    "bash -n build.sh",
    "node -e 'x'",
    "grep -q deploy flags\nmake",
    "git diff --quiet\nmake",
    "echo 'unclosed\nmake",
  ])("%j does not", (run) => {
    const [finding] = checkOutsiderChain(commentScript(run));
    expect(finding!.precisionTier).toBe("review");
    expect(finding!.title).toContain("may run");
  });

  it.each([
    "npm ci && npm test",
    "pnpm install --frozen-lockfile\npnpm build",
    "yarn",
    "bun run build",
    "make -j4",
    "pip install -r requirements.txt",
    "python -m pip install -e .",
    "python scripts/build.py",
    "poetry install",
    "cargo test",
    "go test ./...",
    "mvn -B package",
    "./gradlew build",
    "dotnet build",
    "bundle install",
    "composer install",
    "docker build -t x .",
    "docker compose -f compose.yml build",
    "./x",
    "scripts/build.sh",
    "bash build.sh",
    "bash -e build.sh",
    "npm run build --ignore-scripts",
    "sudo make",
    "CI=true NODE_ENV=test npm test",
    "cd app && npm ci",
    "OUT=$(npm run build)",
    'echo "built $(make -s version)"',
    "timeout 10m make",
    "npm ci || exit 1\nnpm test",
    "ls\nmake",
    "echo \"it's fine\"\nmake",
    "# don't\nmake",
  ])("%j does", (run) => {
    expect(deciders(commentScript(run))).toEqual([[]]);
  });

  it("names the shell condition as what is open, at the command's line", () => {
    const { chains } = assessOutsiderChains(commentScript('if [ "$X" ]; then\n  make\nfi'));
    expect(chains[0]!.decidedBy).toMatchObject([{ decider: "condition", at: ".github/workflows/w.yml:10" }]);
  });

  it("is open on a fetch and on a checkout of it that sit under a shell condition", () => {
    const FETCH = "git fetch origin refs/pull/${{ github.event.issue.number }}/head";
    for (const run of [`if [ "$X" ]; then ${FETCH}; fi\ngit checkout FETCH_HEAD\nmake`, `${FETCH}\n[ "$X" ] && git checkout FETCH_HEAD\nmake`]) {
      expect(deciders(workflow(pr("issue_comment", `    steps:\n      - run: |\n${run.split("\n").map((line) => `          ${line}`).join("\n")}\n`)))).toEqual([["condition"]]);
    }
  });

  it("is open in a working directory outside the checkout", () => {
    expect(deciders(workflow(pr("issue_comment", checkoutThen(COMMENT_REF, "      - run: make\n        working-directory: /tmp/x\n"))))).toEqual([["condition"]]);
  });

  it("reads a long ref expression as undecided rather than as the base", () => {
    const long = `\${{ github.event.pull_request.head.sha ${"|| ''".repeat(300)} }}`;
    const root = workflow(pr("issue_comment", `    steps:\n      - run: |\n          git checkout ${long}\n          make\n`));
    expect(assessOutsiderChains(root).unresolved).toMatchObject([{ kind: "checkout-ref" }]);
  });
});

describe("a step whose code was not read may be the access check (GitLab #3500 review 0-R2-2)", () => {
  const steps = (before: string, between = ""): string => `    steps:
${before}      - uses: actions/checkout@v4
        with: { ref: "${COMMENT_REF}" }
${between}      - run: make
`;
  const inline = (before: string, between = "", extra: Record<string, string> = {}): string => workflow(pr("issue_comment", steps(before, between)), extra);
  const needed = (before: string, extra: Record<string, string> = {}): string => workflow(`on: issue_comment
permissions: { contents: write }
jobs:
  authorize:
    steps:
${before}  build:
    needs: authorize
${checkoutThen(COMMENT_REF)}`, extra);
  const script = (run: string, more = ""): string => `      - run: ${JSON.stringify(run)}\n${more}`;

  it.each([
    "prince-chrismc/check-actor-permissions-action@v3",
    "scherermichael-oss/action-has-permission@1",
    "sushichop/action-repository-permission@v2",
    "github/command@v1",
    "acme/authorize@v1",
    "docker://acme/gate:1",
    "./.github/actions/authorize",
  ])("%s, inline or in a needed job", (uses) => {
    const step = `      - uses: ${uses}\n`;
    const local = { ".github/actions/authorize/action.yml": "runs: { using: node20, main: index.js }\n" };
    // Between the checkout and the build a local action is the contributor's own file, which running it executes.
    const between = uses.startsWith("./") ? [] : [inline("", step, local)];
    for (const root of [inline(step, "", local), needed(step, local), ...between]) {
      const [finding] = checkOutsiderChain(root);
      expect(deciders(root)).toEqual([["access-check"]]);
      expect(finding!.evidence).toContain("was not read");
    }
  });

  it.each([
    ["a repository script", script("./ci/authorize.sh ${{ github.actor }}")],
    ["an interpreted repository script", script("node .github/scripts/gate.js")],
    ["an exit on who commented", script('if [ "${{ github.event.comment.user.login }}" != alice ]; then exit 1; fi')],
    ["a test of the actor", script('[ "$WHO" = alice ]', "        env: { WHO: \"${{ github.actor }}\" }\n")],
    ["a lookup of the actor", script("gh api repos/o/r/teams/core/members | grep ${{ github.actor }}")],
    ["the runner's own actor variable", script('grep -qx "$GITHUB_ACTOR" .github/maintainers')],
    ["a conditional exit", script('test -n "$ENABLED" || exit 1')],
    ["a step condition and an exit", script("exit 1", "        if: github.actor != 'alice'\n")],
    ["a github-script step that fails the job", "      - uses: actions/github-script@v7\n        with: { script: \"if (context.actor !== 'alice') core.setFailed('no')\" }\n"],
  ])("%s, inline or in a needed job", (_name, step) => {
    expect(deciders(inline(step))).toEqual([["access-check"]]);
    expect(deciders(needed(step))).toEqual([["access-check"]]);
  });

  it("is read in the fetching step ahead of the fetch", () => {
    const root = workflow(pr("issue_comment", "    steps:\n      - run: |\n          ./ci/authorize.sh\n          gh pr checkout 1\n          make\n"));
    expect(deciders(root)).toEqual([["access-check"]]);
  });

  it.each([
    ["a GitHub action", "      - uses: actions/setup-node@v4\n"],
    ["a listed setup action", "      - uses: pnpm/action-setup@v4\n      - uses: oven-sh/setup-bun@v2\n      - uses: docker/setup-buildx-action@v3\n"],
    ["a message naming the actor", script('echo "started by ${{ github.actor }}" && gh pr comment 1 --body ${{ github.actor }}')],
    ["a script naming no one", script("node --version")],
    ["a composite action that only prints", "      - uses: ./.github/actions/say\n"],
  ])("leaves a chain firm after %s", (_name, step) => {
    const extra = { ".github/actions/say/action.yml": "runs:\n  using: composite\n  steps:\n    - run: echo hi\n" };
    // The local action of the last row runs the base branch's files, before the contributor's code is there.
    expect(deciders(inline(step, "", extra))).toEqual([[]]);
    expect(deciders(needed(step, extra))).toEqual([[]]);
  });

  it("is not looked for after the first command that runs the files", () => {
    expect(deciders(inline("", "      - run: npm ci\n      - uses: acme/report@v1\n"))).toEqual([[]]);
  });
});

describe("no shape is dropped in silence (GitLab #3500 second review)", () => {
  const nested = (levels: number): Record<string, string> => Object.fromEntries(Array.from({ length: levels }, (_, index) => [
    `.github/actions/a${index}/action.yml`,
    index === levels - 1
      ? "runs:\n  using: composite\n  steps:\n    - run: gh pr checkout 1 && make\n"
      : `runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/a${index + 1}\n`,
  ]));
  const using = workflow.bind(null, pr("issue_comment", "    steps:\n      - uses: ./.github/actions/a0\n"));

  it("follows four composite actions and notes a fifth", () => {
    expect(checkOutsiderChain(using(nested(4)))).toMatchObject([{ id: "CI-GHA-OUTSIDER-CHAIN-w.yml-build" }]);
    for (const levels of [5, 6]) {
      const { findings, unresolved } = assessOutsiderChains(using(nested(levels)));
      expect(findings).toEqual([]);
      expect(unresolved).toMatchObject([{ kind: "action", location: ".github/actions/a3/action.yml:4", reason: expect.stringContaining("nested deeper") }]);
    }
  });

  it("notes a called workflow's jobs past the bound", () => {
    const jobs = Array.from({ length: 501 }, (_, index) => `  j${index}: { steps: [{ run: echo }] }\n`).join("");
    const { unresolved } = assessOutsiderChains(workflow("on: issue_comment\npermissions: { contents: write }\njobs: { c: { uses: ./.github/workflows/b.yml } }\n", { ".github/workflows/b.yml": `on: workflow_call\njobs:\n${jobs}` }));
    expect(unresolved).toContainEqual(expect.objectContaining({ location: ".github/workflows/b.yml", reason: "only the first 500 of the workflow's 501 jobs were read" }));
  });

  const secret = (value: string): string => workflow(`on: issue_comment
permissions: { contents: read }
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with: { ref: "${COMMENT_REF}" }
      - run: make
        env:
          T: ${value}
`);
  it.each([
    ["past 1,000 characters", `\${{ ${"'x' != '' && ".repeat(120)}secrets.NPM_TOKEN }}`, 10],
    ["over several lines", "|\n            ${{\n              secrets.NPM_TOKEN\n            }}", 12],
    ["after a quoted brace pair", `"\${{ format('{0}}}', secrets.NPM_TOKEN) }}"`, 10],
  ])("counts a secret named in an expression %s", (_name, value, line) => {
    const [finding] = checkOutsiderChain(secret(value));
    expect(finding!.evidence).toContain(`\`NPM_TOKEN\` (.github/workflows/w.yml:${line})`);
  });
});

describe("the access check is looked for up to a command, not a step (GitLab #3500 review 0-R3-1)", () => {
  const job = (steps: string, head = ""): string => workflow(pr("issue_comment", `${head}    steps:\n${steps}`));
  const script = (run: string, more = ""): string => `      - run: |\n${run.split("\n").map((line) => `          ${line}\n`).join("")}${more}`;
  const checkout = `      - uses: actions/checkout@v4\n        with: { ref: "${COMMENT_REF}" }\n`;
  const LOOKUP = "gh api orgs/acme/members/$WHO --silent";
  const ACTOR = "${{ github.actor }}";

  it.each([
    ["a membership lookup", `${LOOKUP}\nmake`],
    ["a lookup piped to grep", "gh api repos/o/r/collaborators/$WHO/permission | grep admin\nmake"],
    ["the actor piped to grep", `echo ${ACTOR} | grep -E '^alice$'\nmake`],
    ["a lookup whose address is set on its own line", 'URL=repos/o/r/collaborators/$WHO/permission\ngh api "$URL"\nmake'],
    ["the actor set on its own line", `WHO=${ACTOR}\ngrep -x "$WHO" .github/maintainers\nmake`],
  ])("reads %s in the script that builds", (_name, run) => {
    expect(deciders(job(checkout + script(run)))).toEqual([["access-check"]]);
    expect(deciders(job(script(`gh pr checkout 1\n${run}`)))).toEqual([["access-check"]]);
    expect(deciders(job(script("gh pr checkout 1") + script(run)))).toEqual([["access-check"]]);
  });

  it("names the lookup beside the condition it puts on a build of its own line", () => {
    expect(deciders(job(checkout + script(`${LOOKUP} && make`)))).toEqual([["access-check", "condition"]]);
  });

  it.each([
    ["an unread action in a later step", script("gh pr checkout 1\nmake", "      - uses: peter-evans/create-or-update-comment@v4\n")],
    ["an exit in a later step", script("gh pr checkout 1\nmake") + script("exit 1")],
    ["a lookup after the build in one script", checkout + script(`make\n${LOOKUP}`)],
    ["an exit after the build in one script", checkout + script("make\nexit 1")],
    ["the actor given to a command after the build", checkout + script(`ls\nmake\ngrep -x ${ACTOR} .github/maintainers`)],
    ["a comment naming a lookup above the build", checkout + script("# no permission-check here\nmake")],
    ["a lookup after the build of a one-script fetch", script(`gh pr checkout 1\nmake\n${LOOKUP}`)],
  ])("does not look past the build: %s", (_name, steps) => {
    expect(deciders(job(steps))).toEqual([[]]);
  });

  it("does not take the fetch itself for a check when the job is given who started the run", () => {
    expect(deciders(job(script("gh pr checkout 1") + script("make"), `    env: { WHO: "${ACTOR}" }\n`))).toEqual([[]]);
    expect(deciders(job(script("gh pr checkout 1\nmake"), `    env: { WHO: "${ACTOR}" }\n`))).toEqual([[]]);
  });

  it("goes on past a build that runs before the fetched commit is checked out", () => {
    const fetch = "git fetch origin refs/pull/${{ github.event.issue.number }}/head";
    const steps = script(`${fetch}\nmake`) + script(LOOKUP) + script("git checkout FETCH_HEAD\nmake");
    expect(deciders(job(steps))).toEqual([["access-check"]]);
    expect(deciders(job(script(`${fetch}\nmake`) + script("git checkout FETCH_HEAD\nmake") + script(LOOKUP)))).toEqual([[]]);
  });
});

describe("the base branch checked out again ahead of the build (GitLab #3500 review 3)", () => {
  const job = (steps: string): string => workflow(pr("issue_comment", `    steps:\n${steps}`));
  const script = (run: string): string => `      - run: |\n${run.split("\n").map((line) => `          ${line}\n`).join("")}`;
  const checkout = (inputs = `{ ref: "${COMMENT_REF}" }`): string => `      - uses: actions/checkout@v4\n        with: ${inputs}\n`;
  const plain = "      - uses: actions/checkout@v4\n";

  it.each([
    ["a second actions/checkout", checkout() + plain + script("make")],
    ["one that names the base commit", checkout() + checkout('{ ref: "${{ github.sha }}" }') + script("make")],
    ["one under a condition", checkout() + `      - uses: actions/checkout@v4\n        if: vars.BASE == 'true'\n` + script("make")],
    ["git checkout", checkout() + script("git checkout origin/main\nmake")],
    ["git switch to the base commit", checkout() + script("git switch --detach ${{ github.event.pull_request.base.sha }}\nmake")],
    ["git reset", script("gh pr checkout 1\ngit reset --hard origin/master\nmake")],
    ["git checkout of the local default branch", script("gh pr checkout 1\ngit checkout main\nmake")],
    ["a git fetch was checked out and then replaced", script("git fetch origin pull/1/head\ngit checkout FETCH_HEAD\ngit checkout origin/main\nmake")],
  ])("leaves the chain open after %s", (_name, steps) => {
    const root = job(steps);
    expect(deciders(root)).toEqual([["code-execution"]]);
    expect(checkOutsiderChain(root)[0]!.evidence).toContain("checked out again");
  });

  it("says so once, however often the base is checked out", () => {
    const root = job(checkout() + script(`${"git checkout origin/main\n".repeat(500)}make`) + plain + script("make"));
    expect(deciders(root)).toEqual([["code-execution"]]);
  });

  it.each([
    ["the build comes first", checkout() + script("make") + plain],
    ["one path is taken from the base", checkout() + script("git checkout origin/main -- package.json\nmake")],
    ["the second checkout goes to its own folder", checkout() + checkout("{ path: base }") + script("make")],
    ["the contributor's code is in a folder of its own", checkout(`{ ref: "${COMMENT_REF}", path: pr }`) + plain + script("cd pr && make")],
    ["the contributor's code is checked out after it", plain + checkout() + script("make")],
    ["the contributor's code is checked out again", checkout() + plain + script("make") + checkout() + script("make")],
    ["the fetched commit is merged back over the base", script("git fetch origin pull/1/head\ngit checkout main\ngit merge FETCH_HEAD\nmake")],
  ])("stays firm when %s", (_name, steps) => {
    expect(deciders(job(steps))).toEqual([[]]);
  });
});

describe("the working directory a job or workflow sets by default (GitLab #3500 review 3)", () => {
  const defaults = (directory: string): string => `defaults: { run: { working-directory: ${directory} } }\n`;
  const checkout = `      - uses: actions/checkout@v4\n        with: { ref: "${COMMENT_REF}" }\n`;
  const steps = `    steps:\n${checkout}      - run: make\n`;

  it("leaves a build outside the checkout open", () => {
    expect(deciders(workflow(pr("issue_comment", `    ${defaults("/opt")}${steps}`)))).toEqual([["condition"]]);
    expect(deciders(workflow(defaults("/opt") + pr("issue_comment", steps)))).toEqual([["condition"]]);
  });

  it("stays firm inside the checkout, and where the step names its own directory", () => {
    expect(deciders(workflow(pr("issue_comment", `    ${defaults("app")}${steps}`)))).toEqual([[]]);
    expect(deciders(workflow(defaults("/opt") + pr("issue_comment", `    ${defaults("app")}${steps}`)))).toEqual([[]]);
    expect(deciders(workflow(pr("issue_comment", `    ${defaults("/opt")}${steps}        working-directory: .\n`)))).toEqual([[]]);
  });
});

describe("the time a hostile script takes to read (GitLab #3500 review 0-S3-1)", () => {
  const within = (limit: number, work: () => void): void => {
    const start = performance.now();
    work();
    expect(performance.now() - start).toBeLessThan(limit);
  };

  it("reads a long word that is almost grep's quiet option once", () => {
    within(1000, () => expect(shellStatements(`grep -${"q".repeat(120_000)}1 x`)[0]!.stops).toBe(false));
  });

  it.each(["grep -q a b", "grep -xqF a b", "grep --quiet a b"])("still reads `%s` as a command that ends the script on no match", (command) => {
    expect(shellStatements(command)[0]!.stops).toBe(true);
  });

  it("reads a ref of unclosed expressions without reading to its end from each", () => {
    const event = { trigger: "issue_comment", action: "created" } as const;
    const ref = "${{".repeat(1300);
    within(1000, () => {
      for (let index = 0; index < 1000; index += 1) expect(sourceOf(ref, event)).toBe("base");
    });
  });

  it("splits a pull refspec that ends in a line separator once", () => {
    const run = `git fetch origin pull/\${{ ${"/head:".repeat(40_000)}\u2028 }}`;
    const root = workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n  a:\n    steps:\n      - run: ${JSON.stringify(run)}\n`);
    within(2000, () => assessOutsiderChains(root));
  });
});

describe("masking is done once for each text, not for each fetch, event and job (GitLab #3500 review 0-S1-1)", () => {
  const types = "[opened, synchronize, reopened, edited, closed, labeled, unlabeled, assigned, unassigned, milestoned, locked, review_requested]";
  const many = (count: number, line: (index: number) => string): string => Array.from({ length: count }, (_, index) => line(index)).join("");
  const shared = (steps: string): string => workflow(`on:
  issue_comment: { types: [created, edited, deleted] }
  pull_request_target: { types: ${types} }
permissions: { contents: write }
x: &s
${steps}jobs:
${many(20, (index) => `  j${index}: { steps: *s }\n`)}`);

  it.each([
    ["fetch lines of one script", `  - run: |\n${many(50, () => "      git fetch origin pull/1/head\n")}`],
    ["actions/checkout steps", many(50, () => "  - { uses: actions/checkout@main, with: { ref: refs/pull/1/merge, repository: a/b, path: q } }\n")],
  ])("for fifty %s", (_name, steps) => {
    const root = shared(steps);
    vi.mocked(redactedPath).mockClear();
    const findings = checkOutsiderChain(root);
    expect(findings).toHaveLength(20);
    expect(vi.mocked(redactedPath).mock.calls.length).toBeLessThan(600);
  });
});

describe("a text masked once stays masked wherever it is printed again", () => {
  it("in every job and event, whatever the text is", () => {
    const token = `ghp_${"a1B2c3D4e5F6".repeat(3)}`;
    const ids = [token, "__proto__", "constructor", "toString"];
    const root = workflow(`on: [issue_comment, pull_request_target]
permissions: { contents: write }
jobs:
${ids.map((id) => `  ${id}: { steps: [{ run: gh pr checkout 1 && make, env: { A: "\${{ secrets.${id} }}" } }] }\n`).join("")}`);
    const printed = JSON.stringify(checkOutsiderChain(root));
    expect(printed).not.toContain(token);
    for (const id of ids.slice(1)) expect(printed).toContain(`in job \`${id}\``);
  });
});

describe("a build of the base repository's own files does not end the search for an access check (GitLab #3500 review 0-R4-1)", () => {
  const job = (steps: string): string => workflow(pr("issue_comment", `    steps:\n${steps}`));
  const script = (run: string, more = ""): string => `      - run: |\n${run.split("\n").map((line) => `          ${line}\n`).join("")}${more}`;
  const checkout = (inputs?: string): string => `      - uses: actions/checkout@v4\n${inputs ? `        with: ${inputs}\n` : ""}`;
  const inFolder = checkout(`{ ref: "${COMMENT_REF}", path: pr }`);
  const FETCH = "git fetch origin refs/pull/${{ github.event.issue.number }}/head";
  const LOOKUP = "gh api orgs/acme/members/$WHO --silent";

  it.each([
    ["in one script", script(`${FETCH}\ngit checkout main\nmake\n${LOOKUP}\ngit checkout FETCH_HEAD\nmake`)],
    ["in separate steps", script(`${FETCH}:pr`) + script("git checkout main\nmake") + script(LOOKUP) + script("git checkout pr\nmake")],
    ["after a branch is only created", script(`${FETCH}:pr\ngit checkout -b tmp\nmake\n${LOOKUP}\ngit checkout pr\nmake`)],
    ["after git puts the base back over the fetched commit", script(`${FETCH}:pr\ngit checkout pr\ngit checkout main\nmake\n${LOOKUP}\ngit checkout pr\nmake`)],
    ["after actions/checkout puts the base back", script(`${FETCH}:pr\ngit checkout pr`) + checkout() + script("make") + script(LOOKUP) + script("git checkout pr\nmake")],
    ["at the root, theirs in a folder", checkout() + inFolder + script("npm ci") + script(LOOKUP) + script("make", "        working-directory: pr\n")],
  ])("reads the lookup %s", (_name, steps) => {
    expect(deciders(job(steps))).toEqual([["access-check"]]);
  });

  it.each([
    ["FETCH_HEAD is merged", script(`${FETCH}\ngit merge FETCH_HEAD\nmake\n${LOOKUP}`)],
    ["the fetch's branch is checked out", script(`${FETCH}:refs/remotes/origin/pr\ngit checkout origin/pr\nmake\n${LOOKUP}`)],
    ["a computed commit is checked out", script(`${FETCH}\ngit checkout \${{ steps.pr.outputs.sha }}\nmake\n${LOOKUP}`)],
    ["the build runs in the folder", checkout() + inFolder + script("cd pr && make") + script(LOOKUP)],
    ["the folder is the default working directory", inFolder + script("make") + script(LOOKUP)],
  ])("still ends the search at the build when %s", (name, steps) => {
    const text = job(steps);
    const root = name.includes("default") ? workflow(`defaults: { run: { working-directory: pr } }\n${pr("issue_comment", `    steps:\n${steps}`)}`) : text;
    expect(deciders(root).flat()).not.toContain("access-check");
  });
});

describe("a fetched commit is in the tree only once a command names it (GitLab #3500)", () => {
  const job = (run: string): string => workflow(pr("issue_comment", `    steps:\n      - run: |\n${run.split("\n").map((line) => `          ${line}\n`).join("")}`));
  const FETCH = "git fetch origin refs/pull/${{ github.event.issue.number }}/head";

  it.each([
    ["a new branch", `${FETCH}\ngit checkout -b tmp\nmake`],
    ["another branch", `${FETCH}\ngit checkout develop\nmake`],
    ["a path of another branch", `${FETCH}\ngit checkout -- main\nmake`],
    ["a computed path", `${FETCH}\ngit checkout -- "$FILE"\nmake`],
    ["another branch, its output sent to a variable", `${FETCH}\ngit checkout develop >> "$GITHUB_OUTPUT"\nmake`],
    ["another branch beside the fetch's own", `${FETCH}:pr\ngit checkout develop\nmake`],
    ["a branch written by a fetch of the base", `${FETCH}\ngit fetch origin develop:other\ngit checkout other\nmake`],
    ["nothing, by a merge-base of FETCH_HEAD", `${FETCH}\ngit merge-base origin/main FETCH_HEAD\nmake`],
    ["nothing, by a reset to FETCH_HEAD that keeps the files", `${FETCH}\ngit reset FETCH_HEAD\nmake`],
    ["nothing, by a soft reset to FETCH_HEAD", `${FETCH}\ngit reset --soft FETCH_HEAD\nmake`],
    ["some paths of FETCH_HEAD", `${FETCH}\ngit checkout FETCH_HEAD -- docs\nmake`],
  ])("reports review when the checkout is of %s", (_name, run) => {
    expect(deciders(job(run))).toEqual([["code-execution"]]);
  });

  it.each([
    ["the fetch's branch", `${FETCH}:pr\ngit checkout pr\nmake`],
    ["FETCH_HEAD", `${FETCH}\ngit checkout FETCH_HEAD\nmake`],
    ["FETCH_HEAD, by a hard reset", `${FETCH}\ngit reset --hard FETCH_HEAD\nmake`],
    ["every path of FETCH_HEAD", `${FETCH}\ngit checkout FETCH_HEAD -- .\nmake`],
    ["FETCH_HEAD, merged", `${FETCH}\ngit checkout develop\ngit merge FETCH_HEAD\nmake`],
    ["the pull request's ref, pulled", `${FETCH}\ngit pull origin refs/pull/\${{ github.event.issue.number }}/head\nmake`],
    ["gh pr checkout", `${FETCH}\ngh pr checkout 1\nmake`],
    ["a computed commit", `${FETCH}\ngit checkout \${{ steps.pr.outputs.sha }}\nmake`],
    ["a restore from the fetch's branch", `${FETCH}:pr\ngit restore --source=pr .\nmake`],
    ["a branch a wildcard wrote", `git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'\ngit checkout origin/pr/1\nmake`],
  ])("stays firm on a checkout of %s", (_name, run) => {
    expect(deciders(job(run))).toEqual([[]]);
  });

  const LOOKUP = "gh api orgs/acme/members/$WHO --silent";

  it.each([
    ["a branch a wildcard wrote", `git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'\ngit checkout origin/pr/7\nmake\n${LOOKUP}`],
    ["a restore from the fetch's branch", `${FETCH}:pr\ngit restore --source=pr .\nmake\n${LOOKUP}`],
  ])("does not read a lookup behind the build after a checkout of %s", (_name, run) => {
    expect(deciders(job(run))).toEqual([[]]);
  });

  it("reads a lookup behind a base build whose checkout sends its output to a variable", () => {
    expect(deciders(job(`${FETCH}:pr\ngit checkout develop >> "$GITHUB_OUTPUT"\nmake\n${LOOKUP}\ngit checkout pr\nmake`))).toEqual([["access-check"]]);
  });

  it("reads a branch of the contributor's own remote as fetched", () => {
    const run = "git remote add fork ${{ github.event.pull_request.head.repo.clone_url }}\n          git fetch fork ${{ github.head_ref }}\n          git checkout fork/feature\n          make";
    expect(deciders(workflow(pr("pull_request_target", `    steps:\n      - run: |\n          ${run}\n`))).flat()).not.toContain("code-execution");
  });
});

describe("the plain spellings of the base checked out again (GitLab #3500 review 0-R4-2)", () => {
  const job = (steps: string): string => workflow(pr("issue_comment", `    steps:\n${steps}`));
  const script = (run: string, more = ""): string => `      - run: |\n${run.split("\n").map((line) => `          ${line}\n`).join("")}${more}`;
  const checkout = (inputs?: string): string => `      - uses: actions/checkout@v4\n${inputs ? `        with: ${inputs}\n` : ""}`;
  const theirs = checkout(`{ ref: "${COMMENT_REF}" }`);
  const inFolder = checkout(`{ ref: "${COMMENT_REF}", path: pr }`);
  const IN_PR = "        working-directory: pr\n";

  it.each([
    "git checkout main 2>/dev/null", "git checkout main > /dev/null 2>&1", "git checkout -f main", "git checkout -q main", "git checkout -fq main", "git checkout main --",
    "git switch --discard-changes main", "git checkout -B main origin/main", "git switch -C main origin/main", "git checkout $GITHUB_SHA", 'git checkout "${GITHUB_SHA}"',
  ])("leaves the chain open after `%s`", (command) => {
    expect(deciders(job(theirs + script(`${command}\nmake`)))).toEqual([["code-execution"]]);
  });

  it.each([
    "git checkout -b main", "git checkout -B main", "git checkout -- main", "git checkout main .", "git checkout -p main",
    "git checkout --pathspec-from-file list main", "git checkout refs/heads/main", "git checkout upstream/main",
  ])("stays firm after `%s`", (command) => {
    expect(deciders(job(theirs + script(`${command}\nmake`)))).toEqual([[]]);
  });

  it.each([
    ["names this repository", theirs + checkout('{ repository: "${{ github.repository }}", ref: main }')],
    ["gives the root as a path", theirs + checkout("{ path: . }")],
    ["gives the root as ./", theirs + checkout("{ path: ./ }")],
    ["leaves untracked files", theirs + checkout("{ clean: false }")],
  ])("leaves the chain open after a checkout that %s", (_name, steps) => {
    expect(deciders(job(steps + script("make")))).toEqual([["code-execution"]]);
  });

  it.each([
    ["a second checkout into it", inFolder + checkout("{ path: ./pr }") + script("make", IN_PR)],
    ["a git command run in it", inFolder + script("git checkout main\nmake", IN_PR)],
  ])("leaves a contributor's folder open after %s", (_name, steps) => {
    expect(deciders(job(steps))).toEqual([["code-execution"]]);
  });

  it.each([
    ["a git command run outside it", inFolder + script("git checkout main") + script("make", IN_PR)],
    ["a checkout into another folder", inFolder + checkout("{ path: base }") + script("make", IN_PR)],
    ["a git command after `cd`", inFolder + script("cd pr\ngit checkout main\nmake")],
  ])("keeps a contributor's folder firm after %s", (_name, steps) => {
    expect(deciders(job(steps))).toEqual([[]]);
  });
});

describe("a long printed name costs what masking it costs (GitLab #3500 review 0-S1-1)", () => {
  it("is disclosed when the called jobs of a long caller name pass the bound", () => {
    const long = "eyJ".repeat(1320);
    const caller = [0, 1].map((index) => `  ? ${JSON.stringify(`${index}  ${long}`)}\n  : { uses: ./.github/workflows/b.yml }\n`).join("");
    const called = Array.from({ length: 175 }, (_, index) => `  j${index}: { steps: [{ run: gh pr checkout 1 && make }] }\n`).join("");
    const root = workflow(`on: issue_comment\npermissions: { contents: write }\njobs:\n${caller}`, { ".github/workflows/b.yml": `on: workflow_call\njobs:\n${called}` });
    expect(assessOutsiderChains(root).unresolved.filter(({ reason }) => reason.includes("bound"))).not.toEqual([]);
  }, 120_000);
});

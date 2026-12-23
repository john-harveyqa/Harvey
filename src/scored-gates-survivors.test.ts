// #1237 — discriminating assertions for guard-mutation survivors in src/scored-gates.ts that are not
// about the shell tokenizer (that is scored against Bash in scored-gates-shell.test.ts).
//
// The cadence gate decides whether every scored gate still runs somewhere. The census reported
// mutants of its discovery, its workflow reading, its input loading, its violation wording and its
// own registry rows as surviving: a different file filter, a different join, a blanked description.
//
// Rebased onto the GitLab port (#1480): the venues are `.gitlab-ci.yml` jobs and `ci/gitlab/*.sh`
// helpers, and `executableWorkflowText` (the GitHub step reader) no longer exists, so its cases are
// restated against `jobExecutedLines`, the reader that replaced it.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  MEASURED_OUTSIDE_DISCOVERY,
  NOT_SCORED,
  SCORED_GATES,
  checkScoredGates,
  describeCadence,
  discoverValidateClis,
  jobExecutedLines,
  lineRunsPath,
  loadGateInputs,
  verifyChain,
  type GateInputs,
  type ScoredGate,
} from "./scored-gates.js";

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });
const tree = (files: Record<string, string>): string => {
  const root = mkdtempSync(join(tmpdir(), "scored-gates-tree-"));
  dirs.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
};

describe("discoverValidateClis — the population the gate classifies (#1237)", () => {
  it("returns the validate-* TypeScript entry points, sorted, without their extension, tests, other extensions or lookalikes", () => {
    const root = tree({
      "cli/validate-b.ts": "", "cli/validate-a.ts": "", "cli/validate-a.test.ts": "", "cli/validate-c.tsx": "", "cli/validate-d.ts.bak": "",
      "cli/other.ts": "", "cli/xvalidate-e.ts": "", "cli/validate.ts": "", "cli/Validate-f.ts": "", "cli/validate-g.mts": "",
    });
    expect(discoverValidateClis(join(root, "cli"))).toEqual(["validate-a", "validate-b"]);
  });
});

describe("jobExecutedLines — only what can run, in a stable order, one command per line (#1237)", () => {
  const helper = "ci/gitlab/h.sh";
  const yml = [
    "x:",
    "  name: name src/cli/in-job-name.ts",
    "  rules:",
    "    - changes: ['src/cli/in-rules.ts']",
    "  before_script:",
    "    - echo src/cli/in-before.ts",
    "  script:",
    "    # src/cli/in-comment.ts",
    "    - echo A",
    "    - |",
    "      # a comment inside a block",
    "      echo B",
    "      pnpm validate:x \\",
    "        --json",
    "    - 42",
    "    - ~",
    "    - ci/gitlab/h.sh",
    "    - echo C",
  ].join("\n");
  const venues = { ".gitlab-ci.yml": yml, [helper]: "#!/usr/bin/env bash\nset -euo pipefail\necho H1\nif true; then\n  echo H-inside\nfi\necho H2\n" };

  it("returns the top-level command lines of each script entry in order, a called helper's top level in place, and nothing else", () => {
    // A backslash-newline is removed, as Bash removes it (#1569), so the continued command is one entry.
    expect(jobExecutedLines(venues, ".gitlab-ci.yml", "x")).toEqual([
      "echo A",
      "echo B",
      "pnpm validate:x   --json",
      "ci/gitlab/h.sh",
      "set -euo pipefail",
      "echo H1",
      "echo H2",
      "echo C",
    ]);
  });

  it("does not read before_script, rules or a job name, and drops a helper line inside a compound", () => {
    const lines = jobExecutedLines(venues, ".gitlab-ci.yml", "x");
    expect(Array.isArray(lines) ? lines.join("\n") : lines).not.toMatch(/in-before|in-rules|in-job-name|in-comment|H-inside/);
  });

  it("reads a bash heredoc entry as the body it feeds", () => {
    const wrapped = "x:\n  script:\n    - |-\n      ci/gitlab/run-unprivileged.sh bash -euo pipefail <<'EOS'\n      echo inner\n      EOS\n";
    expect(jobExecutedLines({ ".gitlab-ci.yml": wrapped }, ".gitlab-ci.yml", "x")).toEqual(["echo inner"]);
  });

  it("names why a job's commands are unavailable: no venue, no such job, or a venue that does not parse", () => {
    expect(jobExecutedLines({}, ".gitlab-ci.yml", "x")).toBe("absent");
    expect(jobExecutedLines({ ".gitlab-ci.yml": "y:\n  script: [a]\n" }, ".gitlab-ci.yml", "x")).toBe("no-job");
    expect(jobExecutedLines({ ".gitlab-ci.yml": "x: [unclosed" }, ".gitlab-ci.yml", "x")).toBe("unparseable");
  });

  // GitLab runs a job's `script` entries as one shell script, so a compound may span entries. Read
  // entry by entry, the middle entry below was top-level, and Bash never runs it.
  it("reads the script entries as one script, so a compound spanning entries excludes what it holds (#1569)", () => {
    const spanning = "x:\n  script:\n    - if false; then\n    - pnpm validate:x\n    - fi\n    - echo after\n";
    expect(jobExecutedLines({ ".gitlab-ci.yml": spanning }, ".gitlab-ci.yml", "x")).toEqual(["echo after"]);
  });

  it("reads nothing from a script whose structure cannot be followed to its end (#1569)", () => {
    expect(jobExecutedLines({ ".gitlab-ci.yml": "x:\n  script:\n    - echo before\n    - fi\n" }, ".gitlab-ci.yml", "x")).toEqual([]);
    expect(jobExecutedLines({ ".gitlab-ci.yml": "x:\n  script:\n    - ci/gitlab/h.sh\n", [helper]: "echo H\ndone\n" }, ".gitlab-ci.yml", "x")).toEqual(["ci/gitlab/h.sh"]);
  });

  it("follows each helper once, so a helper cycle cannot loop", () => {
    const loop = { ".gitlab-ci.yml": "x:\n  script:\n    - ci/gitlab/a.sh\n", "ci/gitlab/a.sh": "echo A\nci/gitlab/b.sh\n", "ci/gitlab/b.sh": "echo B\nci/gitlab/a.sh\n" };
    expect(jobExecutedLines(loop, ".gitlab-ci.yml", "x")).toEqual(["ci/gitlab/a.sh", "echo A", "ci/gitlab/b.sh", "echo B", "ci/gitlab/a.sh"]);
  });
});

// GitLab #1569 M7: the substitute-gate check (src/scan/calibration/cadence.ts) asks whether a job
// line RUNS a path. Until #1569 any whole-token mention counted, `echo src/cli/x.ts` included, and no
// test referenced lineRunsPath, so replacing it with `line.includes(path)` survived.
describe("lineRunsPath — a path runs only as the command or a launcher's script operand (#1569)", () => {
  const path = "src/cli/x.ts";
  it.each([
    ["src/cli/x.ts --flag", true],
    ["tools/harvey-tsx src/cli/x.ts", true],
    ["pnpm exec tsx src/cli/x.ts --mode=coverage", true],
    ["env A=1 tsx src/cli/x.ts", true],
    ["gate id node src/cli/x.ts", true],
    ["CI=1 bash src/cli/x.ts", true],
    ["echo src/cli/x.ts", false],
    ["pnpm exec vitest run src/cli/x.ts", false],
    ["tools/harvey-tsx src/cli/x.tsx", false],
    ["tools/harvey-tsx src/cli/y.ts src/cli/x.ts", false],
    ["ci/gitlab/expect-failure.sh 'seeded' tools/harvey-tsx src/cli/x.ts", false],
    ["gate id ci/gitlab/expect-failure.sh 'seeded' tools/harvey-tsx src/cli/x.ts", false],
    ["tools/harvey-tsx $(echo src/cli/x.ts)", false],
    ["echo 'tools/harvey-tsx src/cli/x.ts'", false],
  ])("%j runs it: %s", (line, runs) => {
    expect(lineRunsPath(line, path)).toBe(runs);
  });
});

describe("the CI-job reader resolves a job the way GitLab does (#1510)", () => {
  const gates: ScoredGate[] = [{ id: "validate-x", script: "validate:x", measures: "x", cadence: { kind: "workflow", file: ".gitlab-ci.yml", job: "x", when: "every pipeline" } }];
  const violations = (pipeline: string) => checkScoredGates({ discovered: ["validate-x"], scripts: { "validate:x": "tsx src/cli/validate-x.ts" }, workflows: { ".gitlab-ci.yml": pipeline }, lightTests: [] }, gates, [], []);

  // MEASURED 2026-11-07 on main 876430c0a: yaml's default schema reads `<<` as an ordinary key, so a
  // dead job whose rules came in through a merge key read as rule-less, which is automatic.
  it("applies a YAML merge key, so rules merged in from an anchor decide the start", () => {
    const merged = ".dead: &dead\n  rules:\n    - when: never\nx:\n  <<: *dead\n  script: [pnpm validate:x]\n";
    expect(violations(merged).join("\n")).toContain("has rules that admit no pipeline");
    expect(violations(merged.replace("when: never", "when: on_success"))).toEqual([]);
  });

  it("merges `extends` parents in order with the last winning, and replaces rather than concatenates their rules", () => {
    const parents = ".auto:\n  rules:\n    - when: on_success\n.dead:\n  rules:\n    - when: never\n";
    expect(violations(`${parents}x:\n  extends: [.auto, .dead]\n  script: [pnpm validate:x]\n`).join("\n")).toContain("has rules that admit no pipeline");
    expect(violations(`${parents}x:\n  extends: [.dead, .auto]\n  script: [pnpm validate:x]\n`)).toEqual([]);
  });

  it("reads a script inherited through `extends`", () => {
    expect(violations(".base:\n  script: [pnpm validate:x]\nx:\n  extends: .base\n")).toEqual([]);
  });

  it("refuses an `extends` naming a missing job or itself: GitLab rejects that pipeline", () => {
    expect(violations("x:\n  extends: .gone\n  script: [pnpm validate:x]\n").join("\n")).toContain("extends a job that is not defined or extends itself");
    expect(violations("x:\n  extends: x\n  script: [pnpm validate:x]\n").join("\n")).toContain("extends a job that is not defined or extends itself");
  });

  it("refuses a venue that pulls config in through include:, which is not resolved here", () => {
    expect(violations("include: ci/other.yml\nx:\n  script: [pnpm validate:x]\n").join("\n")).toContain("pulls configuration in through include:");
  });

  it("reads a rule built from a `!reference` tag as unreadable, never as a rule that matches everything", () => {
    const referenced = ".base:\n  rules:\n    - when: never\nx:\n  rules:\n    - !reference [.base, rules]\n  script: [pnpm validate:x]\n";
    expect(violations(referenced).join("\n")).toContain("start cannot be read");
  });
});

describe("the CI-job reader tolerates every shape a pipeline file can take, and still finds the gate after them (#1237)", () => {
  const cadence = { kind: "workflow", file: ".gitlab-ci.yml", job: "x", when: "every pipeline" } as const;
  const gates: ScoredGate[] = [{ id: "validate-x", script: "validate:x", measures: "x", cadence }];
  const inputs = (pipeline: string): GateInputs => ({ discovered: ["validate-x"], scripts: { "validate:x": "tsx src/cli/validate-x.ts" }, workflows: { ".gitlab-ci.yml": pipeline }, lightTests: [] });
  const violations = (pipeline: string) => checkScoredGates(inputs(pipeline), gates, [], []);
  const NOT_DEFINED = "declares cadence in .gitlab-ci.yml job x, which that file does not define";
  const NOT_INVOKED = "no supported top-level shell command";

  it.each([
    ["an empty file", ""],
    ["a top-level list", "- x\n- y\n"],
    ["a top-level scalar", "just text"],
    ["the job absent", "y:\n  script: [pnpm validate:x]\n"],
    ["a null job", "x:\n"],
    ["a job that is a list", "x:\n  - pnpm validate:x\n"],
    ["a job that is a scalar", "x: pnpm validate:x\n"],
  ])("reports %s as the job not being defined, without throwing", (_label, pipeline) => {
    expect(violations(pipeline)).toEqual([expect.stringContaining(NOT_DEFINED)]);
  });

  it.each([
    ["script absent", "x:\n  image: node\n"],
    ["script a mapping", "x:\n  script:\n    run: pnpm validate:x\n"],
    ["script a scalar", "x:\n  script: pnpm validate:x\n"],
    ["a null entry", "x:\n  script:\n    - \n"],
    ["an entry that is a number", "x:\n  script:\n    - 42\n"],
    ["an entry that is a list", "x:\n  script:\n    - [pnpm, validate:x]\n"],
  ])("reports %s as the gate not being invoked, without throwing", (_label, pipeline) => {
    expect(violations(pipeline)).toEqual([expect.stringContaining(NOT_INVOKED)]);
  });

  it("finds the gate in a later entry after malformed siblings", () => {
    expect(violations("x:\n  script:\n    - ~\n    - 5\n    - [a]\n    - pnpm validate:x\n")).toEqual([]);
  });

  it("reads every script entry, not only the first", () => {
    expect(violations("x:\n  script:\n    - echo one\n    - echo two\n    - pnpm validate:x\n")).toEqual([]);
  });

  it("reads only the named job, so another job's invocation is not this job's cadence", () => {
    expect(violations("y:\n  script: [pnpm validate:x]\nx:\n  script: [echo hi]\n")).toEqual([expect.stringContaining(NOT_INVOKED)]);
  });
});

describe("loadGateInputs — reads the repository the gate is checking (#1237)", () => {
  it("collects the pipeline and only the .sh helpers under ci/gitlab, plus package scripts, validate CLIs and non-heavy test files", () => {
    const root = tree({
      ".gitlab-ci.yml": "x:\n  script: [a]\n",
      // A hosted workflow is a venue a row may name (GitLab #2725); a composite action and a non-YAML file are not.
      ".github/workflows/a.yml": "name: a\n",
      ".github/workflows/notes.md": "x\n",
      ".github/actions/p/action.yml": "name: p\n",
      "ci/gitlab/a.sh": "echo a\n",
      "ci/gitlab/b.bash": "echo b\n",
      "ci/gitlab/c.sh.bak": "echo c\n",
      "ci/gitlab/d.sh": "echo d\n",
      "ci/gitlab/e.yml": "name: e\n",
      "package.json": JSON.stringify({ scripts: { "validate:z": "tsx src/cli/validate-z.ts" } }),
      "src/cli/validate-z.ts": "", "src/cli/validate-z.test.ts": "", "src/cli/other.ts": "",
      "src/a.test.ts": "", "src/b.spec.ts": "", "src/c.test.tsx": "", "src/d.test.mts": "", "src/e.spec.cts": "",
      "src/f.test.js": "", "src/g.test.ts.bak": "", "src/h.testing.ts": "", "src/nested/i.test.ts": "", "src/notes.txt": "",
      // A tracked heavy file is excluded from the light suite, and only because it is in the heavy registry.
      "src/cli/run-audit.test.ts": "",
    });
    const loaded = loadGateInputs(root);
    expect(Object.keys(loaded.workflows).sort()).toEqual([".github/workflows/a.yml", ".gitlab-ci.yml", "ci/gitlab/a.sh", "ci/gitlab/d.sh"]);
    expect(loaded.workflows[".github/workflows/a.yml"]).toBe("name: a\n");
    expect(loaded.workflows[".gitlab-ci.yml"]).toBe("x:\n  script: [a]\n");
    expect(loaded.workflows["ci/gitlab/a.sh"]).toBe("echo a\n");
    expect(loaded.scripts).toEqual({ "validate:z": "tsx src/cli/validate-z.ts" });
    expect(loaded.discovered).toEqual(["validate-z"]);
    expect(loaded.lightTests).toEqual([
      "src/a.test.ts", "src/b.spec.ts", "src/c.test.tsx", "src/cli/validate-z.test.ts", "src/d.test.mts", "src/e.spec.cts", "src/nested/i.test.ts",
    ]);
  });

  it("orders test files by plain string order, not by directory-walk order", () => {
    const loaded = loadGateInputs(tree({ "package.json": "{}", "ci/gitlab/README.md": "", "src/cli/README.md": "", "src/a/y.test.ts": "", "src/a.test.ts": "" }));
    expect(loaded.lightTests).toEqual(["src/a.test.ts", "src/a/y.test.ts"]);
  });

  it("reads a package.json with no scripts as an empty script table, and a repo with no pipeline or helpers as no venues", () => {
    const loaded = loadGateInputs(tree({ "package.json": "{}", "ci/gitlab/README.md": "", "src/README.md": "", "src/cli/README.md": "" }));
    expect(loaded.scripts).toEqual({});
    expect(loaded.workflows).toEqual({});
    expect(loaded.discovered).toEqual([]);
    expect(loaded.lightTests).toEqual([]);
  });

  it("reads the pipeline alone when there is no ci/gitlab directory, and the helpers alone when there is no pipeline", () => {
    expect(Object.keys(loadGateInputs(tree({ "package.json": "{}", "src/cli/README.md": "", ".gitlab-ci.yml": "x: 1\n" })).workflows)).toEqual([".gitlab-ci.yml"]);
    expect(Object.keys(loadGateInputs(tree({ "package.json": "{}", "src/cli/README.md": "", "ci/gitlab/a.sh": "echo\n" })).workflows)).toEqual(["ci/gitlab/a.sh"]);
  });
});

describe("describeCadence — the line a reader of the gate's output sees (#1237)", () => {
  it("renders each cadence kind, naming the issue and the staleness alarm where there is one", () => {
    expect(describeCadence({ kind: "verify" })).toBe("pnpm verify (required context, every PR + every local push)");
    expect(describeCadence({ kind: "workflow", file: ".gitlab-ci.yml", job: "heavy:x", when: "daily" })).toBe(".gitlab-ci.yml job heavy:x (daily)");
    expect(describeCadence({ kind: "none", issue: 1491 })).toBe("NO CADENCE — runs only by hand, tracked by #1491");
    expect(describeCadence({ kind: "none", issue: 1270, alarmedBy: { file: ".gitlab-ci.yml", job: "manual:f", when: "daily" } })).toBe(
      "NO CADENCE for the score — runs only by hand (#1270); its STALENESS check is .gitlab-ci.yml job manual:f (daily)",
    );
  });
});

describe("violation wording — what the maintainer is told to do (#1237)", () => {
  const verify = { kind: "verify" } as const;
  const gate = (over: Partial<ScoredGate> = {}): ScoredGate[] => [{ id: "validate-x", script: "validate:x", measures: "x", cadence: verify, ...over }];
  const base = (over: Partial<GateInputs> = {}): GateInputs => ({
    discovered: ["validate-x"],
    scripts: { "validate:x": "tsx src/cli/validate-x.ts", verify: "pnpm validate:x" },
    workflows: {},
    lightTests: [],
    ...over,
  });

  it("an unclassified CLI and a stale row are each named with the file and the two ways out", () => {
    expect(checkScoredGates(base({ discovered: ["validate-x", "validate-new"] }), gate(), [], [])).toEqual([
      "validate-new: src/cli/validate-new.ts is not classified. Add it to SCORED_GATES with a cadence, or to NOT_SCORED with the reason it produces no score — a scored gate that runs nowhere is what #1288 found five of.",
    ]);
    expect(checkScoredGates(base({ discovered: [] }), gate(), [], [])).toEqual([
      "validate-x: registered in src/scored-gates.ts but src/cli/validate-x.ts does not exist — stale row.",
    ]);
    expect(checkScoredGates(base({ discovered: ["validate-x"] }), gate(), [{ id: "validate-gone", why: "w" }], [])).toEqual([
      "validate-gone: registered in src/scored-gates.ts but src/cli/validate-gone.ts does not exist — stale row.",
    ]);
  });

  it("a structural gate whose standing test left the light suite is named with that file", () => {
    const structural = [{ id: "validate-s", why: "w", verificationTest: "src/s.test.ts" }];
    expect(checkScoredGates(base({ discovered: ["validate-x", "validate-s"] }), gate(), structural, [])).toEqual([
      "validate-s: declares src/s.test.ts as its pnpm verify cadence, but that file is absent from light-suite discovery. Restore the test or name its discovered replacement.",
    ]);
    expect(checkScoredGates(base({ discovered: ["validate-x", "validate-s"], lightTests: ["src/s.test.ts"] }), gate(), structural, [])).toEqual([]);
  });

  it("a missing script, a script that runs something else, and a verify chain without the gate each say so", () => {
    expect(checkScoredGates(base({ scripts: { verify: "pnpm validate:x" } }), gate(), [], [])).toEqual([
      'validate-x: no package.json script "validate:x" — four of the five scored gates had none, which is why nobody could find them (#1288).',
    ]);
    expect(checkScoredGates(base({ scripts: { "validate:x": "tsx other.ts", verify: "pnpm validate:x" } }), gate(), [], [])).toEqual([
      'validate-x: package.json script "validate:x" runs `tsx other.ts`, which does not invoke src/cli/validate-x.ts.',
    ]);
    expect(checkScoredGates(base({ scripts: { "validate:x": "tsx src/cli/validate-x.ts", verify: "pnpm a && pnpm b" } }), gate(), [], [])).toEqual([
      "validate-x: declares the `verify` cadence but the verify chain (`pnpm a && pnpm b`) does not run `pnpm validate:x`.",
    ]);
  });

  it("a workflow cadence names the missing file, the unparsable file, the missing job, or the file and job that no longer invoke the gate", () => {
    const workflow = gate({ cadence: { kind: "workflow", file: ".gitlab-ci.yml", job: "the-job", when: "every pipeline" } });
    expect(checkScoredGates(base(), workflow, [], [])).toEqual(["validate-x: declares cadence in .gitlab-ci.yml, which does not exist."]);
    expect(checkScoredGates(base({ workflows: { ".gitlab-ci.yml": "x: [unclosed" } }), workflow, [], [])).toEqual([
      "validate-x: .gitlab-ci.yml does not parse as YAML, so whether it invokes src/cli/validate-x.ts cannot be read. An unreadable venue is not a passing one.",
    ]);
    expect(checkScoredGates(base({ workflows: { ".gitlab-ci.yml": "other:\n  script: [echo hi]\n" } }), workflow, [], [])).toEqual([
      "validate-x: declares cadence in .gitlab-ci.yml job the-job, which that file does not define.",
    ]);
    const [v] = checkScoredGates(base({ workflows: { ".gitlab-ci.yml": "the-job:\n  script: [echo hi]\n" } }), workflow, [], []);
    expect(v).toContain("validate-x: declares cadence in .gitlab-ci.yml (the-job) but no supported top-level shell command that job executes invokes src/cli/validate-x.ts");
  });

  it("a no-cadence row needs a positive issue number, and a named staleness alarm has to exist", () => {
    const none = (cadence: ScoredGate["cadence"]) => checkScoredGates(base(), gate({ cadence }), [], []);
    expect(none({ kind: "none", issue: 0 })).toEqual(["validate-x: has no cadence and names no tracking issue. An undisclosed gap never appears in a tally."]);
    expect(none({ kind: "none", issue: -3 })).toHaveLength(1);
    expect(none({ kind: "none", issue: 7 })).toEqual([]);
    expect(none({ kind: "none", issue: 7, alarmedBy: { file: ".gitlab-ci.yml", job: "manual:gone", when: "daily" } })).toEqual([
      "validate-x: names .gitlab-ci.yml job manual:gone as its staleness alarm, and that job does not exist.",
    ]);
  });

  it("reports every violation from every row, in input order, rather than stopping at the first", () => {
    const rows: ScoredGate[] = [
      { id: "validate-x", script: "validate:x", measures: "x", cadence: { kind: "none", issue: 0 } },
      { id: "validate-y", script: "validate:y", measures: "y", cadence: { kind: "none", issue: 0 } },
    ];
    const v = checkScoredGates(base({ discovered: ["validate-x", "validate-y"], scripts: {} }), rows, [], []);
    expect(v.map((line) => line.split(":")[0])).toEqual(["validate-x", "validate-x", "validate-y", "validate-y"]);
  });
});

describe("the registries — every row says what it measures and where it runs (#1237)", () => {
  const rows = [...SCORED_GATES, ...MEASURED_OUTSIDE_DISCOVERY];

  it("gives every scored row a nonblank id, script, description and well-formed cadence", () => {
    for (const row of rows) {
      expect(row.id.trim().length, row.id).toBeGreaterThan(0);
      expect(row.script.trim().length, row.id).toBeGreaterThan(0);
      expect(row.measures.trim().length, `${row.id} measures`).toBeGreaterThan(20);
      if (row.cadence.kind === "workflow") {
        expect(row.cadence.file, row.id).toBe(".gitlab-ci.yml");
        expect(row.cadence.job.trim().length, `${row.id} job`).toBeGreaterThan(0);
        expect(row.cadence.when.trim().length, `${row.id} when`).toBeGreaterThan(0);
      }
      if (row.cadence.kind === "none") {
        expect(row.cadence.issue, row.id).toBeGreaterThan(0);
        if (row.cadence.alarmedBy) {
          expect(row.cadence.alarmedBy.file, row.id).toMatch(/^(?:\.gitlab-ci\.yml|\.github\/workflows\/[\w-]+\.yml)$/);
          expect(row.cadence.alarmedBy.job.trim().length, `${row.id} alarm job`).toBeGreaterThan(0);
          expect(row.cadence.alarmedBy.when.trim().length, `${row.id} alarm when`).toBeGreaterThan(0);
        }
      }
    }
  });

  it("names exactly the disclosed no-cadence gaps, the measured rows outside discovery and the stand-in tests", () => {
    // GitLab #1592: validate-connected left this list when its daily heavy:connected run was read green.
    expect(SCORED_GATES.filter((g) => g.cadence.kind === "none").map((g) => g.id)).toEqual(["validate-semantic"]);
    expect(MEASURED_OUTSIDE_DISCOVERY.map((g) => g.id)).toEqual(["genai-admission-census"]);
    // GitLab #1455: the three monthly measurements run in their own GitLab jobs, not on a "no cadence" row.
    const jobOf = (g: { cadence: { kind: string; job?: string } }) => (g.cadence.kind === "workflow" ? g.cadence.job : g.cadence.kind);
    expect([...SCORED_GATES, ...MEASURED_OUTSIDE_DISCOVERY].filter((g) => ["validate-secbench", "validate-free-recall", "genai-admission-census"].includes(g.id)).map(jobOf)).toEqual(["heavy:secbench", "heavy:free-recall", "heavy:genai-census"]);
    expect(Object.fromEntries(NOT_SCORED.filter((n) => n.verificationTest).map((n) => [n.id, n.verificationTest]))).toEqual({
      "validate-m9-taxonomy-docs": "src/detectors/m9-taxonomy-docs.test.ts",
      "validate-memory": "src/memory-repository.test.ts",
    });
  });

  it("renders each scored row's cadence to a line that carries the venue it names", () => {
    for (const row of rows) {
      const line = describeCadence(row.cadence);
      if (row.cadence.kind === "workflow") expect(line).toContain(row.cadence.when);
      if (row.cadence.kind === "none") expect(line).toContain(`#${row.cadence.issue}`);
    }
  });

  it("gives every not-scored row a reason, and keeps the two lists disjoint and unique", () => {
    for (const row of NOT_SCORED) {
      expect(row.why.trim().length, `${row.id} why`).toBeGreaterThan(20);
      if (row.verificationTest) expect(row.verificationTest, row.id).toMatch(/^src\/.+\.test\.ts$/);
    }
    const ids = [...SCORED_GATES.map((g) => g.id), ...NOT_SCORED.map((n) => n.id)];
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^validate-[a-z0-9-]+$/);
    expect(MEASURED_OUTSIDE_DISCOVERY.every((g) => !g.id.startsWith("validate-"))).toBe(true);
  });
});

describe("verifyChain — one layer of indirection, bounded (#1237)", () => {
  it("follows `pnpm <script>` from anywhere in a part, but not past the depth bound or into an unknown script", () => {
    const scripts = { verify: "wrap pnpm a && echo tail", a: "pnpm b", b: "pnpm c", c: "leaf" };
    expect(verifyChain(scripts).parts).toEqual(["wrap pnpm a", "pnpm b", "pnpm c", "leaf", "echo tail"]);
    expect(verifyChain(scripts, "verify", 1).parts).toEqual(["wrap pnpm a", "pnpm b", "echo tail"]);
    expect(verifyChain({ verify: "pnpm nowhere && x" }).parts).toEqual(["pnpm nowhere", "x"]);
    expect(verifyChain({ verify: "a &&  && b" }).parts).toEqual(["a", "b"]);
    expect(verifyChain({ verify: "a && b" }).expanded).toBe("a && b");
    expect(verifyChain({ verify: "pnpm   a", a: "leaf" }).parts).toEqual(["pnpm   a", "leaf"]);
  });
});

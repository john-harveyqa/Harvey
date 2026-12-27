import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { beforeEach, describe, expect, it } from "vitest";
import { NOT_SCORED, SCORED_GATES, admittedScheduleKinds, checkScoredGates, discoverValidateClis, jobExecutedLines, jobStartProblem, loadGateInputs, seedDeadVenue, startsOnDemand, type GateInputs, type ScoredGate, verifyChain } from "./scored-gates.js";
import { topLevelCommands } from "./shell-top-level.js";

// Read in a hook, not at module load: a change that makes the real repo unreadable must fail the
// tests that use it, not abort collection of the whole file — a collection crash reports no failed
// test, so the guard-mutation census scored such mutants as survivors (#1237). The hook is a file-level
// beforeEach, not beforeAll (#1490): Stryker's Vitest runner reads a hook failure off a test's enclosing
// describe, so a failing top-level beforeAll leaves every test Skipped and the mutant Survived.
let REAL: GateInputs;
let realLoaded = false;
beforeEach(() => {
  if (!realLoaded) { REAL = loadGateInputs(); realLoaded = true; }
});

// #1480: cadence venues are `.gitlab-ci.yml` jobs (and the ci/gitlab helpers they call); the GitHub
// workflow tree these fixtures were written against is gone. Every fixture below is a one-job
// pipeline `x` whose script is the lines under test, in GitLab's literal-block form. A job with no
// `rules` runs in every pipeline, so the fixture row says so: its start mode is checked (#1420).
const VENUE = ".gitlab-ci.yml";
const pipeline = (lines: string[], jobKeys = ""): string =>
  `x:\n${jobKeys}  script:\n    - |\n${lines.map((line) => `      ${line}`).join("\n")}\n`;
const cadence = { kind: "workflow", file: VENUE, job: "x", when: "every pipeline" } as const;

function inputs(over: Partial<GateInputs> = {}): GateInputs {
  return {
    discovered: ["validate-x"],
    scripts: { "validate:x": "tsx src/cli/validate-x.ts", verify: "pnpm typecheck && pnpm validate:x" },
    workflows: { [VENUE]: pipeline(["pnpm exec tsx src/cli/validate-x.ts"]) },
    lightTests: ["src/detectors/m9-taxonomy-docs.test.ts"],
    ...over,
  };
}

const gate = (over: Partial<ScoredGate> = {}): ScoredGate[] => [
  { id: "validate-x", script: "validate:x", measures: "x recall", cadence: { kind: "verify" }, ...over },
];

describe("#1288 — the scored gates still have the cadence they claim", () => {
  // This is the whole point: not that the wiring is correct today (a diff shows that), but that
  // removing it later turns this test red. #1288 found five scored gates running nowhere.
  it("passes against the real repo", () => {
    expect(checkScoredGates(REAL)).toEqual([]);
  });

  it("names a real CLI for every registered gate, and a classification for every discovered CLI", () => {
    // Guards the discovery half against the registry drifting apart from src/cli in either
    // direction — checkScoredGates reports both, so assert it sees the real filesystem.
    expect(REAL.discovered.length).toBeGreaterThan(SCORED_GATES.length);
    for (const g of SCORED_GATES) expect(REAL.discovered).toContain(g.id);
    for (const n of NOT_SCORED) expect(REAL.discovered).toContain(n.id);
  });

  it("fails when a gate has no package.json script — the state #1288 found four of", () => {
    const v = checkScoredGates(inputs({ scripts: { verify: "pnpm validate:x" } }), gate());
    expect(v.join("\n")).toContain('no package.json script "validate:x"');
  });

  it("fails when the script exists but does not invoke the gate's own CLI", () => {
    const v = checkScoredGates(inputs({ scripts: { "validate:x": "tsx src/cli/something-else.ts", verify: "pnpm validate:x" } }), gate());
    expect(v.join("\n")).toContain("does not invoke src/cli/validate-x.ts");
  });

  it("fails when a `verify` cadence is claimed but the verify chain does not run it", () => {
    const v = checkScoredGates(inputs({ scripts: { "validate:x": "tsx src/cli/validate-x.ts", verify: "pnpm typecheck" } }), gate());
    expect(v.join("\n")).toContain("does not run `pnpm validate:x`");
  });

  // `verify: "pnpm validate:x-ray"` must not satisfy a gate whose script is `validate:x` — a
  // substring match would let a renamed script keep a stale gate's cadence looking alive.
  it("does not accept a longer script name that merely starts with the gate's", () => {
    const v = checkScoredGates(inputs({ scripts: { "validate:x": "tsx src/cli/validate-x.ts", verify: "pnpm validate:x-ray" } }), gate());
    expect(v.join("\n")).toContain("does not run `pnpm validate:x`");
  });

  it("fails when the job that claims the cadence no longer invokes the CLI", () => {
    const v = checkScoredGates(inputs({ workflows: { [VENUE]: pipeline(["pnpm test"]) } }), gate({ cadence }));
    expect(v.join("\n")).toContain("no supported top-level shell command");
  });

  it("fails when the named job does not exist in the venue", () => {
    const v = checkScoredGates(inputs(), gate({ cadence: { ...cadence, job: "heavy:gone" } }));
    expect(v.join("\n")).toContain("declares cadence in .gitlab-ci.yml job heavy:gone, which that file does not define");
  });

  // The GitLab jobs run their gates through ci/gitlab helpers, so the check follows a top-level
  // helper call — and reads only the helper's own TOP level, where a command always runs.
  it("follows a top-level ci/gitlab helper call, and the bash heredoc a Node job feeds", () => {
    const helper = "ci/gitlab/run-x.sh";
    const wrapped = (body: string[]): string =>
      `x:\n  script:\n    - |-\n      ci/gitlab/run-unprivileged.sh bash -euo pipefail <<'HARVEY_CI_SCRIPT'\n${body.map((l) => `      ${l}`).join("\n")}\n      HARVEY_CI_SCRIPT\n`;
    const accepted = (job: string, helperText?: string) =>
      checkScoredGates(inputs({ workflows: { [VENUE]: job, ...(helperText === undefined ? {} : { [helper]: helperText }) } }), gate({ cadence }), [], []).length === 0;
    expect(accepted(wrapped(["pnpm validate:x"]))).toBe(true);
    expect(accepted(wrapped([helper]), "#!/usr/bin/env bash\nset -euo pipefail\npnpm validate:x\n")).toBe(true);
    expect(accepted(wrapped([`source ${helper}`]), "pnpm validate:x\n")).toBe(true);
    // Under a loop, a group or a conditional the command may never run, so it is not a cadence.
    expect(accepted(wrapped([helper]), "for t in a; do\n  pnpm validate:x\ndone\n")).toBe(false);
    expect(accepted(wrapped([helper]), "test -n \"$X\" || {\n  pnpm validate:x\n}\n")).toBe(false);
    // A helper the job never calls, or one that does not exist, proves nothing.
    expect(accepted(wrapped(["echo hi"]), "pnpm validate:x\n")).toBe(false);
    expect(accepted(wrapped([helper]))).toBe(false);
  });

  it("fails when a new validate-* CLI is classified nowhere", () => {
    const v = checkScoredGates(inputs({ discovered: ["validate-x", "validate-brand-new-recall"] }), gate());
    expect(v.join("\n")).toContain("validate-brand-new-recall: src/cli/validate-brand-new-recall.ts is not classified");
  });

  it("fails on a stale registry row whose CLI has been deleted", () => {
    const v = checkScoredGates(inputs({ discovered: [] }), gate());
    expect(v.join("\n")).toContain("stale row");
  });

  it("fails when a structural gate's standing test leaves light-suite discovery", () => {
    const structural = [{ id: "validate-x", why: "structural", verificationTest: "src/x.test.ts" }];
    const v = checkScoredGates(inputs({ lightTests: [] }), [], structural, []);
    expect(v.join("\n")).toContain("src/x.test.ts as its pnpm verify cadence, but that file is absent from light-suite discovery");
  });

  it("requires a gate with no cadence to name the issue tracking it", () => {
    const v = checkScoredGates(inputs(), gate({ cadence: { kind: "none", issue: 0 } }));
    expect(v.join("\n")).toContain("names no tracking issue");
  });

  // #1270's substitute: a gate whose score has no cadence may name a workflow that watches its
  // STALENESS instead. That claim needs the same failing direction the `workflow` cadence has —
  // otherwise a deleted alarm leaves the row still printing "its staleness is alarmed by".
  it("fails when the named staleness alarm no longer exists", () => {
    const cadence = { kind: "none", issue: 1457, alarmedBy: { file: VENUE, job: "manual:gone", when: "daily" } } as const;
    expect(checkScoredGates(inputs(), gate({ cadence })).join("\n")).toContain("as its staleness alarm, and that job does not exist");
  });

  it("accepts a staleness alarm that does exist, so the check above is not simply always-on", () => {
    const cadence = { kind: "none", issue: 1457, alarmedBy: { file: VENUE, job: "x", when: "daily" } } as const;
    // The synthetic `inputs()` discovers only validate-x, so every NOT_SCORED row reports stale here
    // by construction; the assertion is scoped to the staleness-alarm violation this pair is about.
    expect(checkScoredGates(inputs(), gate({ cadence })).join("\n")).not.toContain("as its staleness alarm");
  });

  // #1691 — MEASURED 2026-07-31: a venue naming the CLI ONLY in a trigger filter (then a workflow
  // `paths:`, now a job's `rules: changes:`) satisfied the cadence check, so deleting the invocation
  // left this gate green. A change filter says which diffs START the job; it never runs the tool.
  it("REFUSES a cadence evidenced only by a rules: changes: filter", () => {
    const yml = pipeline(["echo hi"], "  rules:\n    - changes:\n        - src/cli/validate-x.ts\n");
    expect(checkScoredGates(inputs({ workflows: { [VENUE]: yml } }), gate({ cadence })).join("\n")).toContain("no supported top-level shell command");
  });

  it("accepts an invocation by CLI path or by package script, so the check above is not always-on", () => {
    for (const line of ["pnpm exec tsx src/cli/validate-x.ts", "pnpm validate:x"]) {
      const yml = pipeline([line], "  rules:\n    - changes:\n        - docs/**/*\n");
      // Only the invocation is under test. Since MR !183 fix round 1 a path-filtered rule claims no
      // automatic start, so the row's "every pipeline" start is (rightly) reported separately.
      const violations = checkScoredGates(inputs({ workflows: { [VENUE]: yml } }), gate({ cadence }), [], []);
      expect(violations.join("\n"), line).not.toContain("no supported top-level shell command");
      expect(violations.join("\n"), line).toContain("runs only on demand");
    }
  });

  // #1702 — the same false pass the filter control above removes, reached through a COMMENT: the
  // cheapest way to retire a gate silently was to delete its command and leave the explanatory
  // comment above it. Job metadata is the same shape — it "mentions" the CLI where nothing executes.
  it("REFUSES a cadence evidenced only by a comment or job metadata", () => {
    const cases = {
      comment: pipeline(["# was: pnpm exec tsx src/cli/validate-x.ts — removed while we chase a flake", "echo hi"]),
      "variables value": pipeline(["echo hi"], "  variables:\n    GATE: pnpm validate:x\n"),
      "trailing comment on a live line": pipeline(["echo hi # replaces pnpm validate:x"]),
    };
    for (const [label, yml] of Object.entries(cases)) {
      const v = checkScoredGates(inputs({ workflows: { [VENUE]: yml } }), gate({ cadence }));
      expect(v.join("\n"), label).toContain("no supported top-level shell command");
    }
  });

  it("accepts an invocation in a multiline script block", () => {
    const v = checkScoredGates(inputs({ workflows: { [VENUE]: pipeline(["set -e", "pnpm validate:x"]) } }), gate({ cadence }));
    expect(v.join("\n")).not.toContain("no supported top-level shell command");
  });

  it("recognizes exact shell commands and rejects comments, echoes, longer tokens and absence", () => {
    const cases = {
      exact: { run: "pnpm validate:x", accepted: true },
      comment: { run: "# pnpm validate:x\necho disabled", accepted: false },
      echo: { run: "echo 'pnpm validate:x'", accepted: false },
      longer: { run: "pnpm validate:x-ray", accepted: false },
      absent: { run: "echo disabled", accepted: false },
    };
    for (const [name, testCase] of Object.entries(cases)) {
      const violations = checkScoredGates(inputs({ workflows: { [VENUE]: pipeline(testCase.run.split("\n")) } }), gate({ cadence }));
      expect(violations.join("\n").includes("no supported top-level shell command"), name).toBe(!testCase.accepted);
    }
  });

  it("supports quoted tokens, trailing arguments and explicit transparent wrappers", () => {
    const commands = [
      "pnpm 'validate:x' --json",
      'env CI=1 pnpm run "validate:x" -- --json',
      "command pnpm validate:x --json",
      'exec pnpm exec tsx "src/cli/validate-x.ts" --json',
      "pnpm validate:x \\\n+  --json",
    ];
    for (const command of commands) {
      const violations = checkScoredGates(inputs({ workflows: { [VENUE]: pipeline(command.split("\n")) } }), gate({ cadence }));
      expect(violations.join("\n"), command).not.toContain("no supported top-level shell command");
    }
  });

  it("matches the supported shell subset to real Bash execution of the target gate", () => {
    const root = mkdtempSync(join(tmpdir(), "scored-gate-shell-"));
    const bin = join(root, "bin");
    const marker = join(root, "target-executed");
    mkdirSync(bin);
    writeFileSync(join(bin, "pnpm"), `#!/bin/sh
case "$1:$2:$3" in
  validate:x:*|run:validate:x:*|exec:tsx:src/cli/validate-x.ts) printf executed > "$HARVEY_GATE_MARKER" ;;
esac
exit 0
`);
    chmodSync(join(bin, "pnpm"), 0o755);
    symlinkSync("/usr/bin/env", join(bin, "env"));
    const cases = {
      direct: { script: "pnpm validate:x", expected: true },
      quoted: { script: "pnpm 'validate:x' --json", expected: true },
      env: { script: 'env CI=1 pnpm run "validate:x" -- --json', expected: true },
      command: { script: "command pnpm validate:x --json", expected: true },
      exec: { script: 'exec pnpm exec tsx "src/cli/validate-x.ts" --json', expected: true },
      "nested env": { script: "env env pnpm validate:x", expected: true },
      "command then env": { script: "command env CI=1 pnpm validate:x", expected: true },
      "exec then env": { script: "exec env CI=1 pnpm validate:x", expected: true },
      "env then command": { script: "env command pnpm validate:x", expected: false },
      "env then exec": { script: "env exec pnpm validate:x", expected: false },
      "exec then command": { script: "exec command pnpm validate:x", expected: false },
      "quoted assignment word": { script: '"CI=1" pnpm validate:x', expected: false },
      "command assignment operand": { script: "command CI=1 pnpm validate:x", expected: false },
      "double-quoted ordinary backslash": { script: 'pnpm "validate\\:x"', expected: false },
      "uncalled function": { script: "unused() {\n  pnpm validate:x\n}", expected: false },
      "false shell conditional": { script: "if false; then\n  pnpm validate:x\nfi", expected: false },
    };
    try {
      for (const [name, testCase] of Object.entries(cases)) {
        const { script, expected } = testCase;
        rmSync(marker, { force: true });
        spawnSync("/bin/bash", ["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script], {
          encoding: "utf8",
          env: { HARVEY_GATE_MARKER: marker, PATH: bin },
        });
        const executed = existsSync(marker);
        expect(executed, `${name}: Bash marker`).toBe(expected);
        const accepted = checkScoredGates(
          inputs({ workflows: { [VENUE]: pipeline(script.split("\n")) } }),
          gate({ cadence }),
          [],
          [],
        ).length === 0;
        expect(accepted, `${name}: checker recognition`).toBe(expected);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails closed for indirect shell shapes and job metadata that never executes", () => {
    const venues = {
      eval: pipeline(["eval 'pnpm validate:x'"]),
      "nested shell": pipeline(["bash -c 'pnpm validate:x'"]),
      substitution: pipeline(["echo $(pnpm validate:x)"]),
      "negative control only": pipeline(["ci/gitlab/expect-failure.sh 'seeded' pnpm validate:x"]),
      "rules if": pipeline(["echo hi"], "  rules:\n    - if: '$X == \"pnpm validate:x\"'\n"),
      "before_script (a stated bound: not read, so this fails closed)": `x:\n  before_script:\n    - pnpm validate:x\n  script:\n    - echo hi\n`,
    };
    for (const [name, yml] of Object.entries(venues)) {
      const violations = checkScoredGates(inputs({ workflows: { [VENUE]: yml } }), gate({ cadence }));
      expect(violations.join("\n"), name).toContain("no supported top-level shell command");
    }
  });

  it("fails when a real invocation is removed but its comment and echo remain", () => {
    const live = pipeline(["# pnpm validate:x", "echo 'pnpm validate:x'", "pnpm validate:x"]);
    const removed = live.replace("\n      pnpm validate:x", "");
    expect(checkScoredGates(inputs({ workflows: { [VENUE]: live } }), gate({ cadence })).join("\n")).not.toContain("no supported top-level shell command");
    expect(checkScoredGates(inputs({ workflows: { [VENUE]: removed } }), gate({ cadence })).join("\n")).toContain("no supported top-level shell command");
  });

  // A venue that fails to parse is not a venue that passed. Falling back to a raw text match here
  // would reintroduce exactly the hole above on any pipeline with a YAML error.
  it("refuses a venue that does not parse rather than falling back to a text match", () => {
    const broken = "x:\n  script:\n    - pnpm exec tsx src/cli/validate-x.ts\n  : : :\n";
    const v = checkScoredGates(inputs({ workflows: { [VENUE]: broken } }), gate({ cadence }));
    expect(v.join("\n")).toContain("does not parse as YAML");
  });

  // #1691's disclosure row: a measured-number CLI outside the `validate-*` discovery predicate is
  // named rather than skipped, and held to the SAME cadence check — which makes it a disclosure.
  it("holds a MEASURED_OUTSIDE_DISCOVERY row to the cadence check", () => {
    const outside: ScoredGate[] = [{ id: "some-census", script: "some-census", measures: "a population", cadence: { kind: "workflow", file: "gone.gitlab-ci.yml", job: "c", when: "monthly" } }];
    expect(checkScoredGates(inputs(), gate(), NOT_SCORED, outside).join("\n")).toContain("some-census: declares cadence in gone.gitlab-ci.yml, which does not exist");
  });

  // #1569: the structure reader refuses a whole script it does not follow to the end, which is the fail-closed
  // direction for a gate but would silently stop reading a live venue. Every real one must read.
  it("reads the shell structure of every real .gitlab-ci.yml job script and ci/gitlab helper to its end", () => {
    const unreadable: string[] = [];
    for (const [path, text] of Object.entries(REAL.workflows)) {
      if (path.endsWith(".sh") && topLevelCommands(text) === undefined) unreadable.push(path);
    }
    const config = parse(REAL.workflows[VENUE]!) as Record<string, { script?: unknown }>;
    const jobs = Object.entries(config).filter(([, job]) => Array.isArray(job?.script));
    for (const [name, job] of jobs) {
      const entries = (job.script as unknown[]).filter((entry): entry is string => typeof entry === "string");
      if (topLevelCommands(entries.join("\n")) === undefined) unreadable.push(`${VENUE} ${name}`);
      for (const entry of entries) {
        const fed = /<<-?'(\w+)'\n([\s\S]*?)\n\1\s*$/.exec(entry)?.[2];
        if (fed !== undefined && topLevelCommands(fed) === undefined) unreadable.push(`${VENUE} ${name} (bash heredoc body)`);
      }
    }
    expect(jobs.length).toBeGreaterThan(10);
    expect(unreadable).toEqual([]);
    // And the real gates are found through those readings, not around them.
    expect(jobExecutedLines(REAL.workflows, VENUE, "heavy:calibration-and-recall")).toContain("gate calibration-gate pnpm validate:calibration");
  });

  it("discovers validate-* CLIs and excludes their test files", () => {
    const ids = discoverValidateClis(new URL("./cli/", import.meta.url).pathname);
    expect(ids).toContain("validate-reasons");
    expect(ids.some((id) => id.endsWith(".test"))).toBe(false);
  });
});

// #1420 — MEASURED 2026-10-17: three venues were GitHub workflows the forge no longer ran, and this
// gate printed GATE PASS over all three, because a file still invoking the gate was all it asked.
// On GitLab the same hole is a job that names the gate but whose rules never start it, or a row
// whose `when` claims a start the rules do not produce (#1416: a manual job is not a cadence).
describe("#1420 — a declared venue must start the way its row says", () => {
  const ON_DEMAND = `  rules:\n    - if: '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "x"'\n`;
  const AUTOMATIC = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "schedule"'\n      when: never\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n`;
  const DEAD = `  rules:\n    - when: never\n`;
  const manual = { ...cadence, when: "on demand only — HARVEY_RUN_JOB=x" } as const;
  // Every fixture genuinely invokes the gate, so each refusal below is the start check's alone.
  const venue = (rules: string): GateInputs => inputs({ workflows: { [VENUE]: pipeline(["pnpm validate:x"], rules) } });

  it("accepts a row whose start mode and selector match the job's rules", () => {
    expect(checkScoredGates(venue(ON_DEMAND), gate({ cadence: manual }), [], [])).toEqual([]);
    expect(checkScoredGates(venue(AUTOMATIC), gate({ cadence }), [], [])).toEqual([]);
  });

  it("refuses a job whose rules admit no pipeline, though its script still runs the gate", () => {
    expect(checkScoredGates(venue(DEAD), gate({ cadence }), [], []).join("\n")).toContain("has rules that admit no pipeline, so it never runs");
  });

  it("refuses a row whose `when` claims a start the rules do not produce, in both directions", () => {
    expect(checkScoredGates(venue(ON_DEMAND), gate({ cadence }), [], []).join("\n")).toContain("runs only on demand (HARVEY_RUN_JOB=x), but its row says \"every pipeline\"");
    expect(checkScoredGates(venue(AUTOMATIC), gate({ cadence: manual }), [], []).join("\n")).toContain("starts automatically on merge-request and default-branch pipelines");
  });

  it("refuses a row that tells a Maintainer the wrong HARVEY_RUN_JOB selector", () => {
    const wrong = { ...manual, when: "on demand only — HARVEY_RUN_JOB=y" };
    expect(checkScoredGates(venue(ON_DEMAND), gate({ cadence: wrong }), [], []).join("\n")).toContain("is selected by HARVEY_RUN_JOB=x, but its row tells a Maintainer HARVEY_RUN_JOB=y");
  });

  it("holds a staleness alarm to the same start check", () => {
    const alarm = { kind: "none", issue: 1457, alarmedBy: { file: VENUE, job: "x", when: "on demand only — HARVEY_RUN_JOB=x" } } as const;
    expect(checkScoredGates(venue(ON_DEMAND), gate({ cadence: alarm }), [], [])).toEqual([]);
    expect(checkScoredGates(venue(DEAD), gate({ cadence: alarm }), [], []).join("\n")).toContain("its staleness alarm .gitlab-ci.yml job x has rules that admit no pipeline");
  });

  it("derives on-demand from the rules, not from the row", () => {
    expect(startsOnDemand(venue(ON_DEMAND).workflows, cadence)).toBe(true);
    expect(startsOnDemand(venue(AUTOMATIC).workflows, manual)).toBe(false);
    expect(startsOnDemand(venue(DEAD).workflows, manual)).toBe(false);
  });

  // The shipping CLI's own negative control, run as the operator runs it: turning the real
  // calibration job's one admitting rule into `when: never` must turn the real registry red.
  it("the shipping CLI goes red under --seed-dead-venue and green without it", () => {
    const run = (args: string[]) => spawnSync(process.execPath, ["--import", "tsx", "src/cli/validate-scored-gates.ts", ...args], { encoding: "utf8" });
    const green = run([]);
    expect(green.status, green.stdout + green.stderr).toBe(0);
    expect(green.stdout).toContain("ON DEMAND ONLY — 2 of 7 scored gates");
    // GitLab #1592: a job a pipeline schedule also starts is not printed as started only by a person.
    expect(green.stdout).toContain("ON DEMAND, AND ON A PIPELINE SCHEDULE — 3 of 7 scored gates");
    expect(green.stdout).toContain("validate-connected (heavy:connected, HARVEY_SCHEDULE_KIND=connected)");
    expect(green.stdout).toContain("DISCLOSED GAP — 1 of 7 scored gates run on no cadence: validate-semantic (#1457)");
    const red = run(["--seed-dead-venue"]);
    expect(red.status).toBe(1);
    expect(red.stdout).toContain("validate-calibration: .gitlab-ci.yml job heavy:calibration-and-recall has rules that admit no pipeline");
  });
});

// #1510 item 3 — MEASURED 2026-10-22 before the fix: a job whose only rule is schedule-gated read
// as "on demand" whether or not `workflow:rules` admitted its schedule, so a dead nightly venue
// passed as a manual one and #1503's admitted schedule:freshness was mislabelled the same way.
describe("#1510 — a schedule-only job is dead unless the workflow admits its schedule", () => {
  // The real workflow's shape: one admitted schedule kind, every other schedule refused, then
  // merge-request, web and API pipelines admitted.
  const WORKFLOW = `workflow:\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'\n    - if: '$CI_PIPELINE_SOURCE == "schedule"'\n      when: never\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n    - if: '$CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api"'\n`;
  const scheduledOn = (kind: string) => `  rules:\n    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "${kind}"'\n`;
  const venue = (rules: string, workflow = WORKFLOW): GateInputs => inputs({ workflows: { [VENUE]: workflow + pipeline(["pnpm validate:x"], rules) } });
  const daily = { ...cadence, when: "daily pipeline schedule, HARVEY_SCHEDULE_KIND=freshness" } as const;
  const manual = { ...cadence, when: "on demand only — HARVEY_RUN_JOB=x" } as const;

  it("reads a job admitted only by a schedule the workflow refuses as dead, not on demand", () => {
    expect(checkScoredGates(venue(scheduledOn("nightly")), gate({ cadence: manual }), [], []).join("\n")).toContain("has rules that admit no pipeline, so it never runs");
    expect(startsOnDemand(venue(scheduledOn("nightly")).workflows, manual)).toBe(false);
  });

  it("reads a job admitted by an allowed schedule as scheduled: a schedule row passes, an on-demand row fails", () => {
    expect(checkScoredGates(venue(scheduledOn("freshness")), gate({ cadence: daily }), [], [])).toEqual([]);
    expect(checkScoredGates(venue(scheduledOn("freshness")), gate({ cadence: manual }), [], []).join("\n")).toContain("runs only on a pipeline schedule (HARVEY_SCHEDULE_KIND=freshness), but its row says \"on demand only");
    expect(startsOnDemand(venue(scheduledOn("freshness")).workflows, daily)).toBe(false);
  });

  it("refuses a schedule row that names a kind the job does not run on", () => {
    const wrong = { ...daily, when: "daily pipeline schedule, HARVEY_SCHEDULE_KIND=dependencies" };
    expect(checkScoredGates(venue(scheduledOn("freshness")), gate({ cadence: wrong }), [], []).join("\n")).toContain("runs only on a pipeline schedule (HARVEY_SCHEDULE_KIND=freshness)");
  });

  it("evaluates workflow rules first-match: a blanket schedule refusal ahead of the kind rule kills the venue", () => {
    const refusedFirst = `workflow:\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "schedule"'\n      when: never\n    - if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'\n`;
    expect(checkScoredGates(venue(scheduledOn("freshness"), refusedFirst), gate({ cadence: daily }), [], []).join("\n")).toContain("has rules that admit no pipeline");
  });

  it("reports a workflow rule it cannot parse as an unreadable start, never as skipping to an admitting one", () => {
    const unreadable = `workflow:\n  rules:\n    - if: '$CI_COMMIT_TAG =~ /^v/'\n      when: never\n    - if: '$CI_PIPELINE_SOURCE == "schedule" && $HARVEY_SCHEDULE_KIND == "freshness"'\n`;
    expect(checkScoredGates(venue(scheduledOn("freshness"), unreadable), gate({ cadence: daily }), [], []).join("\n")).toContain("start cannot be read: deciding it reaches the rule `if: $CI_COMMIT_TAG =~ /^v/`");
  });

  it("keeps a job with both a selector and a schedule on demand (dependency:renovate's shape)", () => {
    const both = `  rules:\n    - if: '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "x"'\n${scheduledOn("freshness").split("\n").slice(1).join("\n")}`;
    expect(startsOnDemand(venue(both).workflows, manual)).toBe(true);
    expect(checkScoredGates(venue(both), gate({ cadence: manual }), [], [])).toEqual([]);
  });

  // GitLab #1592: the CLI names the schedule beside such a job, from the rules and not from the row.
  it("names the schedule kinds a job's rules admit, and none for a job only a person starts or a schedule the workflow refuses", () => {
    const both = `  rules:\n    - if: '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "x"'\n${scheduledOn("freshness").split("\n").slice(1).join("\n")}`;
    expect(admittedScheduleKinds(venue(both).workflows, manual)).toEqual(["freshness"]);
    expect(admittedScheduleKinds(venue(`  rules:\n    - if: '($CI_PIPELINE_SOURCE == "web" || $CI_PIPELINE_SOURCE == "api") && $HARVEY_RUN_JOB == "x"'\n`).workflows, manual)).toEqual([]);
    expect(admittedScheduleKinds(venue(scheduledOn("nightly")).workflows, manual)).toEqual([]);
    expect(admittedScheduleKinds(venue(both).workflows, { ...manual, job: "ghost" })).toEqual([]);
  });

  it("registers validate-connected on the real heavy:connected job, which its daily schedule kind and its selector both start (GitLab #1592)", () => {
    const connected = SCORED_GATES.find((g) => g.id === "validate-connected")!;
    expect(connected.cadence).toMatchObject({ kind: "workflow", file: ".gitlab-ci.yml", job: "heavy:connected" });
    if (connected.cadence.kind !== "workflow") throw new Error("unreachable");
    expect(admittedScheduleKinds(REAL.workflows, connected.cadence)).toEqual(["connected"]);
    expect(startsOnDemand(REAL.workflows, connected.cadence)).toBe(true);
    expect(checkScoredGates(REAL, [connected], [], []).filter((v) => v.includes("heavy:connected"))).toEqual([]);
    // A row that names a selector the job's rules do not read is refused.
    const wrongSelector = { ...connected, cadence: { ...connected.cadence, when: "daily schedule; on demand with HARVEY_RUN_JOB=calibration-recall" } };
    expect(checkScoredGates(REAL, [wrongSelector], [], []).join("\n")).toContain("but its row tells a Maintainer HARVEY_RUN_JOB=calibration-recall");
  });

  it("reads the real hosted semantic-freshness workflow as on demand, and refuses a row that says it is scheduled (GitLab #2852)", () => {
    const real = { file: ".github/workflows/semantic-freshness.yml", job: "semantic-freshness" };
    expect(startsOnDemand(REAL.workflows, { ...real, when: "on demand only" })).toBe(true);
    // The fake gate has no package.json script; only the alarm's start verdict is under test here.
    expect(checkScoredGates(REAL, [
      { id: "validate-x", script: "validate:x", measures: "x", cadence: { kind: "none", issue: 1, alarmedBy: { ...real, when: "on demand only" } } },
    ], [], []).filter((v) => v.includes("semantic-freshness.yml"))).toEqual([]);
    expect(checkScoredGates(REAL, [
      { id: "validate-x", script: "validate:x", measures: "x", cadence: { kind: "none", issue: 1, alarmedBy: { ...real, when: "daily scheduled workflow" } } },
    ], [], []).join("\n")).toContain("its staleness alarm .github/workflows/semantic-freshness.yml job semantic-freshness runs only on demand");
  });
});

// #1510 items 1, 2 and 4, and two shapes of the same class found on the way. MEASURED 2026-11-07 on
// main 876430c0a: a rule-less job with a job-level `when: manual`, a `when: manual` rule that shadows a
// later automatic one, and a job whose merge-request rule the workflow refuses each passed a row that
// says the job runs on every pipeline. The start was read from regexes over each rule in isolation;
// it is now GitLab's first-match evaluation of workflow:rules then the job's rules, per pipeline.
describe("#1510 — a job's start is GitLab's first-match evaluation, not a per-rule pattern", () => {
  const automaticRow = { ...cadence, when: "every merge-request pipeline" } as const;
  const manualRow = { ...cadence, when: "on demand only — a person presses play" } as const;
  const venue = (keys: string, workflow = ""): GateInputs => inputs({ workflows: { [VENUE]: workflow + pipeline(["pnpm validate:x"], keys) } });
  const verdict = (keys: string, row: ScoredGate["cadence"], workflow = ""): string => checkScoredGates(venue(keys, workflow), gate({ cadence: row }), [], []).join("\n");
  const ON_DEMAND = "runs only on demand";

  it("item 1: reads an `if: MR` + `when: manual` rule as on demand, not automatic", () => {
    const manualOnMr = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      when: manual\n`;
    expect(startsOnDemand(venue(manualOnMr).workflows, cadence)).toBe(true);
    expect(verdict(manualOnMr, automaticRow)).toContain(ON_DEMAND);
    expect(verdict(manualOnMr, manualRow)).toBe("");
  });

  it("item 2: reads a rule-less job with a job-level `when: manual` as on demand, and applies that `when` to rules that set none", () => {
    expect(startsOnDemand(venue("  when: manual\n").workflows, cadence)).toBe(true);
    expect(verdict("  when: manual\n", automaticRow)).toContain(ON_DEMAND);
    const ruleWithoutWhen = `  when: manual\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n`;
    expect(verdict(ruleWithoutWhen, automaticRow)).toContain(ON_DEMAND);
    // The failing direction is not always-on: the same job without the job-level `when` is automatic.
    expect(verdict("", automaticRow)).toBe("");
    expect(verdict("  when: on_success\n", automaticRow)).toBe("");
  });

  it("evaluates job rules first-match: a manual rule ahead of an automatic one for the same pipeline wins", () => {
    const shadowed = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      when: manual\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n`;
    expect(verdict(shadowed, automaticRow)).toContain(ON_DEMAND);
    const reversed = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      when: manual\n`;
    expect(verdict(reversed, automaticRow)).toBe("");
  });

  it("reads a job admitted only by pipelines the workflow refuses as dead, whatever kind of pipeline that is", () => {
    const refusesMr = `workflow:\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n      when: never\n    - if: '$CI_PIPELINE_SOURCE == "web"'\n`;
    const onMr = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'\n`;
    expect(verdict(onMr, automaticRow, refusesMr)).toContain("has rules that admit no pipeline");
    expect(verdict(onMr, automaticRow)).toBe("");
    const onWeb = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "web" && $HARVEY_RUN_JOB == "x"'\n`;
    expect(verdict(onWeb, { ...manualRow, when: "on demand only — HARVEY_RUN_JOB=x" }, refusesMr)).toBe("");
    expect(verdict(onWeb, { ...manualRow, when: "on demand only — HARVEY_RUN_JOB=x" }, refusesMr.replace(`"web"'`, `"api"'`))).toContain("has rules that admit no pipeline");
  });

  it("reads a rule shape it does not know (an unknown key, a non-mapping entry, an unknown `when`) as unreadable", () => {
    for (const keys of [
      "  rules:\n    - if: '$CI_PIPELINE_SOURCE == \"merge_request_event\"'\n      wen: manual\n",
      "  rules:\n    - just-a-string\n",
      "  rules:\n    - when: sometimes\n",
      "  when: never\n",
      "  rules: {}\n",
    ]) expect(verdict(keys, automaticRow), keys).toContain("start cannot be read");
  });

  // MR !183 fix round 1: the first version claimed these shapes under-claimed. The verifier measured
  // each one reporting an automatic start that GitLab never makes. Each now fails closed.
  describe("shapes outside the model fail closed, never as an automatic start (MR !183 fix round 1)", () => {
    const MR = `'$CI_PIPELINE_SOURCE == "merge_request_event"'`;
    const unreadable = "start cannot be read";
    const notAutomatic = /has rules that admit no pipeline|runs only on demand|start cannot be read|not an automatic cadence/;

    it("reads `only:`/`except:` as unreadable", () => {
      expect(verdict("  only: [tags]\n", automaticRow)).toContain(`${unreadable}: deciding it reaches \`only:\`/\`except:\``);
      expect(verdict("  except: [main]\n", automaticRow)).toContain(unreadable);
    });

    it("reads a rules:if that compares a variable the YAML sets (global, job, or a rule's variables) as unreadable", () => {
      const skip = `  rules:\n    - if: '$SKIP == "1"'\n      when: never\n    - if: ${MR}\n`;
      expect(verdict(skip, automaticRow, `variables:\n  SKIP: "1"\n`)).toContain("which compares `$SKIP`, a variable the YAML sets");
      expect(verdict(`  variables:\n    SKIP: "1"\n${skip}`, automaticRow)).toContain("which compares `$SKIP`, a variable the YAML sets");
      const ruleSets = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "push"'\n      variables: {SKIP: "1"}\n${skip.split("\n").slice(1).join("\n")}`;
      expect(verdict(ruleSets, automaticRow)).toContain("which compares `$SKIP`");
      // Control: the same comparison of a variable only a pipeline sets is readable.
      expect(verdict(skip, automaticRow)).toBe("");
    });

    it("claims no automatic start from a matched `exists:` or `changes:` rule, and says why rather than calling the job dead", () => {
      const pathFilteredText = "depends on changed or existing files, and it is not an automatic cadence";
      for (const filter of ["exists", "changes"]) {
        const v = verdict(`  rules:\n    - if: ${MR}\n      ${filter}: [does/not/exist]\n`, automaticRow);
        expect(v, filter).toMatch(notAutomatic);
        expect(v, filter).toContain(pathFilteredText);
        expect(v, filter).not.toContain("admit no pipeline");
      }
      // A `changes:` filter is true in a web pipeline (no push event), so that start still counts.
      const webChanges = `  rules:\n    - if: '$CI_PIPELINE_SOURCE == "web" && $HARVEY_RUN_JOB == "x"'\n      changes: [src/**]\n`;
      expect(verdict(webChanges, { ...manualRow, when: "on demand only — HARVEY_RUN_JOB=x" })).toBe("");
    });

    it("reads a job that waits on a manual job as on demand: through `needs:`, or behind a blocking manual job in an earlier stage", () => {
      const viaNeeds = (keys: string) => `stages: [build, test]\ny:\n  stage: build\n${keys}  script: [echo]\n`;
      expect(verdict("  needs: [y]\n", automaticRow, viaNeeds("  when: manual\n"))).toContain("runs only on demand");
      expect(verdict("  needs: [y]\n", automaticRow, viaNeeds(""))).toBe("");
      // No `needs:`: a blocking manual job (a manual rule) in an earlier stage holds the job; a
      // non-blocking one (job-level manual, allow_failure true by default) does not.
      const ruled = viaNeeds(`  rules:\n    - when: manual\n`);
      expect(verdict("", automaticRow, ruled)).toContain("runs only on demand");
      expect(verdict("", automaticRow, viaNeeds("  when: manual\n"))).toBe("");
      expect(verdict("", automaticRow, viaNeeds("  when: manual\n  allow_failure: false\n"))).toContain("runs only on demand");
      // A needed job that never runs gives no start; an optional one does not hold the job.
      expect(verdict("  needs: [y]\n", automaticRow, viaNeeds("  rules:\n    - when: never\n"))).toContain("has rules that admit no pipeline");
      expect(verdict("  needs: [{job: y, optional: true}]\n", automaticRow, viaNeeds("  rules:\n    - when: never\n"))).toBe("");
    });

    // Fix round 2 (MR !183 re-verifier probes Z23, Z23b, Z1, Z4), each measured passing an
    // automatic row at d3100b72.
    it("Z23: applies a matched rule's `needs:`, which replaces the job's", () => {
      const manualY = "y:\n  when: manual\n  allow_failure: false\n  script: [echo]\n";
      expect(verdict(`  rules:\n    - if: ${MR}\n      needs: [y]\n`, automaticRow, manualY)).toContain("runs only on demand");
      expect(verdict(`  needs: []\n  rules:\n    - if: ${MR}\n      needs: [y]\n`, automaticRow, manualY)).toContain("runs only on demand");
      // Replacement, not addition: a rule's `needs: []` frees a job whose own `needs:` names the manual job.
      expect(verdict(`  needs: [y]\n  rules:\n    - if: ${MR}\n      needs: []\n`, automaticRow, manualY)).toBe("");
    });

    // Fix round 3 (MR !183 reviewer probes F11, F12, N1, N2).
    it("F11/F12: a job that needs a path-filtered job, optionally or not, claims no automatic start", () => {
      const filteredManualY = `y:\n  rules:\n    - if: ${MR}\n      changes: [src/**]\n      when: manual\n  script: [echo]\n`;
      const filteredY = `y:\n  rules:\n    - if: ${MR}\n      changes: [src/**]\n  script: [echo]\n`;
      expect(verdict(`  needs: [{job: y, optional: true}]\n  rules:\n    - if: ${MR}\n`, automaticRow, filteredManualY)).toMatch(notAutomatic);
      expect(verdict(`  rules:\n    - if: ${MR}\n      needs: [y]\n`, automaticRow, filteredY)).toMatch(notAutomatic);
      // Control: the same needs on an unfiltered automatic job leaves the start automatic.
      expect(verdict(`  rules:\n    - if: ${MR}\n      needs: [y]\n`, automaticRow, filteredY.replace("      changes: [src/**]\n", ""))).toBe("");
    });

    it("N1/N2: two unset variables compare equal, as GitLab evaluates nil == nil", () => {
      // N1: in an MR pipeline neither is set, so the never-rule matches and the job never starts there.
      expect(verdict(`  rules:\n    - if: '$CI_COMMIT_BRANCH == $CI_COMMIT_TAG'\n      when: never\n    - if: ${MR}\n`, automaticRow)).toContain("has rules that admit no pipeline");
      // N2: both unset in an MR pipeline, so the job runs there automatically.
      expect(verdict(`  rules:\n    - if: '$CI_COMMIT_TAG == $CI_EXTERNAL_PULL_REQUEST_IID'\n`, automaticRow)).toBe("");
      // A set variable still differs from an unset one.
      expect(verdict(`  rules:\n    - if: '$CI_PIPELINE_SOURCE == $CI_COMMIT_TAG'\n`, automaticRow)).toContain("has rules that admit no pipeline");
    });

    it("Z1: reads a rules:if comparing a `parallel:matrix` variable as unreadable", () => {
      const matrix = `  parallel:\n    matrix:\n      - A: ["1"]\n  rules:\n    - if: '$A == "1"'\n      when: never\n    - if: ${MR}\n`;
      expect(verdict(matrix, automaticRow)).toContain("which compares `$A`, a variable the YAML sets");
    });

    it("Z4: reads `${VAR}` in a rules:if as unreadable, as GitLab's lexer does not accept it", () => {
      const braced = `  rules:\n    - if: '\${SKIP} == "1"'\n      when: never\n    - if: ${MR}\n`;
      expect(verdict(braced, automaticRow)).toContain("start cannot be read: deciding it reaches the rule `if: ${SKIP} == \"1\"`");
    });
  });

  // GitLab #1916: scored-gates.ts is a control-plane file of the coverage ratchet, and the 2026-11-11
  // weekly run found these fail-closed paths unexecuted. Each one is a shape the docstring on jobStart
  // says reads as unreadable or as no automatic start; an untested refusal is a claim, not a guard.
  describe("every refusal the start reader names is reachable and says what it refused (GitLab #1916)", () => {
    const MR = `'$CI_PIPELINE_SOURCE == "merge_request_event"'`;
    const STAGES = "stages: [build, test]\n";
    const onDemandX = { ...manualRow, when: "on demand only — HARVEY_RUN_JOB=x" };

    it.each([
      ["a job stage `stages:` does not list", "  stage: nowhere\n", STAGES, "job x's stage `nowhere`, which `stages:` does not list"],
      ["`needs:` that is not a list", "  needs: y\n", `${STAGES}y:\n  stage: build\n  script: [echo]\n`, "`needs:` on job x that is not a list"],
      ["a `needs:` entry with a key the reader does not resolve", "  needs: [{job: y, project: other/repo}]\n", `${STAGES}y:\n  stage: build\n  script: [echo]\n`, "a `needs:` entry on job x this reader does not resolve"],
      ["a `needs:` cycle", "  needs: [y]\n", "y:\n  needs: [x]\n  script: [echo]\n", "a `needs:` cycle through job x"],
      ["a `needs:` on a job that is not defined", "  needs: [ghost]\n", "", "job ghost, which is not defined or extends a job that is not"],
      ["an earlier-stage job the reader cannot read", "", `${STAGES}y:\n  stage: build\n  only: [main]\n  script: [echo]\n`, "`only:`/`except:` on job y"],
      ["an earlier-stage manual job whose rules break before the manual one", "", `${STAGES}y:\n  stage: build\n  rules:\n    - if: '\${A} == "1"'\n    - when: manual\n  script: [echo]\n`, "the rule `if: ${A} == \"1\"`"],
      ["`workflow:rules` that is not a list", "", "workflow:\n  rules: {}\n", "`workflow:rules` that is not a list"],
      ["a workflow rule that compares a variable the YAML sets", "", `variables:\n  SKIP: "1"\nworkflow:\n  rules:\n    - if: '$SKIP == "1"'\n      when: never\n    - when: always\n`, "which compares `$SKIP`, a variable the YAML sets"],
      ["an `if:` that is not a string", "  rules:\n    - if: 1\n", "", "the rule `if: 1`"],
      ["an empty `if:`", "  rules:\n    - if: ''\n", "", "the rule `if: `"],
      ["an unclosed parenthesis", `  rules:\n    - if: '($CI_PIPELINE_SOURCE == "push"'\n`, "", "the rule `if: ($CI_PIPELINE_SOURCE == \"push\"`"],
      ["more variable combinations than the reader enumerates", `  rules:\n${Array.from({ length: 13 }, (_unused, i) => `    - if: '$V${i} == "a"'\n      when: never\n`).join("")}    - if: ${MR}\n`, "", "more than 4096 combinations of the variables its rules compare"],
    ])("%s reads as unreadable", (_shape, keys, workflow, refused) => {
      const text = verdict(keys, automaticRow, workflow);
      expect(text).toContain("start cannot be read");
      expect(text).toContain(refused);
    });

    it("holds a job behind a blocking manual job in `.pre`, and never behind one in `.post`", () => {
      const manualIn = (stage: string) => `${STAGES}y:\n  stage: ${stage}\n  rules:\n    - when: manual\n  script: [echo]\n`;
      expect(verdict("", automaticRow, manualIn(".pre"))).toContain(ON_DEMAND);
      expect(verdict("", automaticRow, manualIn(".post"))).toBe("");
    });

    it("claims no automatic start when the workflow rule that creates the pipeline is path-filtered", () => {
      const filtered = `workflow:\n  rules:\n    - if: ${MR}\n      changes: [src/**]\n`;
      expect(verdict("", automaticRow, filtered)).toContain("starts only when a `changes:`/`exists:` filter matches");
      expect(verdict("", automaticRow, filtered.replace("      changes: [src/**]\n", ""))).toBe("");
    });

    it("merges an `extends` parent's mappings key by key, so a variable the parent sets is still the YAML's", () => {
      const parent = `.base:\n  variables: {A: "1"}\n`;
      const keys = `  extends: .base\n  variables: {B: "2"}\n  rules:\n    - if: '$A == "1"'\n      when: never\n    - if: ${MR}\n`;
      expect(verdict(keys, automaticRow, parent)).toContain("which compares `$A`, a variable the YAML sets");
      expect(verdict(keys.replace("$A", "$C"), automaticRow, parent)).toBe("");
    });

    it("refuses an `extends` entry that names no job, as GitLab rejects the pipeline", () => {
      expect(verdict("  extends: [1]\n", automaticRow)).toContain("extends a job that is not defined or extends itself");
    });

    it("reads a selector written literal-first, and names a missing selector rather than inventing one", () => {
      const literalFirst = `  rules:\n    - if: '"x" == $HARVEY_RUN_JOB && $CI_PIPELINE_SOURCE == "web"'\n`;
      expect(verdict(literalFirst, onDemandX)).toBe("");
      expect(verdict(literalFirst, { ...manualRow, when: "on demand only — HARVEY_RUN_JOB=y" })).toContain("is selected by HARVEY_RUN_JOB=x, but its row tells a Maintainer HARVEY_RUN_JOB=y");
      expect(verdict(`  rules:\n    - if: '$CI_PIPELINE_SOURCE == "web"'\n`, onDemandX)).toContain("is selected by HARVEY_RUN_JOB=(none), but its row tells a Maintainer HARVEY_RUN_JOB=x");
    });

    it("names a schedule of any kind when the rule does not compare HARVEY_SCHEDULE_KIND", () => {
      expect(verdict(`  rules:\n    - if: '$CI_PIPELINE_SOURCE == "schedule"'\n`, onDemandX)).toContain("runs only on a pipeline schedule (any kind)");
    });

    it("leaves a missing venue or job to the executed-lines check instead of reporting a start for it", () => {
      const venues = venue("").workflows;
      expect(jobStartProblem(venues, { ...cadence, file: "absent.gitlab-ci.yml" })).toBeUndefined();
      expect(jobStartProblem(venues, { ...cadence, job: "ghost" })).toBeUndefined();
      expect(startsOnDemand(venues, { ...cadence, job: "ghost" })).toBe(false);
      // Control: the same venue and job, read, does report a start that disagrees with the row.
      expect(jobStartProblem(venues, { ...cadence, when: "on demand only" })).toContain("job x starts automatically");
    });
  });

  it("item 4: --seed-dead-venue's seed applies to the parsed job, so a reworded rule cannot make it a no-op", () => {
    const reworded = pipeline(["pnpm validate:x"], `  rules:\n    - if: '$HARVEY_RUN_JOB == "x" && ($CI_PIPELINE_SOURCE == "api" || $CI_PIPELINE_SOURCE == "web")'\n`);
    const seeded = seedDeadVenue(reworded, "x");
    expect(seeded).toBeDefined();
    const row = { ...cadence, when: "on demand only — HARVEY_RUN_JOB=x" };
    expect(checkScoredGates(inputs({ workflows: { [VENUE]: reworded } }), gate({ cadence: row }), [], [])).toEqual([]);
    expect(checkScoredGates(inputs({ workflows: { [VENUE]: seeded! } }), gate({ cadence: row }), [], []).join("\n")).toContain("has rules that admit no pipeline");
    // A seed that does not land says so instead of passing silently.
    expect(seedDeadVenue(reworded, "heavy:gone")).toBeUndefined();
    expect(seedDeadVenue("x: [unclosed", "x")).toBeUndefined();
  });
});

describe("the verify cadence survives a wrapper, and still catches a removed step (#1429)", () => {
  const SCRIPTS = {
    verify: "verify-guard pnpm verify:steps",
    "verify:steps": "pnpm typecheck && pnpm validate:precision && pnpm validate:doctrine",
    typecheck: "tsc --noEmit",
    "validate:precision": "tools/harvey-tsx src/cli/validate-precision.ts",
    "validate:doctrine": "tools/harvey-tsx src/cli/doctrine.ts check",
  };

  it("sees through a wrapper to the steps it ultimately runs", () => {
    const parts = verifyChain(SCRIPTS).parts;
    expect(parts.some((p) => p.endsWith("validate:precision"))).toBe(true);
    expect(parts.some((p) => p.endsWith("validate:doctrine"))).toBe(true);
  });

  // The failing direction. If wrapping had simply been declared benign, removing a step would
  // also be benign — which is the whole defect #1288 exists to catch.
  it("still reports a step that was actually removed", () => {
    const stripped = { ...SCRIPTS, "verify:steps": "pnpm typecheck && pnpm validate:doctrine" };
    const parts = verifyChain(stripped).parts;
    expect(parts.some((p) => p.endsWith("validate:precision"))).toBe(false);
  });

  // GitLab #1598: the steps are handed to one runner, each after its own `--`, instead of chained with `&&`.
  const RUNNER = { ...SCRIPTS, "verify:steps": "node tools/local-yield.mjs --notice verify:steps && node tools/verify-steps.mjs -- pnpm typecheck -- pnpm validate:precision -- pnpm validate:doctrine" };

  it("reads each step a runner is handed after `--` as a part, wherever it stands in the list", () => {
    const parts = verifyChain(RUNNER).parts;
    expect(parts).toEqual(expect.arrayContaining(["node tools/verify-steps.mjs", "pnpm typecheck", "pnpm validate:precision", "pnpm validate:doctrine", "tsc --noEmit", "tools/harvey-tsx src/cli/validate-precision.ts", "tools/harvey-tsx src/cli/doctrine.ts check"]));
    expect(parts.some((p) => p.endsWith("validate:precision"))).toBe(true);
  });

  it("still reports a step removed from the runner's list, first, middle or last", () => {
    for (const step of ["typecheck", "validate:precision", "validate:doctrine"]) {
      const parts = verifyChain({ ...RUNNER, "verify:steps": RUNNER["verify:steps"].replace(` -- pnpm ${step}`, "") }).parts;
      expect(parts.some((p) => p.endsWith(step)), step).toBe(false);
    }
  });

  it("keeps both the written form and the expansion, so either can be matched", () => {
    const parts = verifyChain(SCRIPTS).parts;
    expect(parts).toContain("pnpm validate:precision");
    expect(parts).toContain("tools/harvey-tsx src/cli/validate-precision.ts");
  });

  // A script chain that refers back to itself must terminate: this gate watches the other gates,
  // so hanging here would take the watchdog down silently.
  it("terminates on a self-referential chain instead of hanging", () => {
    expect(verifyChain({ verify: "pnpm verify" }).parts).toEqual(["pnpm verify"]);
    expect(verifyChain({ verify: "pnpm a", a: "pnpm b", b: "pnpm a" }).parts.length).toBeLessThan(10);
  });

  it("reports an absent entry script as an empty chain rather than throwing", () => {
    expect(verifyChain({}).parts).toEqual([]);
  });
});

// GitLab #2725: a row may name a hosted GitHub workflow job as its cadence venue for the day a job moves
// hosts. No row does today (the real-repo test above holds every existing row as it was); these fixtures
// hold the capability: the job's `run:` steps are the commands, and `on:` and `if:` decide the start.
describe("a hosted GitHub workflow job as a cadence venue (GitLab #2725)", () => {
  const HOSTED = ".github/workflows/ci.yml";
  const hostedRow = { kind: "workflow", file: HOSTED, job: "score", when: "every push and pull request" } as const;
  const workflow = (over: { on?: string; jobKeys?: string; run?: string } = {}): string =>
    `name: ci\non:\n${over.on ?? "  push:\n  pull_request:\n"}jobs:\n  score:\n${over.jobKeys ?? ""}    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n${(over.run ?? "$AS_NODE bash -euo pipefail <<'S'\npnpm exec tsx src/cli/validate-x.ts\nS").split("\n").map((l) => `          ${l}`).join("\n")}\n`;
  const check = (text: string, row: ScoredGate["cadence"] = hostedRow): string[] =>
    checkScoredGates(inputs({ workflows: { [HOSTED]: text } }), gate({ cadence: row }), [], []);

  it("accepts a hosted job whose run step invokes the gate and that starts on push", () => {
    expect(check(workflow())).toEqual([]);
    expect(check(workflow({ run: "pnpm exec tsx src/cli/validate-x.ts" }))).toEqual([]);
  });

  it("fails when the hosted job no longer invokes the gate, however the job is written", () => {
    expect(check(workflow({ run: "echo pnpm exec tsx src/cli/validate-x.ts" })).join("\n")).toContain("no supported top-level shell command");
    expect(check(workflow({ run: "$AS_NODE bash -euo pipefail <<'S'\necho hi\nS" })).join("\n")).toContain("no supported top-level shell command");
  });

  it("fails on a missing workflow, a missing job and a workflow that does not parse", () => {
    expect(checkScoredGates(inputs({ workflows: {} }), gate({ cadence: hostedRow }), [], []).join("\n")).toContain(`${HOSTED}, which does not exist`);
    expect(check(workflow(), { ...hostedRow, job: "gone" }).join("\n")).toContain("job gone, which that file does not define");
    expect(check("jobs: [unclosed").join("\n")).toContain("does not parse as YAML");
  });

  it("reads how the job starts: on demand is no automatic cadence, a schedule needs its row to say so, a job `if:` is refused", () => {
    const dispatchOnly = workflow({ on: "  workflow_dispatch:\n" });
    expect(check(dispatchOnly).join("\n")).toContain("runs only on demand");
    expect(check(dispatchOnly, { ...hostedRow, when: "on demand only" })).toEqual([]);
    expect(startsOnDemand({ [HOSTED]: dispatchOnly }, hostedRow)).toBe(true);
    expect(startsOnDemand({ [HOSTED]: workflow() }, hostedRow)).toBe(false);
    const scheduled = workflow({ on: "  schedule:\n    - cron: '0 3 * * *'\n" });
    expect(check(scheduled).join("\n")).toContain("runs only on a pipeline schedule");
    expect(check(scheduled, { ...hostedRow, when: "nightly schedule" })).toEqual([]);
    expect(check(workflow({ jobKeys: "    if: github.ref == 'refs/heads/main'\n" })).join("\n")).toContain("start cannot be read");
    expect(check(workflow({ on: "  push:\n    paths:\n      - src/**\n" })).join("\n")).toContain("starts only when a `changes:`/`exists:` filter matches");
    // A row that says "on demand" over a job that starts on every push is wrong the other way.
    expect(check(workflow(), { ...hostedRow, when: "on demand only" }).join("\n")).toContain("starts automatically");
  });

  it("loads the real hosted workflow into the venues, and a real job of it reads as automatic and invoking", () => {
    expect(Object.keys(REAL.workflows)).toContain(HOSTED);
    expect(jobExecutedLines(REAL.workflows, HOSTED, "policy")).toEqual(expect.arrayContaining([expect.stringContaining("validate-disclosure-venue.ts")]));
    expect(jobStartProblem(REAL.workflows, { file: HOSTED, job: "policy", when: "every push and pull request" })).toBeUndefined();
    expect(jobStartProblem(REAL.workflows, { file: HOSTED, job: "push-gates", when: "pull requests" })).toContain("start cannot be read");
  });
});

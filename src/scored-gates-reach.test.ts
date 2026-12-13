// GitLab #2866: src/scored-gates.ts is a control-plane file of the coverage ratchet, and the linux-x64 re-baseline
// (GitHub PR 79) showed code in it that no light-suite test reached. The gate-registry reader decides whether a job
// that is meant to run a scored gate starts at all, and the shell reader decides whether a line runs it. A branch
// neither reaches is a refusal or an acceptance nobody has checked, and either one is a false green in the gate that
// exists to catch gates that stopped running. Each row below names the wrong answer it would give if the branch
// were removed.
import { describe, expect, it } from "vitest";
import { jobStart, lineRunsPath, seedDeadVenue } from "./scored-gates.js";

const HOSTED = ".github/workflows/ci.yml";
const workflowOn = (on: string): Record<string, string> => ({ [HOSTED]: `${on}jobs:\n  score:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n` });

describe("a hosted GitHub workflow job's start (GitLab #2866)", () => {
  it("reports a venue or job that is missing as a problem string, never as a start", () => {
    expect(jobStart({}, HOSTED, "score")).toBe("absent");
    expect(jobStart(workflowOn("on: push\n"), HOSTED, "ghost")).toBe("no-job");
  });

  it("reads `on:` written as one event, as a list, and as a mapping", () => {
    expect(jobStart(workflowOn("on: push\n"), HOSTED, "score")).toMatchObject({ automatic: true, startsWithoutSchedule: true, admitted: true });
    expect(jobStart(workflowOn("on: workflow_dispatch\n"), HOSTED, "score")).toMatchObject({ automatic: false, startsWithoutSchedule: true, admitted: true });
    expect(jobStart(workflowOn("on: [pull_request, workflow_dispatch]\n"), HOSTED, "score")).toMatchObject({ automatic: true, startsWithoutSchedule: true });
    expect(jobStart(workflowOn("on:\n  pull_request_target:\n"), HOSTED, "score")).toMatchObject({ automatic: true });
  });

  it("ignores a list entry that is not an event name instead of reading it as one", () => {
    expect(jobStart(workflowOn("on: [7, {push: {}}, schedule]\n"), HOSTED, "score")).toMatchObject({ automatic: false, startsWithoutSchedule: false, schedules: [""], admitted: true });
  });

  it("claims no start when `on:` is absent or is not a string, list or mapping", () => {
    const none = { automatic: false, startsWithoutSchedule: false, schedules: [], admitted: false };
    expect(jobStart(workflowOn(""), HOSTED, "score")).toMatchObject(none);
    expect(jobStart(workflowOn("on: 5\n"), HOSTED, "score")).toMatchObject(none);
  });
});

describe("a job in an earlier stage the reader cannot place (GitLab #2866)", () => {
  const CI = ".gitlab-ci.yml";
  const venues = (other: string): Record<string, string> => ({ [CI]: `stages: [build, test]\nx:\n  stage: test\n  script: [echo]\n${other}` });

  it("does not let a blocking manual job in a stage `stages:` does not list hold a job back", () => {
    const manualElsewhere = "y:\n  stage: nowhere\n  rules:\n    - when: manual\n  script: [echo]\n";
    expect(jobStart(venues(manualElsewhere), CI, "x")).toMatchObject({ automatic: true });
  });

  it("does hold it back when the same manual job is in a listed earlier stage", () => {
    const manualEarlier = "y:\n  stage: build\n  rules:\n    - when: manual\n  script: [echo]\n";
    expect(jobStart(venues(manualEarlier), CI, "x")).toMatchObject({ automatic: false, startsWithoutSchedule: true });
  });
});

describe("--seed-dead-venue on a job it cannot rewrite (GitLab #2866)", () => {
  it("says the seed did not apply when the job is an alias, rather than throwing or passing silently", () => {
    const aliased = "base: &base\n  script: [echo]\nx: *base\n";
    expect(seedDeadVenue(aliased, "x")).toBeUndefined();
  });

  it("rewrites the same job when it is a plain mapping, so the refusal above is the alias and nothing else", () => {
    expect(seedDeadVenue("x:\n  script: [echo]\n", "x")).toContain("when: never");
  });
});

describe("the shell reader's comments, continuations and quotes (GitLab #2866)", () => {
  const RUN = "src/cli/x.ts";

  it("reads `#` at the start of a word as a comment to the end of the line, so a `;` inside it starts no command", () => {
    expect(lineRunsPath(`echo ok # ; ${RUN}`, RUN)).toBe(false);
    expect(lineRunsPath(`${RUN} # note`, RUN)).toBe(true);
    expect(lineRunsPath(`echo ok # note\n${RUN}`, RUN)).toBe(true);
  });

  it("does not read `#` inside a word as a comment", () => {
    expect(lineRunsPath(`echo a#b; ${RUN}`, RUN)).toBe(true);
  });

  it("joins a backslash-newline inside double quotes and outside quotes, as Bash does", () => {
    expect(lineRunsPath(`"src/cli/\\\nx.ts"`, RUN)).toBe(true);
    expect(lineRunsPath(`src/cli/\\\nx.ts`, RUN)).toBe(true);
    expect(lineRunsPath(`src/cli/x.ts\\\n --flag`, RUN)).toBe(true);
  });

  it("keeps a trailing backslash with nothing after it from hiding the command", () => {
    expect(lineRunsPath(`${RUN} \\`, RUN)).toBe(true);
  });

  it("refuses a line whose quote never closes, because Bash would wait for more input rather than run it", () => {
    expect(lineRunsPath(`${RUN} 'unterminated`, RUN)).toBe(false);
    expect(lineRunsPath(`${RUN} "unterminated`, RUN)).toBe(false);
    expect(lineRunsPath(`${RUN} 'closed'`, RUN)).toBe(true);
  });
});

import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import type { FixPlan } from "./plan.js";
import { fixBranch, fixCommitMessage, prTitle, renderPrBody, type FixResult } from "./result.js";
import type { VerificationEvidence } from "./verify.js";

const finding: Finding = {
  id: "F-pay-01",
  title: "Zero-row update returns error: null",
  severity: "High",
  confidence: "Confirmed",
  category: "Data integrity",
  taxonomy: "D-091 #7",
  location: "apps/main/src/actions/payout.ts",
  status: "Open",
  evidence: "update() without .select() can affect zero rows yet return error: null",
  impact: "Silent no-op on payout status transitions",
  fix: "Chain .select('id') and assert the affected-row count",
  value: 5,
  ease: 5,
  safety: 5,
};

const plan: FixPlan = {
  findingId: "F-pay-01",
  severity: "High",
  category: "Data integrity",
  mode: "auto",
  detectorId: "check:zero-row-update",
  approach: "Chain .select('id') and throw when zero rows are affected.",
  blastRadius: {
    files: ["apps/main/src/actions/payout.ts"],
    createdFiles: ["apps/main/src/actions/payout.test.ts"],
    symbols: ["setPayoutStatus"],
    callers: [],
    behaviorPreserving: false,
    estimatedChangedLines: 24,
  },
  verifyCommands: ["pnpm run verify"],
  testPlan: "add payout.test.ts covering the zero-row case",
  tier: "standard",
  risks: [],
};

const evidence: VerificationEvidence = {
  findingId: "F-pay-01",
  worktreeCommit: "deadbeef",
  baselineCommit: "cafe1234",
  detectorBefore: { detectorId: "check:zero-row-update", fired: true, output: "1 hit" },
  detectorAfter: { detectorId: "check:zero-row-update", fired: false, output: "0 hits" },
  clientChecks: [
    { command: "pnpm run verify", cwd: ".", exitCode: 0, durationMs: 42000, outputTail: "ok" },
    { command: "pnpm run e2e", cwd: ".", exitCode: 0, durationMs: 0, outputTail: "", skipped: "needs-ci" },
    { command: "pnpm run flaky", cwd: ".", exitCode: 1, durationMs: 5, outputTail: "", skipped: "pre-existing-failure-on-baseline" },
  ],
  newTestAdded: "apps/main/src/actions/payout.test.ts",
  green: true,
  attempts: 1,
};

function result(overrides: Partial<FixResult> = {}): FixResult {
  return {
    findingId: "F-pay-01",
    outcome: "pr-opened",
    plan,
    branch: fixBranch("F-pay-01"),
    evidence,
    tiersUsed: ["cheap", "standard"],
    railEvents: [],
    ...overrides,
  };
}

// GitLab #2510: what became of the processes a check left running is said in the row of that check, skipped or not.
it("says beside a client check what became of the processes it left running", () => {
  const clientChecks = evidence.clientChecks.map((check, at) => (at === 2 ? check : { ...check, leftovers: [{ run: `LEFT-${at}`, end: { state: "ended" as const, processes: 1 } }] }));
  const body = renderPrBody(result({ evidence: { ...evidence, clientChecks } }), finding, "op");
  expect(body).toContain("| `pnpm run verify` | exit 0, 42s. Harvey ended 1 process LEFT-0 left running. A process that moved to a process group of its own is not found or ended |");
  expect(body).toContain("| `pnpm run e2e` | skipped — needs-ci. Harvey ended 1 process LEFT-1 left running. A process that moved to a process group of its own is not found or ended |");
  expect(body).toContain("| `pnpm run flaky` | skipped — pre-existing-failure-on-baseline |");
});

describe("branch and title conventions", () => {
  it("names branches harvey/fix/<id> and titles PRs [<id>] <summary>", () => {
    expect(fixBranch("F-pay-01")).toBe("harvey/fix/F-pay-01");
    expect(prTitle(finding, "Assert affected-row count on payout transition")).toBe(
      "[F-pay-01] Assert affected-row count on payout transition",
    );
  });
});

describe("renderPrBody", () => {
  it("cites the finding, shows before/after detector state, and lists every client check", () => {
    const body = renderPrBody(result(), finding, "jane");
    expect(body).toContain("Fixes finding F-pay-01");
    expect(body).toContain("Severity: High");
    expect(body).toContain(plan.approach);
    expect(body).toContain("Detector `check:zero-row-update` before | FIRED");
    expect(body).toContain("after | clean");
    expect(body).toContain("`pnpm run verify` | exit 0, 42s");
    expect(body).toContain("skipped — needs-ci");
    expect(body).toContain("reviewed by jane");
  });

  it("lists pre-existing baseline failures separately so they aren't attributed to the fix", () => {
    expect(renderPrBody(result(), finding, "jane")).toContain("Pre-existing failures on baseline (not caused here): `pnpm run flaky`");
  });

  it("flags a detector that still fires rather than silently claiming clean", () => {
    const bad = result({
      evidence: { ...evidence, detectorAfter: { detectorId: "check:zero-row-update", fired: true, output: "1 hit" } },
    });
    expect(renderPrBody(bad, finding, "jane")).toContain("STILL FIRING");
  });

  it("always includes the mandatory, true rollback paragraph", () => {
    expect(renderPrBody(result(), finding, "jane")).toContain("Close this PR / revert this single commit");
  });
});

// GitLab #3846: these three leave for the client's repository host. Every value here is made up.
describe("finding text sent to the repository host", () => {
  const PASSWORD = "made-up-fake-password";
  const HELD = "madeupheldvalue-zzqq-not-real";
  const quoting = (label: string): string => `${label}\r\nDATABASE_URL=postgres://app:${PASSWORD}@db.example.test/app\x1b[2K\u2028${HELD}`;
  const leaky: Finding = { ...finding, id: quoting("F-1"), title: quoting("Title"), category: quoting("Category"), evidence: quoting("Evidence"), impact: quoting("Impact") };

  afterEach(() => vi.unstubAllEnvs());

  const withheld = (text: string): void => {
    expect(text).toContain("[REDACTED]");
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain(HELD);
    expect(text).not.toContain("\x1b");
  };

  it("redacts the title and the commit subject and keeps each on one line", () => {
    vi.stubEnv("MADE_UP_SERVICE_TOKEN", HELD);
    const title = prTitle(leaky, leaky.title);
    const message = fixCommitMessage(leaky.id);
    for (const line of [title, message.replace(/\n$/, "")]) {
      withheld(line);
      expect(line).not.toMatch(/[\r\n\u2028]/);
    }
  });

  // GitLab #2510: the sentence on what a check left running is the only text of these rows that holds the made-up values.
  it("redacts what is said about the processes a check left running, and keeps it on its row", () => {
    vi.stubEnv("MADE_UP_SERVICE_TOKEN", HELD);
    const left = { ...evidence.clientChecks[0]!, leftovers: [{ run: "the run", end: { state: "not-stopped" as const, reason: quoting("LEFT") } }] };
    const body = renderPrBody(result({ evidence: { ...evidence, clientChecks: [left, { ...left, skipped: "needs-ci" }] } }), finding, "jane");
    withheld(body);
    const rows = body.split("\n").filter((line) => line.includes("LEFT"));
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row).toMatch(/^\| `pnpm run verify` \| (?:exit 0, 42s|skipped — needs-ci)\. processes the run left may still be running \(LEFT.*\[REDACTED\].* \|$/);
  });

  it("redacts every client field of the draft PR body", () => {
    vi.stubEnv("MADE_UP_SERVICE_TOKEN", HELD);
    const secretCheck = { ...evidence.clientChecks[0]!, command: quoting("run") };
    const body = renderPrBody(
      result({
        plan: { ...plan, approach: quoting("Approach"), blastRadius: { ...plan.blastRadius, files: [quoting("src/a.ts")], createdFiles: [] } },
        evidence: {
          ...evidence,
          detectorBefore: { ...evidence.detectorBefore, detectorId: quoting("before") },
          detectorAfter: { ...evidence.detectorAfter, detectorId: quoting("after") },
          clientChecks: [secretCheck, { ...secretCheck, skipped: "pre-existing-failure-on-baseline" }],
          newTestAdded: quoting("src/a.test.ts"),
        },
      }),
      leaky,
      "jane",
    );
    withheld(body);
    expect(body.split("\n")[0]).toContain("## Fixes finding F-1");
    expect(body.split("\n")[0]).toContain("— Title");
  });
});

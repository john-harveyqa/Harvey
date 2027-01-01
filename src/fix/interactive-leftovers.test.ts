// GitLab #2510 (511-R1-1): the reason a fix is not green when Harvey could not end what its checks left running. The
// execution is replaced by one that hands back made-up evidence, so nothing is started and nothing is signalled.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { ingestFixDiff } from "./interactive.js";
import type { CommandRun } from "./verify.js";

const held = vi.hoisted(() => ({ clientChecks: [] as unknown[] }));
vi.mock("./execute.js", () => ({
  executeFixDiff: async () => {
    const detector = { detectorId: "d", fired: false, output: "" };
    return {
      findingId: "F-1", outcome: "diff-verified", baselineCommit: "b", files: [], createdFiles: [], changedLines: 1, railViolations: [], detectorAfter: detector,
      evidence: { findingId: "F-1", worktreeCommit: "w", baselineCommit: "b", detectorBefore: { ...detector, fired: true }, detectorAfter: detector, clientChecks: held.clientChecks, green: false, attempts: 1 },
    };
  },
}));

it("names the check and what may still be running, instead of saying that no check was found", async () => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-interactive-left-"));
  try {
    const check: CommandRun = { command: "npm run test", cwd: dir, exitCode: 0, durationMs: 1, outputTail: "" };
    const ingest = () => ingestFixDiff({ finding: { id: "F-1", taxonomy: "t", evidence: "e", location: "src/a.ts:1" } as unknown as Finding, diff: "", targetDir: dir, baselineCommit: "b", allowlist: [] });
    held.clientChecks = [check];
    expect(await ingest()).toMatchObject({ green: true });
    held.clientChecks = [{ ...check, leftovers: [{ run: "the run on the fix", end: { state: "not-stopped", reason: "why" } }] }];
    const result = await ingest();
    expect(result.green).toBe(false);
    expect(result.rejectReason).toBe("the detector is clean but Harvey could not end every process the client's checks left running, so a check may have run beside one and the client half has no verdict: npm run test (processes the run on the fix left may still be running (why). A process that moved to a process group of its own is not found or ended). Run the fix again");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

import { describe, expect, it } from "vitest";
import { intakeDoc, TRACKER_INTAKE, type TrackerKind } from "./scoped-tokens.js";

const KINDS = Object.keys(TRACKER_INTAKE) as TrackerKind[];

describe("scoped-token auth intake (#747)", () => {
  it("documents a least-privilege scope and the env vars for every CLI tracker", () => {
    for (const kind of KINDS) {
      const doc = intakeDoc(kind);
      expect(doc).toContain("Minimum scope:");
      for (const env of TRACKER_INTAKE[kind].envVars) expect(doc).toContain(env);
    }
  });

  it("never echoes a token VALUE — the doc references env-var names only", () => {
    // The intake sheet is static documentation; it takes no secret. Even with a token set in the
    // environment, the doc must carry only the var NAME, never its value (the credentials contract).
    const SECRET = "ghp_SECRET_should_never_appear_0xDEADBEEF";
    const prev = process.env.GITHUB_TOKEN;
    process.env.GITHUB_TOKEN = SECRET;
    try {
      for (const kind of KINDS) expect(intakeDoc(kind)).not.toContain(SECRET);
    } finally {
      if (prev === undefined) delete process.env.GITHUB_TOKEN;
      else process.env.GITHUB_TOKEN = prev;
    }
  });

  it("jira intake lists Edit Issues as required for filing, not update-only (labels are PUT after create)", () => {
    const { minimumScope, setup } = TRACKER_INTAKE.jira;
    expect(minimumScope).toContain("Edit Issues");
    expect(minimumScope).not.toMatch(/Edit Issues \(file-findings --update only\)/);
    expect(setup).not.toMatch(/only if the engagement uses file-findings --update/);
    expect(setup).toContain("Edit Issues");
    expect(setup).toMatch(/required for every filing run/);
  });

  // GitLab #1827: Linear has no self-hosted product, so the override is not offered as a proxy setting.
  it("describes LINEAR_API_URL as a test-fixture override, not a self-hosted proxy setting", () => {
    expect(TRACKER_INTAKE.linear.setup).not.toMatch(/self-hosted prox/);
    expect(TRACKER_INTAKE.linear.setup).toMatch(/test-fixture override only/);
  });
});

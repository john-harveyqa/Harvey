// GitLab #2579: requireSandboxReports is what lets a test carrying the needs-sandbox-reports marker end, on a host refused the report
// stream, with the account's reason in its message, which ci/gitlab/run-macos-sandbox-tests.sh reports as NOT RUN. The refusal
// needs a standard macOS account, so the stream and the sandbox kind are stood in for here.
import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ kind: "seatbelt", watch: { unobserved: "" } as { unobserved: string } | { cancel: () => void }, asked: 0 }));
vi.mock("./client-sandbox.js", () => ({ clientSandbox: () => ({ kind: state.kind }) }));
vi.mock("./sandbox-denials.js", () => ({
  newDenialTag: () => ({ prefix: "p", run: "r" }),
  watchSandboxDenials: async () => {
    state.asked++;
    return state.watch;
  },
}));

const { requireSandboxReports } = await import("./sandbox-reports-test-support.js");
const REFUSAL = "this account may not read the sandbox's reports; an administrator account is needed";

describe("requireSandboxReports", () => {
  beforeEach(() => {
    state.kind = "seatbelt";
    state.asked = 0;
  });

  it("throws the stream's reason on a host refused it, with the phrase the script sanctions", async () => {
    state.watch = { unobserved: REFUSAL };
    await expect(requireSandboxReports()).rejects.toThrow("may not read the sandbox's reports");
    // Any other reason is thrown as it is, so the script does not sanction it.
    state.watch = { unobserved: "the sandbox's report stream (log stream) exited before it attached" };
    await expect(requireSandboxReports()).rejects.toThrow(/exited before it attached/);
    await expect(requireSandboxReports()).rejects.not.toThrow(/may not read/);
  });

  it("cancels the stream it attached and returns on a host that may read it", async () => {
    const cancel = vi.fn();
    state.watch = { cancel };
    await expect(requireSandboxReports()).resolves.toBeUndefined();
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it("asks nothing where there is no sandbox", async () => {
    state.kind = "unavailable";
    state.watch = { unobserved: REFUSAL };
    await expect(requireSandboxReports()).resolves.toBeUndefined();
    expect(state.asked).toBe(0);
  });
});

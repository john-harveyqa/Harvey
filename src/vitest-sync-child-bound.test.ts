// Guards vitest.sync-child-bound.ts (#1564). A synchronous child that never exits blocks its worker's
// event loop, so vitest's own test timeout is never reached; only the bound the setup file puts on the call
// can. Remove the setup file from vitest.config.ts and the "no timeout named" tests below see the child
// run to its own 15 s exit instead of an ETIMEDOUT, and fail. The child is not a real hang: it stops by
// itself so a missing bound fails this file instead of wedging the worker.
import { execFileSync, spawnSync } from "node:child_process";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const STUCK = "setTimeout(() => process.exit(0), 15000); setInterval(() => {}, 1000);";
const BOUND_NOTE = "GitLab #1564";

describe("light-suite synchronous children are bounded (#1564)", () => {
  const saved = process.env.HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS;
  beforeEach(() => { process.env.HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS = "1500"; });
  afterEach(() => {
    if (saved === undefined) delete process.env.HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS;
    else process.env.HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS = saved;
  });

  it("ends a spawnSync that names no timeout, and says whose bound it was", () => {
    const run = spawnSync(process.execPath, ["-e", STUCK], { encoding: "utf8" });
    expect(run.error?.message).toContain("ETIMEDOUT");
    expect(run.error?.message).toContain(BOUND_NOTE);
    expect(run.status).toBeNull();
  });

  it("ends an execFileSync that names no options at all", () => {
    expect(() => execFileSync(process.execPath, ["-e", STUCK])).toThrow(new RegExp(`ETIMEDOUT[\\s\\S]*${BOUND_NOTE}`));
  });

  it("keeps a timeout the caller named, and does not claim the bound as its own", () => {
    process.env.HARVEY_SYNC_CHILD_DEFAULT_TIMEOUT_MS = "60000";
    const run = spawnSync(process.execPath, ["-e", STUCK], { encoding: "utf8", timeout: 400 });
    expect(run.error?.message).toContain("ETIMEDOUT");
    expect(run.error?.message).not.toContain(BOUND_NOTE);
  });

  it("leaves a child that finishes inside the bound alone", () => {
    const run = spawnSync(process.execPath, ["-e", "process.stdout.write('done')"], { encoding: "utf8" });
    expect(run).toMatchObject({ status: 0, stdout: "done" });
    expect(run.error).toBeUndefined();
  });
});

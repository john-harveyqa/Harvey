// GitLab #4339: the removal of a folder another process may still write in ends at a deadline.
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { removalDeadlineMs, removalFailure } from "./bounded-removal.js";

const folder = (): string => {
  const made = mkdtempSync(join(tmpdir(), "harvey-4339-"));
  mkdirSync(join(made, "clone"));
  writeFileSync(join(made, "clone/object"), "x");
  return made;
};

afterEach(() => { vi.unstubAllEnvs(); });

describe("a bounded removal", () => {
  it("removes the folder and what is in it", () => {
    const made = folder();
    expect(removalFailure(made, 60_000)).toBeUndefined();
    expect(existsSync(made)).toBe(false);
  });

  // 1 ms is less than the removing process takes to start, so the deadline is what ends it.
  it("is stopped at its deadline and says so", () => {
    const made = folder();
    try {
      expect(removalFailure(made, 1)).toBe("ETIMEDOUT");
      expect(existsSync(made)).toBe(true);
    } finally {
      rmSync(made, { recursive: true, force: true });
    }
  });

  it("has a deadline of five minutes, or the operator's number", () => {
    expect(removalDeadlineMs()).toBe(300_000);
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "9");
    expect(removalDeadlineMs()).toBe(9_000);
  });
});

// GitLab #4339: the removal of a folder another process may still write in ends at a deadline.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { removalDeadlineMs, removalFailure } from "./bounded-removal.js";
import type { OwnedRunRequest } from "./client-run-sync.js";

const folder = (): string => {
  const made = mkdtempSync(join(tmpdir(), "harvey-4339-"));
  mkdirSync(join(made, "clone"));
  writeFileSync(join(made, "clone/object"), "x");
  return made;
};

// Enough that removing it takes far longer than starting the thread that keeps the child's time.
const largeFolder = (): string => {
  const made = folder();
  for (let part = 0; part < 80; part++) {
    mkdirSync(join(made, `part-${part}`));
    for (let file = 0; file < 500; file++) writeFileSync(join(made, `part-${part}`, `${file}`), "");
  }
  return made;
};

afterEach(() => { vi.unstubAllEnvs(); });

describe("a bounded removal", () => {
  it("removes the folder and what is in it", () => {
    const made = folder();
    expect(removalFailure(made, 60_000)).toBeUndefined();
    expect(existsSync(made)).toBe(false);
  });

  it("removes a folder named relative to a working directory that is not Harvey's root", () => {
    const made = folder();
    const from = process.cwd();
    try {
      process.chdir(tmpdir());
      expect(removalFailure(relative(process.cwd(), made), 60_000)).toBeUndefined();
      expect(existsSync(made)).toBe(false);
    } finally {
      process.chdir(from);
      rmSync(made, { recursive: true, force: true });
    }
  });

  // With the process that started it gone, only the child's own deadline is left.
  it("is ended by the removing child itself at the deadline it is given", () => {
    const made = largeFolder();
    try {
      const child = spawnSync(process.execPath, ["src/bounded-removal-child.mjs", made, "1"], { cwd: fileURLToPath(new URL("..", import.meta.url)), env: {}, timeout: 30_000 });
      expect(child.signal).toBe("SIGKILL");
      expect(child.error).toBeUndefined();
      expect(existsSync(made)).toBe(true);
    } finally {
      rmSync(made, { recursive: true, force: true });
    }
  }, 60_000);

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

  // The runner removes the folder before Harvey reads the report, so a deadline only Harvey kept would not free the scan.
  it("is what the runner of a client run removes the run's folder with, under the deadline Harvey sends it", () => {
    const made = folder();
    const request: OwnedRunRequest = { parent: process.pid, file: process.execPath, args: ["-e", "0"], cwd: tmpdir(), env: {}, streamBytes: 1024, removeAfter: made, removeWithinMs: 1 };
    try {
      const runner = spawnSync(process.execPath, ["--import", "tsx", "src/client-run-sync-runner.ts"], { cwd: fileURLToPath(new URL("..", import.meta.url)), input: JSON.stringify(request), encoding: "utf8", timeout: 30_000 });
      expect(runner.status).toBe(0);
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

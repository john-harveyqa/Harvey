import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { TestModule } from "vitest/node";
import { infrastructureVerdict, type RunTally, tallyRun } from "../vitest.infrastructure-errors.js";

// GitLab #1431: the exact unhandled error two consecutive full verifies exited 1 on with zero failed tests.
const RPC = { message: '[vitest-worker]: Timeout calling "onTaskUpdate"' };
const GREEN: RunTally = { tests: 10886, failedTests: 0, unfinishedTests: 0, failedModules: 0 };

describe("classifying a run that failed on vitest's reporter channel (GitLab #1431)", () => {
  it("says plainly that no test failed when the only errors are reporter-channel timeouts", () => {
    const lines = infrastructureVerdict(GREEN, [RPC, RPC])!;
    expect(lines[0]).toBe("INFRASTRUCTURE FAILURE, NOT A TEST FAILURE (GitLab #1431)");
    expect(lines.join("\n")).toContain("No test failed: 0 of 10886 failed");
    expect(lines.join("\n")).toContain('Timeout calling "onTaskUpdate"');
    expect(lines.join("\n")).toContain("do not bisect");
  });

  it("stays silent on a run without a reporter-channel timeout", () => {
    expect(infrastructureVerdict(GREEN, [])).toBeNull();
    expect(infrastructureVerdict(GREEN, [{ message: "TypeError: x is not a function" }])).toBeNull();
  });

  it("never calls a run clean when a test failed, a file failed, a result is missing, or another error was raised", () => {
    const cases: [RunTally, { message?: string }[], string][] = [
      [{ ...GREEN, failedTests: 2 }, [RPC], "2 failed test(s) and 0 failed file(s) are real results"],
      [{ ...GREEN, failedModules: 1 }, [RPC], "0 failed test(s) and 1 failed file(s) are real results"],
      [{ ...GREEN, unfinishedTests: 3 }, [RPC], "3 test(s) have no final result"],
      [GREEN, [RPC, { message: "Error: boom" }], "1 other unhandled error(s) are NOT reporter-channel timeouts"],
    ];
    for (const [tally, errors, expected] of cases) {
      const lines = infrastructureVerdict(tally, errors)!;
      expect(lines[0]).toBe("REPORTER-CHANNEL TIMEOUT ALONGSIDE OTHER FAILURES (GitLab #1431)");
      expect(lines.join("\n")).not.toContain("No test failed");
      expect(lines.join("\n")).toContain(expected);
    }
  });

  it("is registered beside the default reporter, so the summary is still printed", () => {
    const config = readFileSync(new URL("../vitest.config.ts", import.meta.url), "utf8");
    expect(config).toMatch(
      /reporters:\s*\[\s*"default",\s*fileURLToPath\(new URL\("\.\/vitest\.infrastructure-errors\.ts", import\.meta\.url\)\)\s*\]/,
    );
  });
});

// GitLab #1431: tallyRun is what tells the verdict apart — if it miscounts failed tests, a run with
// REAL failures plus a reporter-channel timeout would still print "INFRASTRUCTURE FAILURE, NOT A TEST
// FAILURE". Guard every counter so no-opping one goes red here.
describe("tallyRun counts failed tests, failed modules, and pending tests (GitLab #1431)", () => {
  function fakeModule(opts: { state?: string; errors?: number; tests: string[] }): TestModule {
    return {
      state: () => opts.state ?? "passed",
      errors: () => Array.from({ length: opts.errors ?? 0 }, () => ({ message: "boom" })),
      children: { allTests: () => opts.tests.map((state) => ({ result: () => ({ state }) })) },
    } as unknown as TestModule;
  }

  it("tallies a failed test, a failed module with errors, and a pending test", () => {
    const modules = [
      fakeModule({ state: "failed", errors: 1, tests: ["failed", "passed"] }),
      fakeModule({ tests: ["pending", "passed"] }),
    ];
    const tally = tallyRun(modules);
    expect(tally.tests).toBe(4);
    // Goes red if `if (state === "failed") tally.failedTests++` is no-opped.
    expect(tally.failedTests).toBe(1);
    expect(tally.failedModules).toBe(1);
    expect(tally.unfinishedTests).toBe(1);
  });

  it("does not count a failed module that raised no error (a test failed, not the module)", () => {
    const tally = tallyRun([fakeModule({ state: "failed", errors: 0, tests: ["failed"] })]);
    expect(tally.failedModules).toBe(0);
    expect(tally.failedTests).toBe(1);
  });
});

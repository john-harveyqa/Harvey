import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { JOURNEY_ADAPTER_REGISTRY } from "./journey-adapter-registry.js";
import { JOURNEY_ADAPTER_IDS } from "./journey-schema.js";
import { JOURNEY_EXECUTION_PROFILES, executionProfileFor } from "./journey-run-registry.js";

describe("journey execution profile registry", () => {
  it("covers every registered discovery adapter exactly once and nothing else", () => {
    expect(JOURNEY_EXECUTION_PROFILES.map((profile) => profile.adapterId).sort()).toEqual([...JOURNEY_ADAPTER_IDS].sort());
    expect(JOURNEY_EXECUTION_PROFILES.map((profile) => profile.adapterId).sort()).toEqual(JOURNEY_ADAPTER_REGISTRY.map((adapter) => adapter.id).sort());
    expect(() => executionProfileFor("nightwatch" as never)).toThrow(/No journey execution profile/);
  });

  it("proves installation only through packages the discovery adapter also recognizes", () => {
    for (const adapter of JOURNEY_ADAPTER_REGISTRY) {
      const profile = executionProfileFor(adapter.id);
      const recognized = new Set([...adapter.dependencyNames, "vitest"]);
      for (const name of profile.dependencyPackages) expect(recognized.has(name), `${adapter.id} proves installation with ${name}, which discovery does not recognize`).toBe(true);
    }
  });

  it("only applies repetition or shuffle where the framework exposes it, and names a falsifier otherwise", () => {
    const playwright = executionProfileFor("playwright");
    expect(playwright.repetition(3)).toEqual({ mechanism: "repeat-each", applied: 3, args: ["--repeat-each", "3"] });
    expect(playwright.repetition(1)).toEqual({ mechanism: "not-requested", applied: 1, args: [] });
    expect(playwright.shuffle(7)).toMatchObject({ mechanism: "unsupported", args: [], falsifier: expect.stringContaining("executionOrder") });
    const vitest = executionProfileFor("vitest-browser");
    expect(vitest.shuffle(7)).toEqual({ mechanism: "sequence-shuffle", args: ["--reporter=verbose", "--sequence.shuffle", "--sequence.seed", "7"] });
    expect(vitest.repetition(2)).toMatchObject({ mechanism: "unsupported", applied: 1, args: [], falsifier: expect.stringContaining("--repeat") });
    for (const id of ["cypress", "webdriverio"] as const) {
      expect(executionProfileFor(id).repetition(2)).toMatchObject({ mechanism: "unsupported", applied: 1, args: [] });
      expect(executionProfileFor(id).shuffle(1)).toMatchObject({ mechanism: "unsupported", args: [] });
    }
  });

  it("writes falsifiers that exit 127 when the tool is absent instead of reading as still blocked", () => {
    for (const profile of JOURNEY_EXECUTION_PROFILES) {
      const falsifiers = [profile.repetition(2).falsifier, profile.shuffle(1).falsifier, profile.report("/tmp/report.json", "/tmp/test-results").expectation.parser === "not-implemented" ? (profile.report("/tmp/report.json", "/tmp/test-results").expectation as { falsifier: string }).falsifier : undefined].filter((entry): entry is string => Boolean(entry));
      expect(falsifiers.length, `${profile.adapterId} declares at least one unsupported control or missing parser`).toBeGreaterThan(0);
      for (const falsifier of falsifiers) {
        if (/node_modules/.test(falsifier)) expect(falsifier, falsifier).toMatch(/\|\| exit 127;/);
        expect(falsifier).not.toMatch(/exit 1\b/);
      }
      expect(profile.measured.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(profile.measured.version).toMatch(/^\d+\.\d+\.\d+/);
    }
  });

  it("binds Cypress and WebdriverIO through Harvey's own reporter module, with the report path in the environment only (#1727)", () => {
    for (const [id, kind, flag, file] of [
      ["cypress", "cypress-harvey-reporter", "--reporter", "cypress-reporter.cjs"],
      ["webdriverio", "webdriverio-harvey-reporter", "--reporters", "wdio-reporter.cjs"],
    ] as const) {
      const report = executionProfileFor(id).report("/runs/task/report.json", "/runs/task/test-results");
      const module = fileURLToPath(new URL(`./journey-reporters/${file}`, import.meta.url));
      expect(existsSync(module), `${module} is the reporter the profile hands the framework`).toBe(true);
      expect(report.args).toEqual([flag, module]);
      expect(report.env).toEqual({ HARVEY_JOURNEY_REPORT_PATH: "/runs/task/report.json" });
      expect(report.expectation).toEqual({ kind, parser: "implemented", envName: "HARVEY_JOURNEY_REPORT_PATH" });
    }
  });

  it("asks Playwright for a JSON report through the environment, and points its output folder at Harvey's task folder (GitLab #2497)", () => {
    const report = executionProfileFor("playwright").report("/runs/task/report.json", "/runs/task/test-results");
    expect(report.args).toEqual(["--reporter=json", "--output=/runs/task/test-results"]);
    expect(report.env).toEqual({ PLAYWRIGHT_JSON_OUTPUT_FILE: "/runs/task/report.json" });
    expect(report.expectation).toEqual({ kind: "playwright-json", parser: "implemented", envName: "PLAYWRIGHT_JSON_OUTPUT_FILE" });
  });
});

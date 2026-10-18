import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { classifyTestFile, OTHER_VENUES, suiteRoots } from "./suite-scope.js";

// Every tracked test file, discovered rather than listed. The allowlist in vitest.config.ts can
// only collect what it names, so the failure mode it introduces is silence — a new test directory
// that is simply never run, with a green suite saying nothing about it. This is the reconciliation
// that turns that silence into a red test.
const trackedTestFiles = (): string[] =>
  execFileSync("git", ["ls-files"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\n")
    .filter((f) => /\.test\.(ts|tsx|mjs|js|cjs)$/.test(f));

describe("every tracked test file has a venue (#1427)", () => {
  it("collects or accounts for all of them, naming any that neither covers", () => {
    const unaccounted = trackedTestFiles().filter((f) => classifyTestFile(f).kind === "unaccounted");
    expect(
      unaccounted,
      `${unaccounted.length} tracked test file(s) are collected by no allowlist root and carry no declared venue.\n` +
        `Each one runs NOWHERE and nothing else would have said so:\n  ${unaccounted.join("\n  ")}\n` +
        `Fix by adding its root to SUITE_INCLUDE, or by recording where it runs in OTHER_VENUES.`,
    ).toEqual([]);
  });

  it("reports the split, so a shrinking suite is visible rather than merely green", () => {
    const tracked = trackedTestFiles();
    const suite = tracked.filter((f) => classifyTestFile(f).kind === "suite");
    const other = tracked.filter((f) => classifyTestFile(f).kind === "other");
    expect(suite.length + other.length).toBe(tracked.length);
    // A floor, not an exact count: the suite grows constantly and pinning it would make every new
    // test file edit this line. It catches the case that matters — a root dropping out of the
    // allowlist and taking hundreds of files with it.
    expect(suite.length, `only ${suite.length} tracked files are in the light suite; a collection root may have been dropped`).toBeGreaterThan(300);
  });

  // #1371's shape: an exemption a module no longer needs fails loud rather than lingering as a
  // claim about the past.
  it("holds no stale venue", () => {
    const tracked = trackedTestFiles();
    const stale = OTHER_VENUES.filter((v) => !tracked.some((f) => f.startsWith(v.prefix)));
    expect(stale.map((v) => v.prefix), "declared venue matching no tracked test file — delete it or fix the prefix").toEqual([]);
  });
});

describe("the allowlist keeps the shape its reconciliation assumes", () => {
  it("reads every include entry as a root", () => {
    expect(suiteRoots()).toEqual(["src", "site", "tools"]);
  });

  // suiteRoots does prefix matching, which is only equivalent to the glob while every entry is
  // `<root>/**/*.test.ts`. A different shape would be matched wrongly and silently, so it throws.
  it("refuses an entry it would otherwise mis-model", () => {
    for (const bad of ["src/**/*.spec.ts", "src/cli/*.test.ts", "**/*.test.ts", "src"]) {
      expect(() => suiteRoots([bad]), bad).toThrow(/not <root>/);
    }
  });

  it("classifies a file in a collected root, and one in a declared venue inside the same root", () => {
    expect(classifyTestFile("src/doctrine.test.ts")).toEqual({ kind: "suite" });
    expect(classifyTestFile("src/__tests__/site-browser-journeys.browser.test.ts").kind).toBe("other");
    expect(classifyTestFile("targets/calibration/x.test.ts").kind).toBe("other");
    expect(classifyTestFile("somewhere-new/x.test.ts")).toEqual({ kind: "unaccounted" });
  });

  it("leaves a non-test file in a collected root alone", () => {
    expect(classifyTestFile("src/doctrine.ts")).toEqual({ kind: "unaccounted" });
  });
});

describe("the allowlist is what actually bounds collection", () => {
  // The point of #1427: an untracked tree inside the repo contributes nothing. Prefix matching is
  // the same test the config's globs apply, so a path outside every root goes uncollected
  // whatever is on disk.
  it("declines paths no root covers, however many of them exist", () => {
    for (const stray of [
      "migration-handoff/2026-10-11-gitlab-migration/x/src/foo.test.ts",
      "audit-runs/2026-09-08-full-atc-aop/aop/bar.test.ts",
      "harvey-readiness-e2e-monorepo-GfmwEQ/same-source/source/baz.test.ts",
      ".pnpm-store/v11/projects/abc/qux.test.ts",
      ".stryker-tmp/sandbox/src/quux.test.ts",
    ]) {
      expect(classifyTestFile(stray), stray).toEqual({ kind: "unaccounted" });
    }
  });

  it("covers the roots the real suite lives in", () => {
    const roots = new Set(trackedTestFiles().filter((f) => classifyTestFile(f).kind === "suite").map((f) => f.split("/")[0]));
    expect([...roots].sort()).toEqual(["site", "src", "tools"]);
  });
});

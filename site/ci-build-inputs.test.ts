import { readFileSync } from "node:fs";
import { dirname, isAbsolute, join, matchesGlob, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { parse } from "yaml";
import { readRecursiveSafe } from "../src/fs-walk.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const site = join(root, "site");

function selected(path: string, patterns: string[]): boolean {
  let included = false;
  for (const pattern of patterns) {
    const negative = pattern.startsWith("!");
    if (matchesGlob(path, negative ? pattern.slice(1) : pattern)) included = !negative;
  }
  return included;
}

it("starts the production site build for every shared import and toolchain input", () => {
  const config = ts.readConfigFile(join(site, "tsconfig.json"), ts.sys.readFile);
  expect(config.error).toBeUndefined();
  const { options } = ts.parseJsonConfigFileContent(config.config, ts.sys, site);
  const roots = readRecursiveSafe(join(site, "app"))
    .filter((path) => /\.[cm]?[jt]sx?$/.test(path) && !/\.(?:test|spec)\./.test(path))
    .map((path) => join(site, "app", path));
  expect(roots.length).toBeGreaterThan(0);
  // TypeScript follows transitive source imports, including emitted .js specifiers.
  // The build typechecks too, so type-only local dependencies also belong here.
  const program = ts.createProgram(roots, options);
  const shared = program.getSourceFiles().map((source) => relative(root, source.fileName))
    .filter((path) => !isAbsolute(path) && !path.startsWith("../")
      && !path.startsWith("site/") && !path.split("/").includes("node_modules"));
  expect(shared).toContain("src/audit-prerequisites.ts");
  expect(shared).toContain("src/engagement-requirements.ts");
  const inputs = [...new Set([...shared, ".nvmrc", "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"])];
  // GitLab #2922: the venue is the hosted site-build job of .github/workflows/ci.yml (GitLab's light:site-build, which
  // carried the `changes:` filter this test used to read, is created by no pipeline). The hosted job has no path filter:
  // it starts on every push and pull request, so it selects every input only while neither trigger gains a path filter and
  // the job gains no `if`.
  const workflow = parse(readFileSync(join(root, ".github/workflows/ci.yml"), "utf8")) as {
    on: Record<string, { paths?: string[]; "paths-ignore"?: string[] } | null>;
    jobs: Record<string, { if?: string }>;
  };
  expect(workflow.jobs["site-build"], "the hosted site-build job").toBeDefined();
  expect(workflow.jobs["site-build"]!.if, "an `if` on the hosted site-build job can skip it").toBeUndefined();
  for (const event of ["push", "pull_request"]) {
    const trigger = workflow.on[event] ?? {};
    expect(trigger["paths-ignore"], `${event} ignores paths`).toBeUndefined();
    const selects = (path: string): boolean => trigger.paths === undefined || selected(path, trigger.paths);
    expect(inputs.filter((path) => !selects(path)), `${event} misses site build inputs`).toEqual([]);
  }
  // The old site-only routing must fail for a real discovered shared dependency, so the loop above has something to catch.
  expect(inputs.some((path) => !selected(path, ["site/**/*", "pnpm-lock.yaml", "pnpm-workspace.yaml"]))).toBe(true);
});

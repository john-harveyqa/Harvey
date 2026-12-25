import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { runMutationWorkspaces } from "./mutation-workspace-runner.js";
import { planMutationWorkspaces } from "./mutation-workspace.js";

// The real copy, after which a test may change what the copy holds, before the installed packages are mirrored into it.
const afterCopy = vi.hoisted(() => ({ run: (() => {}) as (copy: string) => void }));
vi.mock("./source-copy.js", async (original) => {
  const real = await original<typeof import("./source-copy.js")>();
  return { ...real, copyFilteredSourceTree: (...args: Parameters<typeof real.copyFilteredSourceTree>) => { real.copyFilteredSourceTree(...args); afterCopy.run(args[1]); } };
});

const dirs: string[] = [];
const folder = (): string => {
  const made = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m8-3401-")));
  dirs.push(made);
  return made;
};
afterEach(() => {
  afterCopy.run = () => {};
  for (const made of dirs.splice(0)) rmSync(made, { recursive: true, force: true });
});

describe("the workspace runner's mirror of installed packages (#3401)", () => {
  it("makes its folder only inside the copy", () => {
    const target = folder();
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ name: "fixture", private: true, workspaces: ["packages/*"] }),
      "packages/a/package.json": JSON.stringify({ name: "a", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "packages/a/src/add.ts": "export const add = (a, b) => a + b;\n",
      "packages/a/src/add.test.ts": "import { it } from 'vitest';\nimport { add } from './add';\nit('adds', () => add(1, 2));\n",
      "packages/a/node_modules/dep/index.js": "module.exports = 1;\n",
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), text);
    }
    const outside = folder();
    afterCopy.run = (copy) => {
      rmSync(join(copy, "packages", "a"), { recursive: true, force: true });
      symlinkSync(outside, join(copy, "packages", "a"), "dir");
    };
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage: folder(), cliPath: join(target, "unused.mjs") });
    logged.mockRestore();
    expect(readNamesSafe(outside)).toEqual([]);
    expect(JSON.stringify(artifact.workspaces)).toContain("Installed packages' folder in the isolated copy is not inside it: packages/a/node_modules");
  });
});

describe("an untested workspace member whose package.json holds only a runner preset (#3612)", () => {
  it("stops at no tests with its own no-suite finding, and starts no nested command", () => {
    const target = folder();
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["packages/*"], devDependencies: { vitest: "^3.0.0" } }),
      "packages/c/package.json": JSON.stringify({ name: "c", scripts: { test: "jest" }, jest: { preset: "ts-jest" }, devDependencies: { jest: "^30.0.0" } }),
      "packages/c/src/pay.js": "module.exports = 1;\n",
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), text);
    }
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage: folder(), cliPath: join(target, "unused.mjs") });
    const findings = (artifact.findings as { id: string; location: string }[]).filter((f) => f.location.startsWith("packages/c"));
    expect(findings.map((f) => f.id.split("-").slice(0, 2).join("-"))).toContain("M8-00");
    expect(findings.map((f) => f.id.split("-").slice(0, 2).join("-"))).not.toContain("M8-04");
  });
});

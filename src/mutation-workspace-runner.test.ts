import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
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

describe("a workspace member's own settings and test folders (#3642)", () => {
  const ROOT = fileURLToPath(new URL("../", import.meta.url));
  const TEST = "import { it, expect } from 'vitest';\nit('adds', () => { expect(add(1, 2)).toBe(3); });\n";
  const HELPER = "export const user = () => ({ name: 'a' });\n";

  const monorepo = (members: Record<string, { manifest: object; files?: Record<string, string> }>): string => {
    const target = folder();
    const files: Record<string, string> = { "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["packages/*"], devDependencies: { vitest: "^3.0.0" } }) };
    for (const [name, member] of Object.entries(members)) {
      files[`packages/${name}/package.json`] = JSON.stringify({ name, ...member.manifest });
      files[`packages/${name}/src/pay.js`] = "export const add = (a, b) => a + b;\n";
      for (const [path, text] of Object.entries(member.files ?? {})) files[`packages/${name}/${path}`] = text;
    }
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), text);
    }
    return target;
  };
  type Row = { id: string; state: string; reason: string; receipts: unknown[] };
  const scan = (target: string) => {
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage: folder(), cliPath: join(target, "unused.mjs") });
    const findings = artifact.findings as { id: string; location: string; evidence: string }[];
    return {
      row: (name: string) => (artifact.workspaces as Row[]).find((row) => row.id === `workspace:packages/${name}`)!,
      noSuite: (name: string) => findings.some((f) => f.id.startsWith("M8-00") && f.location.startsWith(`packages/${name}/`)),
      note: (artifact.moduleRecord as { note: string }).note,
    };
  };

  const vitest = (test: string) => ({ scripts: { test }, devDependencies: { vitest: "^3.0.0" } });
  const jest = (extra: object = {}) => ({ scripts: { test: "jest" }, devDependencies: { jest: "^30.0.0" }, ...extra });
  const SELECTED = {
    "script-config": { manifest: vitest("vitest run --config config/unit.mts"), files: { "config/unit.mts": "export default { test: { include: ['checks/**'] } };\n", "checks/pay.js": TEST } },
    "script-dir": { manifest: vitest("vitest run --dir checks"), files: { "checks/pay.js": TEST } },
    "script-match": { manifest: { ...jest(), scripts: { test: "jest --testMatch '**/checks/*.js'" } }, files: { "checks/pay.js": TEST } },
    "settings": { manifest: jest({ jest: { testMatch: ["<rootDir>/checks/*.js"] } }), files: { "checks/pay.js": TEST } },
    "jest-file": { manifest: jest(), files: { "jest.config.js": "module.exports = { testMatch: ['<rootDir>/checks/*.js'] };\n", "checks/pay.js": TEST } },
    "jest-elsewhere": { manifest: jest(), files: { "jest.config.js": "module.exports = require('./config/unit');\n", "checks/pay.js": TEST } },
    "mocha-file": { manifest: { scripts: { test: "mocha" }, devDependencies: { mocha: "^11.0.0" } }, files: { ".mocharc.json": '{ "spec": "checks/*.js" }\n', "checks/pay.js": TEST } },
    "placeholder-beside-settings": { manifest: jest(), files: { "jest.config.js": "module.exports = { testMatch: ['<rootDir>/checks/*.js'] };\n", "src/smoke.test.js": "it('x', () => { expect(true).toBe(true); });\n", "checks/pay.js": TEST } },
    "helper-runner": { manifest: vitest("vitest run"), files: { "test/setup.js": "import { vi } from 'vitest';\nvi.mock('./db', () => ({}));\n" } },
  };

  it("reads not assessed, with no nested command, where a member's settings may name tests it does not count", () => {
    const result = scan(monorepo(SELECTED));
    for (const name of Object.keys(SELECTED)) {
      expect([name, result.row(name).state, result.noSuite(name), result.row(name).receipts]).toEqual([name, "tests-not-assessed", false, []]);
      expect(result.row(name).reason).toMatch(/^Not assessed, not absent: .*this package.*\[MEASURED .*falsifier/);
      expect(result.note).toContain(`workspace:packages/${name}: tests-not-assessed: Not assessed, not absent`);
    }
  });

  it("keeps M8-00 for an untested member with a preset only, or with only helpers in its test folders", () => {
    const untested = {
      "preset": { manifest: jest({ jest: { preset: "ts-jest" } }) },
      "helpers": { manifest: vitest("vitest run"), files: { "test/factory.js": HELPER, "tests/users.json": "[]\n" } },
      "bare": { manifest: vitest("vitest run --coverage") },
    };
    for (const order of [Object.entries(untested), Object.entries(untested).reverse()]) {
      const result = scan(monorepo({ ...Object.fromEntries(order), "settings": SELECTED.settings }));
      for (const name of Object.keys(untested)) expect([name, result.row(name).state, result.noSuite(name)]).toEqual([name, "no-tests", true]);
      expect(result.noSuite("settings")).toBe(false);
    }
  });

  it("counts a member's test files as the single project does", () => {
    const plan = planMutationWorkspaces(monorepo({ a: { manifest: vitest("vitest run"), files: { "test/factory.js": HELPER, "test/pay.js": TEST } }, b: { manifest: vitest("vitest run") } }));
    expect(plan.workspaces.find((w) => w.directory === "packages/a")!.candidateTests).toEqual(["packages/a/test/pay.js"]);
    expect(plan.workspaces.find((w) => w.directory === "packages/a")!.productionSources).toEqual(["packages/a/src/pay.js"]);
  });

  it("gives a falsifier that exits 1 while the plan counts no test for the package, and 0 once it does", () => {
    const target = monorepo({ settings: SELECTED.settings, bare: { manifest: vitest("vitest run") } });
    const reason = scan(target).row("settings").reason;
    const falsifier = /with TARGET set to the scanned folder: (.*)\]$/s.exec(reason)![1]!;
    const exit = () => spawnSync("sh", ["-c", falsifier], { cwd: ROOT, env: { ...process.env, TARGET: target } }).status;
    expect(exit()).toBe(1);
    writeFileSync(join(target, "packages/settings/src/pay.test.js"), TEST);
    expect(exit()).toBe(0);
  });
});

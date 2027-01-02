import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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

const ROOT_DIR = fileURLToPath(new URL("..", import.meta.url));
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

// GitLab #4258: the nested command's install is held to the tool deadline, which the client-child allowlist drops.
describe("the operator's tool deadline in the nested mutation command (#4258)", () => {
  it("is handed to it", () => {
    const target = folder();
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["packages/*"] }),
      "packages/a/package.json": JSON.stringify({ name: "a", scripts: { test: "jest" }, devDependencies: { jest: "^30.0.0" } }),
      "packages/a/src/pay.js": "module.exports = 1;\n",
      "packages/a/src/pay.test.js": "it('pays', () => { expect(require('./pay')).toBe(1); });\n",
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), text);
    }
    const tools = folder();
    const record = join(tools, "deadline");
    const standIn = join(tools, "nested.mjs");
    writeFileSync(standIn, `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(record)}, String(process.env.HARVEY_TOOL_DEADLINE_SECONDS));\n`);
    vi.stubEnv("HARVEY_TOOL_DEADLINE_SECONDS", "417");
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      runMutationWorkspaces(planMutationWorkspaces(target), { storage: folder(), cliPath: standIn });
    } finally {
      logged.mockRestore();
      vi.unstubAllEnvs();
    }
    expect(readFileSync(record, "utf8")).toBe("417");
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

  const monorepo = (members: Record<string, { manifest: object; files?: Record<string, string> }>, root: object = { devDependencies: { vitest: "^3.0.0" } }): string => {
    const target = folder();
    const files: Record<string, string> = { "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["packages/*"], ...root }) };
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
  type Row = { id: string; state: string; reason: string; receipts: unknown[]; artifact?: { moduleRecord?: Record<string, unknown> } };
  const scan = (target: string, cliPath = join(target, "unused.mjs"), selection?: string[]) => {
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target, { selection }), { storage: folder(), cliPath });
    const findings = artifact.findings as { id: string; location: string; evidence: string }[];
    return {
      absent: findings.filter((f) => /^M8-0[04]-/.test(f.id)).map((f) => f.id.slice(0, 5)),
      row: (name: string) => (artifact.workspaces as Row[]).find((row) => row.id === `workspace:packages/${name}`)!,
      noSuite: (name: string) => findings.some((f) => f.id.startsWith("M8-00") && f.location.startsWith(`packages/${name}/`)),
      note: (artifact.moduleRecord as { note: string } | undefined)?.note,
      score: (artifact.summary as { overall: { valid: number; mutationScore: number } } | undefined)?.overall,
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

  const started = (test: string, runner: "jest" | "vitest", extra: Record<string, string> = {}) => ({ manifest: { scripts: { test, ...extra }, devDependencies: { [runner]: "*" } }, files: { "checks/payTest.js": TEST } });
  const SPELLED = {
    // GitLab #3995: a jest pattern that says test or spec and names files the census does not count.
    "match-name": started("jest --testMatch '**/*Test.js'", "jest"),
    "match-regex": started("jest --testRegex='Test\\.js$'", "jest"),
    "match-second": started("jest --testMatch '**/*.test.js' '**/*Spec.js'", "jest"),
    // GitLab #3996: the runner started through another command.
    "npx-vitest": started("npx vitest run --config config/unit.mts", "vitest"),
    "npx-jest": started("npx --no-install jest --config cfg/unit.js", "jest"),
    "pnpm-exec": started("pnpm exec vitest run --config config/unit.mts", "vitest"),
    "yarn-jest": started("yarn jest --testMatch '**/checks/*.js'", "jest"),
    "node-path": started("node --experimental-vm-modules node_modules/jest/bin/jest.js --config cfg/unit.js", "jest"),
    "npm-run": started("npm run unit", "jest", { unit: "jest --config cfg/unit.js" }),
    "npm-run-args": started("npm run unit -- --config cfg/unit.js", "jest", { unit: "jest" }),
    "after-and": started("tsc --noEmit && jest --config cfg/unit.js", "jest"),
    "quoted-list": started('sh -c "cd . && mocha checks/*.js"', "jest"),
    // GitLab #4010: a wrapper, a script runner and a shell file of the package.
    "c8": started("c8 jest --config cfg/unit.js", "jest"),
    "run-s": started("run-s unit", "jest", { unit: "jest --config cfg/unit.js" }),
    "shell-file": { manifest: { scripts: { test: "sh scripts/test.sh" }, devDependencies: { jest: "*" } }, files: { "checks/payTest.js": TEST, "scripts/test.sh": "exec jest --config cfg/unit.js\n" } },
  };

  // GitLab #3985: the real nested command, which raises M8-00 for a lone placeholder it is sent to.
  it.each(["jest", "mocha"] as const)("reads not assessed, with no M8-00 or M8-04, for a %s member whose lone test checks through a helper", (runner) => {
    const member = (files: Record<string, string>) => ({ manifest: { scripts: { test: runner }, devDependencies: { [runner]: "*" } }, files });
    const target = monorepo({
      helped: member({ "test/pay.test.js": "const check = require('./check');\nit('adds', () => { check(add(1, 2), 3); });\n", "test/check.js": "const { strictEqual } = require('assert');\nmodule.exports = (a, b) => strictEqual(a, b);\n" }),
      smoke: member({ "test/pay.test.js": "const { add } = require('../src/pay.js');\nit('adds', () => { add(1, 2); });\n" }),
      // 538-R1-1: a lone smoke test over an app of many modules, one of which imports assert.
      big: member({ "test/pay.test.js": "const app = require('../src/app.js');\nit('starts', () => { app.start(); });\n", "src/app.js": `${Array.from({ length: 20 }, (_, i) => `require('./m${i}');`).join("\n")}\nexports.start = () => 1;\n`, ...Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`src/m${i}.js`, "require('assert');\n"])) }),
    }, { devDependencies: {} });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage: folder(), cliPath: join(ROOT, "src/cli/mutation-scan.ts") });
    logged.mockRestore();
    const rows = artifact.workspaces as Row[];
    const findings = artifact.findings as { id: string; location: string; evidence: string }[];
    const absent = (name: string) => findings.filter((f) => /^M8-0[04]/.test(f.id) && `${f.location} ${f.evidence}`.includes(name === "smoke" ? "test/pay.test.js" : "packages/helped"));
    const helped = rows.find((row) => row.id === "workspace:packages/helped")!;
    expect([helped.state, helped.receipts, absent("helped")]).toEqual(["tests-not-assessed", [], []]);
    expect(helped.reason).toMatch(/^Not assessed, not absent: the only test file .*uses a local file that may hold its checks/);
    expect(findings.filter((f) => /^M8-0[04]/.test(f.id)).map((f) => f.evidence)).toEqual([expect.stringContaining("placeholder"), expect.stringContaining("placeholder")]);
    expect(rows.find((row) => row.id === "workspace:packages/big")!.state).not.toBe("tests-not-assessed");
  });

  it("reads not assessed, with no nested command, for each spelling of a pattern or a runner start (#3995, #3996)", () => {
    for (const order of [Object.entries(SPELLED), Object.entries(SPELLED).reverse()]) {
      const result = scan(monorepo(Object.fromEntries(order)));
      const names = Object.keys(SPELLED);
      expect(names.map((name) => [name, result.row(name).state, result.noSuite(name), result.row(name).receipts.length])).toEqual(names.map((name) => [name, "tests-not-assessed", false, 0]));
    }
  });

  it("keeps M8-00 for an untested member whose runner start or jest pattern chooses no other file", () => {
    const untested = {
      "npx-bare": { manifest: jest({ scripts: { test: "npx jest" } }) },
      "npm-run-bare": { manifest: jest({ scripts: { test: "npm run unit", unit: "jest --coverage" } }) },
      "default-match": { manifest: jest({ scripts: { test: "jest --testMatch '**/?(*.)+(spec|test).[jt]s?(x)'" } }) },
      "usual-regex": { manifest: jest({ scripts: { test: "jest --testRegex '(/__tests__/.*|(\\.|/)(test|spec))\\.[jt]sx?$'" } }) },
    };
    const result = scan(monorepo(untested));
    const names = Object.keys(untested);
    expect(names.map((name) => [name, result.row(name).state, result.noSuite(name)])).toEqual(names.map((name) => [name, "no-tests", true]));
  });

  it("keeps M8-00 for an untested member with a preset only, or with only helpers in its test folders", () => {
    const untested = {
      "preset": { manifest: jest({ jest: { preset: "ts-jest" } }) },
      "helpers": { manifest: vitest("vitest run"), files: { "test/factory.js": HELPER, "tests/users.json": "[]\n" } },
      "bare": { manifest: vitest("vitest run --coverage") },
      // Ordinary files that take settings from a local one, and choose no test.
      "preset-tsconfig": { manifest: jest({ jest: { preset: "ts-jest" } }), files: { "tsconfig.json": '{ "extends": "../../tsconfig.base.json" }\n' } },
      "preset-eslint": { manifest: jest({ jest: { preset: "ts-jest" } }), files: { "eslint.config.js": "module.exports = require('../../eslint.base');\n" } },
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

  it.each(["settings", "placeholder-beside-settings"] as const)("gives a falsifier that exits 1 while the plan leaves %s unsettled, and 0 once it does not", (name) => {
    const target = monorepo({ [name]: SELECTED[name], bare: { manifest: vitest("vitest run") } });
    const reason = scan(target).row(name).reason;
    const falsifier = /with TARGET set to the scanned folder: (.*)\]$/s.exec(reason)![1]!;
    const exit = () => spawnSync("sh", ["-c", falsifier], { cwd: ROOT, env: { ...process.env, TARGET: target } }).status;
    expect(exit()).toBe(1);
    writeFileSync(join(target, `packages/${name}/src/pay.test.js`), TEST);
    expect(exit()).toBe(0);
  });

  // The real vitest and Stryker, linked where a scanned repository would have installed them.
  const install = (target: string): string => {
    mkdirSync(join(target, "node_modules/@stryker-mutator"), { recursive: true });
    for (const name of ["vitest", "typescript", "@stryker-mutator/core", "@stryker-mutator/vitest-runner"]) symlinkSync(realpathSync(join(ROOT, "node_modules", name)), join(target, "node_modules", name), "dir");
    return target;
  };
  const module_ = (test: string) => ({ manifest: { type: "module", ...vitest("vitest run") }, files: { "vitest.config.mjs": `export default { test: ${test} };\n` } });
  const CASE = "import { it, expect } from 'vitest';\nimport { add } from '../src/pay.js';\nit('adds', () => { expect(add(1, 2)).toBe(3); });\n";

  // One member per run of the nested command: each run blocks the test thread for several seconds.
  it.each(["include", "lone-helper", "script-option"] as const)("still scores a Vitest member whose tests native discovery finds: %s", (name) => {
    const member = (include: string, files: Record<string, string>) => {
      const { manifest, files: settings } = module_(`{ include: ['${include}'] }`);
      return { manifest, files: { ...settings, ...files } };
    };
    const helper = { "checks/pay.test.js": "import { it } from 'vitest';\nimport { add } from '../src/pay.js';\nimport { check } from './check.js';\nit('adds', () => { check(add(1, 2), 3); });\n", "checks/check.js": "import { expect } from 'vitest';\nexport const check = (a, b) => expect(a).toBe(b);\n" };
    const members = {
      // No settings file: a script option chooses the files, and discovery finds the conventionally named one.
      "script-option": { manifest: { type: "module", ...vitest("vitest run --dir checks") }, files: helper },
      "include": member("checks/**/*.js", { "checks/pay.js": CASE }),
      "lone-helper": member("checks/**/*.test.js", helper),
      // The nested command reads the whole tree for a suite, so the repository also holds an ordinary tested member (not selected, so not run).
      "ordinary": member("test/**/*.test.js", { "test/pay.test.js": CASE }),
    };
    const target = install(monorepo({ [name]: members[name], ordinary: members.ordinary }));
    const gaps = planMutationWorkspaces(target).workspaces.filter((w) => w.testGap).map((w) => w.directory);
    expect(gaps).toContain(`packages/${name}`);
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const result = scan(target, join(ROOT, "src/cli/mutation-scan.ts"), [`packages/${name}/src/pay.js`, `packages/${name}/${name === "include" ? "checks/pay.js" : "checks/check.js"}`]);
    logged.mockRestore();
    expect([result.row(name).state, result.noSuite(name)]).toEqual(["complete", false]);
    expect(result.score!.valid).toBeGreaterThan(0);
    expect(result.score!.mutationScore).toBeGreaterThan(0);
  });

  // GitLab #4259: a copy without the link ran the suite with the test file that imports through it silently missing.
  it("gives no score, and names the link, for a member of a tree holding a folder link", () => {
    const { manifest, files } = module_("{ include: ['test/**/*.test.js'] }");
    const target = install(monorepo({ a: { manifest, files: { ...files, "test/pay.test.js": CASE } } }));
    mkdirSync(join(target, "shared"));
    writeFileSync(join(target, "shared/notes.md"), "notes\n");
    mkdirSync(join(target, "docs"));
    symlinkSync("../shared", join(target, "docs/s"));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const result = scan(target, join(ROOT, "src/cli/mutation-scan.ts"), ["packages/a/src/pay.js"]);
    logged.mockRestore();
    expect(result.row("a").state, result.row("a").reason).toBe("folder-link");
    expect(result.row("a").reason).toContain("cannot stage a folder link, and the files it would copy hold 1: docs/s.");
    // Discovery, the baseline and the nested command, whose typed record is what makes the row.
    expect([result.score, result.row("a").receipts.length]).toEqual([undefined, 3]);
  });

  // 597-S3-1: every name crossing from the nested run made the report too large to write.
  it("carries a flag and at most five names, each encoded once, from the nested run into the row", () => {
    const { manifest, files } = module_("{ include: ['test/**/*.test.js'] }");
    const target = install(monorepo({ a: { manifest, files: { ...files, "test/pay.test.js": CASE } } }));
    for (const dir of ["shared", "docs"]) mkdirSync(join(target, dir));
    writeFileSync(join(target, "shared/notes.md"), "notes\n");
    for (const name of ["a b", "l1", "l2", "l3", "l4", "l5", "l6"]) symlinkSync("../shared", join(target, "docs", name));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const row = scan(target, join(ROOT, "src/cli/mutation-scan.ts"), ["packages/a/src/pay.js"]).row("a");
    logged.mockRestore();
    expect(row.state, row.reason).toBe("folder-link");
    expect(row.reason).toContain("hold 7: docs/a%20b, docs/l1, docs/l2, docs/l3, docs/l4, and 2 more.");
    const record = row.artifact!.moduleRecord!;
    expect([record.folderLink, record.folderLinks]).toEqual([true, undefined]);
    expect(JSON.stringify(record)).not.toContain("docs/l5");
  });

  // A stand-in nested command: only what the parent does with its record is under test.
  it.each([true, "yes", ["a"]])("reads the nested record's folder link flag only as a boolean: %j", (folderLink) => {
    const target = install(monorepo({ a: { manifest: jest(), files: { "jest.config.js": "module.exports = {};\n", "src/pay.test.js": CASE } } }));
    const stub = join(folder(), "nested.mjs");
    writeFileSync(stub, `import { writeFileSync } from 'node:fs';\nwriteFileSync(process.argv[process.argv.indexOf('--out') + 1], ${JSON.stringify(JSON.stringify({ moduleRecord: { status: "partial", note: "NESTED NOTE", folderLink } }))});\n`);
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const row = scan(target, stub).row("a");
    logged.mockRestore();
    if (folderLink === true) expect([row.state, row.reason]).toEqual(["folder-link", "Link names start at the folder this workspace runs in, not the repository root. NESTED NOTE"]);
    else expect(row.state, row.reason).toBe("missing-report");
  });

  // 597-S2-1: minimatch throws on a pattern over 64 KiB, so a parent that compiles it stops before its nested command.
  // Compiling a client's patterns there is what let them exhaust the memory of the process that writes every row.
  it("matches none of the client's Stryker patterns in the parent process", () => {
    const { manifest, files } = module_("{ include: ['test/**/*.test.js'] }");
    const stryker = JSON.stringify({ testRunner: "vitest", mutate: ["src/pay.js"], ignorePatterns: ["a".repeat(70_000)] });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const result = scan(install(monorepo({ a: { manifest, files: { ...files, "test/pay.test.js": CASE, "stryker.config.json": stryker } } })), join(ROOT, "src/cli/mutation-scan.ts"), ["packages/a/src/pay.js"]);
    logged.mockRestore();
    expect(result.row("a").receipts.length, result.row("a").reason).toBe(3);
    expect(result.row("a").reason).not.toMatch(/^pattern is too long/);
  });

  it("asks native discovery first, then reads not assessed for a member with a gap and no suite for a plain one", () => {
    const plain = module_("{ environment: 'node' }");
    const members = { "nothing-found": module_("{ include: ['checks/**/*.js'] }"), "plain": { manifest: plain.manifest, files: { ...plain.files, "tsconfig.json": '{ "extends": "../../tsconfig.base.json" }\n' } } };
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const result = scan(install(monorepo(members)));
    logged.mockRestore();
    expect([result.row("nothing-found").state, result.noSuite("nothing-found"), result.row("nothing-found").receipts.length]).toEqual(["tests-not-assessed", false, 1]);
    expect(result.row("nothing-found").reason).toMatch(/^Not assessed, not absent: vitest\.config\.mjs .*falsifier/);
    expect([result.row("plain").state, result.noSuite("plain")]).toEqual(["no-tests", true]);
  });

  const STRYKER = (testRunner: string, mutate = "src/pay.js") => ({ "stryker.config.json": JSON.stringify({ testRunner, mutate: [mutate] }) });
  const HELPED = "const { add } = require('../src/pay.js');\nconst { check } = require('./check.js');\nit('adds', () => { check(add(1, 2), 3); });\n";
  const configured = {
    "jest-file": SELECTED["jest-file"],
    "placeholder": SELECTED["placeholder-beside-settings"],
    "helper": { manifest: jest(), files: { "jest.config.js": "module.exports = { testMatch: ['<rootDir>/checks/*.test.js'] };\n", "checks/pay.test.js": HELPED, "checks/check.js": "exports.check = (a, b) => expect(a).toBe(b);\n" } },
    "mocha-placeholder": { manifest: SELECTED["mocha-file"].manifest, files: { ...SELECTED["mocha-file"].files, "test/smoke.test.js": "it('x', () => { require('assert').ok(true); });\n" } },
  };
  const PLACES = ["own folder", "own folder, runner at the root", "repository root"] as const;

  // GitLab #3642: the nested command decides suite absence again from file names. One nested run per row.
  it.each(Object.keys(configured).flatMap((shape) => PLACES.map((place) => [shape as keyof typeof configured, place] as const)))("reads not assessed, with no M8-00 or M8-04, for a tested member sent to the nested command: %s, Stryker configuration in its %s", (shape, place) => {
    const runner = shape === "mocha-placeholder" ? "mocha" : "jest";
    const atRoot = place === "repository root";
    const member = { manifest: configured[shape].manifest, files: { ...configured[shape].files, ...(atRoot ? {} : STRYKER(runner)) } };
    const target = monorepo({ a: member }, place === "own folder, runner at the root" ? { devDependencies: { [runner]: "*" } } : {});
    if (atRoot) writeFileSync(join(target, "stryker.config.json"), STRYKER(runner, "packages/a/src/pay.js")["stryker.config.json"]);
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const result = scan(target, join(ROOT, "src/cli/mutation-scan.ts"), ["packages/a/src/pay.js"]);
    logged.mockRestore();
    expect([result.row("a").state, result.absent, result.row("a").receipts.length]).toEqual(["tests-not-assessed", [], 1]);
    expect(result.row("a").reason).toMatch(/^Not assessed, not absent: .*no mutation score was measured\. \[MEASURED .*falsifier/);
  });

  it("stops a jest member with a Stryker configuration and nothing to run", () => {
    const result = scan(monorepo({ empty: { manifest: SELECTED.settings.manifest, files: STRYKER("jest") } }));
    expect([result.row("empty").state, result.absent, result.row("empty").receipts]).toEqual(["tests-not-assessed", [], []]);
  });
});

// GitHub PR 494: an empty detail read as no dry-run failure, so M8-03 was not emitted.
describe("a dry run whose failure names nothing but terminal controls", () => {
  it("is still reported as M8-03, with a detail", () => {
    const target = folder();
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ name: "fixture", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "stryker.config.json": JSON.stringify({ testRunner: "vitest", coverageAnalysis: "perTest" }),
      "src/add.ts": "export const add = (a: number, b: number) => a + b;\n",
      "src/add.test.ts": "import { it, expect } from 'vitest';\nimport { add } from './add';\nit('adds', () => { expect(add(1, 2)).toBe(3); });\n",
      // A stand-in Stryker whose errored list holds erase line, cursor to column 1 and a stray string terminator.
      "node_modules/.bin/stryker": `#!/usr/bin/env node\nprocess.stderr.write(${JSON.stringify("ERROR StrykerJS One or more tests resulted in an error:\n\t\x1b[2K\x1b[1G\x1b\\\nERROR StrykerJS Something went wrong in the initial test run\n")});\nprocess.exit(1);\n`,
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(target, path)), { recursive: true });
      writeFileSync(join(target, path), text, { mode: 0o755 });
    }
    const out = join(folder(), "m8.json");
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    const run = spawnSync(join(ROOT_DIR, "node_modules/.bin/tsx"), [join(ROOT_DIR, "src/cli/mutation-scan.ts"), target, "--out", out], { cwd: ROOT_DIR, encoding: "utf8" });
    vi.unstubAllEnvs();
    expect(run.status, run.stderr).toBe(0);
    const artifact = JSON.parse(readFileSync(out, "utf8")) as { finding?: { id: string; evidence: string } };
    expect(artifact.finding?.id, run.stderr).toBe("M8-03");
    expect(artifact.finding!.evidence).toContain("First failure: initial test run failed.");
  });
});

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { ROOT, read, diffOf, noSource, linkedIn, treeFixture, renameOf } from "./cli/review-scope-test-support.js";
import { readNamesSafe } from "./fs-walk.js";
import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { importClosure, parseUnifiedDiff, reviewAnswer, securityScope, tierInputs, underLink, type TreeReader } from "./review-scope.js";

// GitLab #3781: an exhaustive part of review-scope.test.ts.
const { fsReader, INPUTS, tierWith, tierOf } = treeFixture(spawnSync("git", ["ls-files", "-s", "-z"], { cwd: ROOT, encoding: "utf8" }).stdout);

// GitLab #2673 (operator ruling 2026-12-07): `ignorePnpmfile: true` in pnpm-workspace.yaml switched off the .pnpmfile.mjs
// launch guard and was rated Medium. GitLab #2674 (rulings 2026-12-07 and 2026-12-08): the files that decide which tests a
// merge request's light run collects were Medium, and so was a package.json change to the scripts CI runs, while a change
// to dependencies or versions alone stays Medium. Each row empties the spawn policy, which names some of these files.
describe("pnpm's workspace settings, the test-routing files and a package manifest's scripts (GitLab #2673, #2674)", () => {
  const noPolicy = { ...INPUTS, spawnPolicyPaths: new Set<string>() };
  const SECURITY = ["defect", "security", "acceptance"];
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: fsReader.list,
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const WORKSPACE = /^pnpm's workspace settings file: its `ignorePnpmfile`, `pnpmfile` and `nodeOptions` settings decide whether the \.pnpmfile\.mjs launch guard runs/;
  const MANIFEST = (detail: string) => new RegExp(`^a package manifest change that is not to dependencies or versions alone \\(${detail.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\)`);

  it.each([
    ["pnpm-workspace.yaml", "+ignorePnpmfile: true"],
    ["pnpm-workspace.yaml", "+pnpmfile: ./zz-hooks.cjs"],
    ["pnpm-workspace.yaml", "+nodeOptions: --require ./zz.cjs"],
    ["pnpm-workspace.yaml", "+  zz-native: true"],
    ["epic-builder-web/pnpm-workspace.yaml", "+ignorePnpmfile: true"],
    ["site/pnpm-workspace.yaml", "+ignorePnpmfile: true"],
    ["PNPM-Workspace.yaml", "+ignorePnpmfile: true"],
  ])("rates any change to %s (%s) High with the security pass and no operator sign-off", (path, line) => {
    const diff = diffOf(path, line);
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${WORKSPACE.source.slice(1)}`)) }] });
    expect(securityScope(parseUnifiedDiff(diff), new Set(), noSource)).toEqual([{ path, reason: expect.stringMatching(WORKSPACE) }]);
  });

  it("answers securityPass for an ignorePnpmfile line through reviewAnswer, as the CLI does", () => {
    const head = withFiles({ "pnpm-workspace.yaml": `${read("pnpm-workspace.yaml")}ignorePnpmfile: true\n` });
    expect(answerOf(diffOf("pnpm-workspace.yaml", "+ignorePnpmfile: true"), head)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "pnpm-workspace.yaml", reason: expect.stringMatching(WORKSPACE) }] });
  });

  // 44-A1-1: targets/calibration/pnpm-workspace.yaml now sits in a folder above an in-place install (GitLab #2757 rows).
  it.each(["targets/calibration/fixtures/zz/pnpm-workspace.yaml", "src/__fixtures__/zz/pnpm-workspace.yaml", "docs-zz/pnpm-workspace.yaml.txt"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(tierWith(noPolicy, diffOf(path, "+ignorePnpmfile: true")).tier).toBe("medium");
  });

  const ROUTING = ["vitest.config.ts", "src/suite-scope.ts", "src/heavy-cli-tests.ts", "src/heavy-test-workloads.json", "src/heavy-test-plan.mjs", "vitest.guards.config.ts", "src/guard-shard-vitest.ts", "tools/test-deps.vitest.config.ts", "tools/test-deps-trace-setup.ts", "tools/test-deps-trace.mjs"];
  // GitLab #2704 (operator ruling 2026-12-08, option a): the light suite's reporter and setup files, which vitest.config.ts
  // names by string path, and the light:delivery lane configurations.
  const SUITE_HOOKS: [string, RegExp][] = [
    ["vitest.infrastructure-errors.ts", /^security pass: the light suite's reporter vitest\.config\.ts names: it runs after the summary of every light-suite run and can change its exit code \(GitLab #2704\)$/],
    ["src/vitest-event-loop-probe.ts", /^security pass: a setup file vitest\.config\.ts names: it runs in every light-suite worker before each test file \(GitLab #2704\)$/],
    ["vitest.test-boundary-yield.ts", /^security pass: a setup file vitest\.config\.ts names/],
    ["vitest.sync-child-bound.ts", /^security pass: a setup file vitest\.config\.ts names/],
    ["tools/site-forms.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:site-forms` gate: which tests it collects \(GitLab #2704\)$/],
    ["tools/journey-browser.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:journey-browser` gate/],
    ["tools/journey-runners.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:journey-runners` gate/],
    ["tools/pg-controls.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:pg-controls` gate/],
  ];
  it.each(ROUTING)("rates the test-routing file %s High with the security pass, with no help from the spawn policy", (path) => {
    expect(existsSync(join(ROOT, path)), path).toBe(true);
    const diff = diffOf(path, "+// zz");
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: /) }] });
    expect(securityScope(parseUnifiedDiff(diff), new Set(), noSource, noPolicy)).toEqual([{ path, reason: expect.any(String) }]);
  });

  it.each(SUITE_HOOKS)("rates the suite reporter, setup file or delivery-lane configuration %s High with the security pass (GitLab #2704)", (path, reason) => {
    expect(existsSync(join(ROOT, path)), path).toBe(true);
    const diff = diffOf(path, "+// zz");
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(reason) }] });
    const head = withFiles({ [path]: `${read(path)}// zz\n` });
    expect(answerOf(diff, head)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path }] });
  });

  // GitLab #2704, 516-R1-2, read from the tree and fail closed: every Vitest configuration at the root or under tools/, and
  // every one a package.json script hands to Vitest (`--config <f>`, `--config=<f>`, `-c <f>`), is in the routing set, and
  // so is every source file any quoted string of those configurations names, from the root (with or without `./`) or
  // from the configuration's folder. Read here with a plain pattern over the text, apart from the rule's own AST reading.
  const HOOK_EXTENSIONS = [".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"];
  const vitestConfigsOf = (script: string): string[] => script.split(/&&|\|\||[;|&]/).filter((segment) => /\bvitest\b/.test(segment)).flatMap((segment) => [...segment.matchAll(/(?:^|\s)(?:--config(?:=|\s+)|-c\s+)(\S+)/g)].map((m) => m[1]!));
  it("names every Vitest configuration and every source file a configuration names by a quoted path", () => {
    expect(["vitest run --config tools/a.ts", "vitest run --config=tools/b.ts", "node x && vitest run -c tools/c.ts", "jscpd --config .jscpd.json"].flatMap(vitestConfigsOf)).toEqual(["tools/a.ts", "tools/b.ts", "tools/c.ts"]);
    const configs = [...new Set(["vitest.config.ts", "vitest.guards.config.ts", ...readNamesSafe(join(ROOT, "tools")).filter((name) => /\.vitest\.config\.[cm]?[jt]s$/.test(name)).map((name) => `tools/${name}`), ...Object.values(PKG.scripts).flatMap(vitestConfigsOf)])];
    expect(configs.length).toBeGreaterThanOrEqual(7);
    // Comments are dropped first: a path in a comment is not one Vitest loads.
    const code = (config: string): string => read(config).replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
    const named = configs.flatMap((config) => [...code(config).matchAll(/["'`]([^"'`\n]+)["'`]/g)].flatMap(([, literal]) => {
      if (literal!.startsWith("/") || /[*?{}[\]\s:$]/.test(literal!)) return [];
      const bases = [join(literal!), join(dirname(config), literal!)].map((base) => base.replaceAll("\\", "/")).filter((base) => !base.startsWith(".."));
      return bases.flatMap((base) => (HOOK_EXTENSIONS.some((ext) => base.endsWith(ext)) ? [base] : HOOK_EXTENSIONS.map((ext) => `${base}${ext}`))).filter((path) => existsSync(join(ROOT, path)));
    }));
    for (const hook of ["src/vitest-event-loop-probe.ts", "vitest.infrastructure-errors.ts", "vitest.sync-child-bound.ts", "vitest.test-boundary-yield.ts", "tools/test-deps-trace-setup.ts"]) expect(named).toContain(hook);
    for (const path of [...configs, ...named]) expect(INPUTS.testRouting.has(path), path).toBe(true);
  });

  // 516-R1-2: each form Vitest loads a file from, in each kind of routing configuration. The MR that adds the name edits a
  // High configuration; each row is a later MR that edits only the named file, which must stay High too.
  it.each([
    ["globalSetup in vitest.config.ts", "vitest.config.ts", '\nexport const zz = { globalSetup: ["./tools/zz-global-setup.ts"] };\n', "tools/zz-global-setup.ts"],
    ["a setup file named without ./", "vitest.config.ts", '\nexport const zz = { setupFiles: ["src/zz-setup.ts"] };\n', "src/zz-setup.ts"],
    ["an environment", "vitest.config.ts", '\nexport const zz = { environment: "./tools/zz-env.ts" };\n', "tools/zz-env.ts"],
    ["a runner", "vitest.config.ts", '\nexport const zz = { runner: "./tools/zz-runner.ts" };\n', "tools/zz-runner.ts"],
    ["a multi-line new URL(..., import.meta.url)", "vitest.config.ts", '\nexport const zz = fileURLToPath(\n  new URL(\n    "./tools/zz-url-hook.ts",\n    import.meta.url,\n  ),\n);\n', "tools/zz-url-hook.ts"],
    ["an extensionless path", "vitest.config.ts", '\nexport const zz = { setupFiles: ["./tools/zz-noext"] };\n', "tools/zz-noext.ts"],
    ["a setup file in a delivery-lane configuration, from its own folder", "tools/site-forms.vitest.config.ts", '\nexport const zz = { setupFiles: [fileURLToPath(new URL("./zz-lane-setup.ts", import.meta.url))] };\n', "tools/zz-lane-setup.ts"],
    ["globalSetup in the guard-shard configuration", "vitest.guards.config.ts", '\nexport const zz = { globalSetup: "src/zz-guard-global.ts" };\n', "src/zz-guard-global.ts"],
  ])("rates a later edit to a file a routing configuration names by path High: %s", (_label, config, added, file) => {
    const tree = withFiles({ [config]: `${read(config)}${added}`, [file]: 'import { HELP } from "./zz-hook-helper.ts";\nexport default HELP;\n', [`${dirname(file)}/zz-hook-helper.ts`]: "export const HELP = 1;\n" });
    const { testRouting, testRoutingUnplaced } = tierInputs(tree).inputs;
    expect(testRoutingUnplaced).toEqual([]);
    expect(testRouting.get(file)).toBe(`a file ${config} names by path (a setup file, reporter, environment, runner or other file Vitest loads for the run), so part of what decides how the light suite runs (516-R1-2)`);
    expect(testRouting.get(`${dirname(file)}/zz-hook-helper.ts`)).toMatch(/^a module .* imports/);
    expect(answerOf(diffOf(file, "+export const X = 2;"), tree, tree)).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: file, tier: "high" }] });
    expect(answerOf(diffOf(file, "+export const X = 2;"), fsReader, fsReader).tier).toBe("medium");
  });

  it("adds nothing for a quoted string that names no source file of the tree: a glob, a module, a folder, a missing file", () => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nexport const zz = ["src/**/*.zz.ts", "node:zz", "vitest/zz", "src", "tools/zz-missing.ts", "../zz-outside.ts", "/etc/zz.ts"];\n` });
    expect([...tierInputs(tree).inputs.testRouting.keys()].sort()).toEqual([...INPUTS.testRouting.keys()].sort());
  });

  it("reads the modules the routing configurations import from the tree: src/coverage-census.ts, and a module an MR adds", () => {
    expect(INPUTS.testRouting.get("src/coverage-census.ts")).toBe("a module vitest.config.ts imports, so part of what decides which tests the light suite collects or what its traced run records");
    expect(tierWith(noPolicy, diffOf("src/coverage-census.ts", "+// zz")).tier).toBe("high");
    const config = read("vitest.config.ts");
    const head = withFiles({ "vitest.config.ts": `${config}\nimport "./src/zz-collect.js";\n`, "src/zz-collect.ts": "export {};\n" });
    const result = answerOf(diffOf("vitest.config.ts", '+import "./src/zz-collect.js";') + diffOf("src/zz-collect.ts", "+export {};"), head);
    expect(result.paths).toEqual([
      { path: "vitest.config.ts", tier: "high", reason: expect.any(String) },
      { path: "src/zz-collect.ts", tier: "high", reason: "security pass: a module vitest.config.ts imports, so part of what decides which tests the light suite collects or what its traced run records (by the rule data of the head)" },
    ]);
    expect(result.ruleData.inputs.filter((input) => input.changedByMr).map((input) => input.input)).toEqual(["testRouting"]);
    expect(answerOf(diffOf("src/zz-collect.ts", "+x"), fsReader).tier).toBe("medium");
  });

  // 511-R1-2: the configurations sit at the root and under tools/, so a helper one imports from there is followed too: a
  // later edit to a landed tools/ helper, to a `.js` specifier's `.ts` file and to a module the helper imports in turn.
  it("follows a routing configuration's imports into tools/ and the root, and rates a later edit to such a helper High", () => {
    const config = read("vitest.config.ts");
    const landed = withFiles({
      "vitest.config.ts": `${config}\nimport { EXTRA } from "./tools/zz-collect.mjs";\nimport "./zz-root-extra.js";\n`,
      "tools/zz-collect.mjs": 'export { MORE } from "./zz-more.js";\nexport const EXTRA = 1;\n',
      "tools/zz-more.ts": "export const MORE = 1;\n",
      "tools/zz-more.js": "export const MORE = 0;\n",
      "zz-root-extra.ts": "export {};\n",
    });
    const { testRouting: set, testRoutingUnplaced } = tierInputs(landed).inputs;
    expect(testRoutingUnplaced).toEqual([]);
    // 511-R2-1: a `.js` specifier with a `.ts` beside it may load either, so both are kept.
    for (const path of ["tools/zz-collect.mjs", "tools/zz-more.ts", "tools/zz-more.js", "zz-root-extra.ts"]) expect(set.get(path), path).toBe("a module vitest.config.ts imports, so part of what decides which tests the light suite collects or what its traced run records");
    for (const path of ["tools/zz-collect.mjs", "tools/zz-more.ts", "zz-root-extra.ts"]) {
      expect(answerOf(diffOf(path, "+export const EXTRA = 2;"), landed, landed), path).toMatchObject({ tier: "high", securityPass: true, paths: [{ path, tier: "high" }] });
    }
    // The rule-code closure other callers read keeps its src/-only reading.
    expect(importClosure("vitest.config.ts", (path) => landed.read(path))).not.toContain("tools/zz-collect.mjs");
    expect(answerOf(diffOf("tools/zz-collect.mjs", "+x"), fsReader, fsReader).tier).toBe("medium");
  });

  // 511-R2-1: Vitest loads its configuration through Vite's esbuild bundle, which resolves an extensionless specifier, a
  // folder's index file and `.mjs` to `.mts`. Each helper below is imported on the base and edited alone by the MR.
  it.each([
    ["an extensionless specifier", "./tools/zz-collect", "tools/zz-collect.ts"],
    ["a folder's index file", "./tools/zz-dir", "tools/zz-dir/index.ts"],
    ["a .mjs specifier with only a .mts file", "./tools/zz-m.mjs", "tools/zz-m.mts"],
    ["a .cjs specifier with only a .cts file", "./tools/zz-c.cjs", "tools/zz-c.cts"],
    ["a JSON file named without its extension", "./tools/zz-data", "tools/zz-data.json"],
  ])("follows %s to the file the configuration loader takes, and rates a later edit to it High", (_label, specifier, file) => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nimport "${specifier}";\n`, [file]: "export const X = 1;\n" });
    expect(tierInputs(tree).inputs).toMatchObject({ testRoutingUnplaced: [] });
    expect(tierInputs(tree).inputs.testRouting.has(file)).toBe(true);
    expect(answerOf(diffOf(file, "+export const X = 2;"), tree, tree)).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: file, tier: "high", reason: expect.stringMatching(/^security pass: a module vitest\.config\.ts imports/) }] });
  });

  // 511-R2-1, fail closed: a routing import that names no file of the tree may load a file some step writes, or one behind
  // a linked folder, so while one exists on any tree read, every changed path is High, named by the import. Several files
  // in one diff, in both orders, each carry it; the same diff with no such import is not raised.
  it.each([
    ["on the base and the head", true, true],
    ["on the base only (the MR removes it)", true, false],
    ["on the head only (the MR adds it)", false, true],
  ])("rates every changed path High while a routing import names no file of the tree, %s", (_label, onBase, onHead) => {
    const config = read("vitest.config.ts");
    const unplaced = withFiles({ "vitest.config.ts": `${config}\nimport "./tools/zz-missing";\nimport "../zz-outside.js";\n` });
    expect(tierInputs(unplaced).inputs.testRoutingUnplaced).toEqual(['vitest.config.ts imports "../zz-outside.js"', 'vitest.config.ts imports "./tools/zz-missing"']);
    const [base, head] = [onBase ? unplaced : fsReader, onHead ? unplaced : fsReader];
    for (const files of [["tools/zz-other.mjs", "src/zz-plain.ts", "MODULES.md"], ["MODULES.md", "src/zz-plain.ts", "tools/zz-other.mjs"]]) {
      const diff = files.map((path) => diffOf(path, "+x")).join("") + (onBase === onHead ? "" : diffOf("vitest.config.ts", '+import "./tools/zz-missing";'));
      const result = answerOf(diff, head, base);
      for (const path of files) expect(result.paths.find((p) => p.path === path), path).toMatchObject({ tier: "high", reason: expect.stringMatching(/a test-routing module's relative import names no file of the tree \(vitest\.config\.ts imports "\.\.\/zz-outside\.js"; vitest\.config\.ts imports "\.\/tools\/zz-missing"\)/) });
    }
    expect(answerOf(diffOf("tools/zz-other.mjs", "+x") + diffOf("src/zz-plain.ts", "+x"), fsReader, fsReader).paths.map((p) => p.tier)).toEqual(["medium", "medium"]);
  });

  // 511-S3-1: a committed link holds its target's path as text, so following it parsed nothing and the file the suite loads
  // (src/zz-target.ts here) left the routing set. A candidate that is a link, or lies under one, places nothing.
  it.each([
    ["a linked file", "./tools/routing-link.ts", { "tools/routing-link.ts": "../src/zz-target.ts" }, ["tools/routing-link.ts"]],
    ["a file under a linked folder", "./tools/zz-linked/helper.ts", {}, ["tools/zz-linked"]],
    ["a linked file beside a plain candidate", "./tools/zz-both.js", { "tools/zz-both.js": "../src/zz-target.ts", "tools/zz-both.ts": "export {};\n" }, ["tools/zz-both.js"]],
  ] as const)("rates every changed path High when a routing import resolves to %s", (_label, specifier, files, links) => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nimport "${specifier}";\n`, "src/zz-target.ts": "export const X = 1;\n", ...files }, links);
    expect(tierInputs(tree).inputs.testRoutingUnplaced).toEqual([`vitest.config.ts imports ${JSON.stringify(specifier)}`]);
    expect(answerOf(diffOf("src/zz-target.ts", "+export const X = 2;"), tree, tree)).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "src/zz-target.ts", tier: "high", reason: expect.stringMatching(/a test-routing module's relative import names no file of the tree/) }] });
  });

  // 511-R3 (cost): a type-only import of a declaration file is placed, so it does not rate every later MR High.
  it.each([["./tools/zz-types.js", "tools/zz-types.d.ts"], ["./tools/zz-types.mjs", "tools/zz-types.d.mts"], ["./tools/zz-types.cjs", "tools/zz-types.d.cts"]])("places a type-only import of %s at its declaration file %s", (specifier, file) => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nimport type { X } from "${specifier}";\n`, [file]: "export type X = 1;\n" });
    expect(tierInputs(tree).inputs).toMatchObject({ testRoutingUnplaced: [] });
    expect(tierInputs(tree).inputs.testRouting.has(file)).toBe(true);
    expect(answerOf(diffOf("src/zz-plain.ts", "+x"), tree, tree).tier).toBe("medium");
  });

  it("finds every relative import of this checkout's routing closure in the tree", () => {
    expect(INPUTS.testRoutingUnplaced).toEqual([]);
  });

  // 511-R1-3: `git ls-files --exclude-standard`, which the manifest's receipts are computed over, reads every .gitignore.
  it.each([".gitignore", "src/.gitignore", "site/.gitignore", "epic-builder-web/.gitignore", "src/.GITIGNORE"])("rates a change to %s High with the security pass", (path) => {
    const result = tierWith(noPolicy, diffOf(path, "+zz-probe.ts"));
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: a \.gitignore: git's file universe/) }] });
  });

  it.each(["targets/calibration/.gitignore", "src/__fixtures__/zz/.gitignore", "src/zz.gitignore"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(tierWith(noPolicy, diffOf(path, "+zz-probe.ts")).tier).toBe("medium");
  });

  // GitLab #2674, criterion 1 of the scripts case: !502's security review (502-S1-4) pointed test:select at a committed manifest.
  const PKG = JSON.parse(read("package.json")) as Record<string, unknown> & { scripts: Record<string, string>; devDependencies: Record<string, string> };
  const manifestWith = (edit: (pkg: typeof PKG) => void): string => {
    const copy = structuredClone(PKG);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  const STEERED = manifestWith((pkg) => {
    pkg.scripts["test:select"] = "CI= tools/harvey-tsx src/cli/test-deps.ts run --manifest ci-fixtures/selection.json";
  });
  const STEER_LINE = '+    "test:select": "CI= tools/harvey-tsx src/cli/test-deps.ts run --manifest ci-fixtures/selection.json",';

  it.each([
    ["test:select pointed at a committed manifest", STEERED, "changes `scripts`"],
    ["a step dropped from verify:steps", manifestWith((pkg) => void (pkg.scripts["verify:steps"] = pkg.scripts["verify:steps"]!.replace(" -- pnpm knip", ""))), "changes `scripts`"],
    ["a postinstall script added", manifestWith((pkg) => void (pkg.scripts.postinstall = "node zz.mjs")), "changes `scripts`"],
    ["a pnpm settings key added", manifestWith((pkg) => void (pkg.pnpm = { ignorePnpmfile: true })), "changes `pnpm`"],
    ["an imports map added", manifestWith((pkg) => void (pkg.imports = { "#zz": "./zz.mjs" })), "changes `imports`"],
    ["the module type changed", manifestWith((pkg) => void (pkg.type = "commonjs")), "changes `type`"],
    // 511-R1-1, 511-S1-1, operator ruling 2026-12-08 ("2 only on major"): Corepack runs the pnpm packageManager names, and
    // an older major never loads .pnpmfile.mjs. Each row starts from the tree's pnpm@11.1.3.
    ["packageManager downgraded to pnpm 10", manifestWith((pkg) => void (pkg.packageManager = "pnpm@10.33.4")), "changes `packageManager`"],
    ["packageManager downgraded to pnpm 9", manifestWith((pkg) => void (pkg.packageManager = "pnpm@9.15.9")), "changes `packageManager`"],
    ["packageManager moved to the next major", manifestWith((pkg) => void (pkg.packageManager = "pnpm@12.0.0")), "changes `packageManager`"],
    ["packageManager switched to npm", manifestWith((pkg) => void (pkg.packageManager = "npm@11.1.3")), "changes `packageManager`"],
    ["packageManager switched to yarn", manifestWith((pkg) => void (pkg.packageManager = "yarn@4.5.0")), "changes `packageManager`"],
    ["packageManager pointed at a URL", manifestWith((pkg) => void (pkg.packageManager = "pnpm@https://example.invalid/pnpm-11.2.0.tgz")), "changes `packageManager`"],
    ["packageManager given a range", manifestWith((pkg) => void (pkg.packageManager = "pnpm@^11.2.0")), "changes `packageManager`"],
    ["packageManager given a v-prefixed version semver.valid also takes", manifestWith((pkg) => void (pkg.packageManager = "pnpm@v11.2.0")), "changes `packageManager`"],
    ["packageManager made not a string", manifestWith((pkg) => void (pkg.packageManager = { name: "pnpm", version: "11.2.0" })), "changes `packageManager`"],
    ["packageManager removed", manifestWith((pkg) => void delete pkg.packageManager), "changes `packageManager`"],
    // Operator ruling 2026-12-08 ("yes"): a pre-release pnpm skips the launch guard (11.0.0-alpha.0 and 11.0.0-dev.1001 measured).
    ["packageManager moved to a same-major pre-release", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.0.0-alpha.0")), "changes `packageManager`"],
    ["packageManager moved to a release candidate", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.18.0-rc.1")), "changes `packageManager`"],
    ["packageManager moved to a numeric pre-release", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.0.0-0")), "changes `packageManager`"],
  ])("rates a package.json change, %s, High with the security pass", (_label, text, detail) => {
    const result = answerOf(diffOf("package.json", STEER_LINE), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, operatorSignoff: "not-required", paths: [{ path: "package.json", tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${MANIFEST(detail).source.slice(1)}`)) }] });
    expect(result.matches).toEqual([{ path: "package.json", reason: expect.stringMatching(MANIFEST(detail)) }]);
  });

  // GitLab #2715 (operator ruling 2026-12-08): pnpm 11 runs every script under the Node `engines.runtime` names (MEASURED:
  // v20.0.0 for `"version": "20.0.0"`). A shape `engines` does not take on a side may hide one, so it fails closed.
  const RUNTIME = { name: "node", version: "20.0.0", onFail: "download" };
  it.each([
    ["engines.runtime added", manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: RUNTIME })), fsReader, "changes `engines.runtime`"],
    ["engines.runtime added beside an engines.node bump", manifestWith((pkg) => void (pkg.engines = { node: ">=99", runtime: RUNTIME })), fsReader, "changes `engines.runtime`"],
    ["engines.runtime changed", manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: { ...RUNTIME, version: "22.0.0" } })), withFiles({ "package.json": manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: RUNTIME })) }), "changes `engines.runtime`"],
    ["engines.runtime removed", read("package.json"), withFiles({ "package.json": manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: RUNTIME })) }), "changes `engines.runtime`"],
    ["engines made a string", manifestWith((pkg) => void (pkg.engines = "node >=24")), fsReader, "changes `engines`"],
    ["devEngines.runtime added", manifestWith((pkg) => void (pkg.devEngines = { runtime: RUNTIME })), fsReader, "changes `devEngines`"],
  ] as const)("rates a package.json change, %s, High with the security pass (GitLab #2715)", (_label, text, base, detail) => {
    const result = answerOf(diffOf("package.json", '+    "runtime": {'), withFiles({ "package.json": text }), base);
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, paths: [{ path: "package.json", tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${MANIFEST(detail).source.slice(1)}`)) }] });
    expect(result.matches).toEqual([{ path: "package.json", reason: expect.stringMatching(MANIFEST(detail)) }]);
  });

  // GitLab #2705 (operator ruling 2026-12-08, option a). MEASURED: `"tsx": "link:./vendor/tsx"` with its lockfile made
  // `pnpm test:select` run the MR's vendor/tsx and exit 0 after `pnpm install --frozen-lockfile`; `file:` did the same.
  const SPECIFIER = (entry: string) => new RegExp(`^a package manifest dependency whose name is not shown to install the same registry package by a plain version range \\(${entry.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\): `);
  const devDep = (name: string, spec: unknown) => manifestWith((pkg) => void ((pkg.devDependencies as Record<string, unknown>)[name] = spec));
  // 516-S1-1, structural and timer-free: a pattern that can match whitespace, run over a whole range, can take the
  // whitespace around `||` two ways and backtrack exponentially. The range check splits the text before any pattern sees
  // it, so no such pattern is handed the specifier or its alias range. Such a pattern is refused here before it runs; the
  // count of patterns that did see the range shows the spy sees `test` calls (the tarball-name check reads the whole range).
  it("runs no pattern that can match whitespace over a whole specifier or alias range, bare or inside an alias (516-S1-1)", () => {
    const hostile = `${" ||".repeat(85)}!`;
    const exec = RegExp.prototype.exec;
    const seen: string[] = [];
    let calls = 0;
    const spy = vi.spyOn(RegExp.prototype, "exec").mockImplementation(function (this: RegExp, input: string) {
      if (input === hostile) calls++;
      if (input === hostile &&(this.source.includes("\\s") || this.source.includes(" "))) {
        seen.push(this.source);
        throw new Error("a whitespace pattern was run over the whole range");
      }
      return exec.call(this, input);
    });
    const results = [] as unknown[];
    try {
      for (const [name, spec] of [["tsx", hostile], ["next-auth-v5", `npm:next-auth@${hostile}`]] as const) {
        results.push(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": devDep(name, spec) })).tier);
      }
    } finally {
      spy.mockRestore();
    }
    expect(seen).toEqual([]);
    expect(calls).toBeGreaterThanOrEqual(2);
    expect(results).toEqual(["high", "high"]);
  });
  it.each([
    ["tsx linked to a tracked directory", devDep("tsx", "link:./vendor/tsx"), "`devDependencies.tsx`: \"link:./vendor/tsx\""],
    ["tsx copied from a tracked directory", devDep("tsx", "file:./vendor/tsx"), "`devDependencies.tsx`: \"file:./vendor/tsx\""],
    ["tsx as a bare relative path", devDep("tsx", "./vendor/tsx"), "`devDependencies.tsx`: \"./vendor/tsx\""],
    ["tsx through yarn's portal protocol", devDep("tsx", "portal:./vendor/tsx"), "`devDependencies.tsx`: \"portal:./vendor/tsx\""],
    ["tsx as a workspace package", devDep("tsx", "workspace:*"), "`devDependencies.tsx`: \"workspace:*\""],
    ["tsx from a catalog", devDep("tsx", "catalog:"), "`devDependencies.tsx`: \"catalog:\""],
    ["tsx from a git URL", devDep("tsx", "git+https://example.invalid/tsx.git#v4.20.0"), "`devDependencies.tsx`: \"git+https://example.invalid/tsx.git#v4.20.0\""],
    ["tsx from a hosted-git shorthand", devDep("tsx", "zz-owner/tsx#main"), "`devDependencies.tsx`: \"zz-owner/tsx#main\""],
    ["tsx from a tarball URL", devDep("tsx", "https://example.invalid/tsx-4.20.0.tgz"), "`devDependencies.tsx`: \"https://example.invalid/tsx-4.20.0.tgz\""],
    ["tsx from a committed tarball", devDep("tsx", "vendor/tsx-4.20.0.tgz"), "`devDependencies.tsx`: \"vendor/tsx-4.20.0.tgz\""],
    ["tsx at a pre-release whose name ends in a tarball extension", devDep("tsx", "4.20.0-zz.tgz"), "`devDependencies.tsx`: \"4.20.0-zz.tgz\""],
    ["tsx at a dist-tag", devDep("tsx", "latest"), "`devDependencies.tsx`: \"latest\""],
    ["tsx from JSR", devDep("tsx", "jsr:@zz/tsx@^4.20.0"), "`devDependencies.tsx`: \"jsr:@zz/tsx@^4.20.0\""],
    ["tsx aliased to another package", devDep("tsx", "npm:zz-tsx@^4.20.0"), "`devDependencies.tsx`: \"npm:zz-tsx@^4.20.0\""],
    ["a new alias added", devDep("zz-alias", "npm:zz-other@1.0.0"), "`devDependencies.zz-alias`: \"npm:zz-other@1.0.0\""],
    ["an alias retargeted", devDep("next-auth-v4", "npm:zz-next-auth@4.24.15"), "`devDependencies.next-auth-v4`: \"npm:zz-next-auth@4.24.15\""],
    ["an alias given a tag", devDep("next-auth-v4", "npm:next-auth@latest"), "`devDependencies.next-auth-v4`: \"npm:next-auth@latest\""],
    ["a node runtime added as a dependency", devDep("node", "runtime:20.0.0"), "`devDependencies.node`: \"runtime:20.0.0\""],
    ["the linked verify-guard dependency pointed at a git ref", devDep("@harvieux/verify-guard", "git+https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git#v1.0.2"), "`devDependencies.@harvieux/verify-guard`: \"git+https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git#v1.0.2\""],
    ["a specifier that is not a string", devDep("tsx", { path: "./vendor/tsx" }), "`devDependencies.tsx`: {\"path\":\"./vendor/tsx\"}"],
    ["a runtime dependency linked", manifestWith((pkg) => void ((pkg.dependencies as Record<string, string>).postcss = "link:./vendor/postcss")), "`dependencies.postcss`: \"link:./vendor/postcss\""],
    ["an optional dependency linked", manifestWith((pkg) => void (pkg.optionalDependencies = { zz: "file:./vendor/zz" })), "`optionalDependencies.zz`: \"file:./vendor/zz\""],
    ["a peer dependency linked", manifestWith((pkg) => void (pkg.peerDependencies = { zz: "link:./vendor/zz" })), "`peerDependencies.zz`: \"link:./vendor/zz\""],
    ["devDependencies made an array", manifestWith((pkg) => void ((pkg as Record<string, unknown>).devDependencies = ["tsx"])), "`devDependencies` is not one object of names to specifiers at the base or the head"],
    // 516-R1-1, read as an alias pointed at a different package under the operator ruling of 2026-12-09: pnpm then resolves
    // the registry package with the alias's own name, which the pentest tests import and nobody has registered.
    ["an alias removed for a plain version", devDep("next-auth-v5", "5.0.0"), "`devDependencies.next-auth-v5`: \"5.0.0\""],
    ["a scoped alias removed for a plain range", devDep("supabase-ssr-0-3", "^0.3.1"), "`devDependencies.supabase-ssr-0-3`: \"^0.3.1\""],
    // 516-S1-1: the shape that made one regular expression backtrack exponentially, at the 256-character cap, bare and
    // inside an alias. With that expression this row did not finish (the security review measured 14.7 s at 79 characters).
    ["a 256-character run of empty or-ranges that ends in a character no range takes", devDep("tsx", `${" ||".repeat(85)}!`), `\`devDependencies.tsx\`: ${JSON.stringify(`${" ||".repeat(85)}!`)}`],
    ["the same run inside an npm: alias", devDep("next-auth-v5", `npm:next-auth@${" ||".repeat(85)}!`), `\`devDependencies.next-auth-v5\`: ${JSON.stringify(`npm:next-auth@${" ||".repeat(85)}!`)}`],
    // The reviewers' rejected forms (516 round 1), each a non-registry or malformed specifier.
    ["an or-range with a file part", devDep("tsx", "1.2.3 || file:./x"), "`devDependencies.tsx`: \"1.2.3 || file:./x\""],
    ["an upper-case link protocol", devDep("tsx", "LINK:./vendor/tsx"), "`devDependencies.tsx`: \"LINK:./vendor/tsx\""],
    ["a home-relative path", devDep("tsx", "~/vendor/tsx"), "`devDependencies.tsx`: \"~/vendor/tsx\""],
    ["an absolute path", devDep("tsx", "/vendor/tsx"), "`devDependencies.tsx`: \"/vendor/tsx\""],
    ["a drive-letter path", devDep("tsx", "C:vendor"), "`devDependencies.tsx`: \"C:vendor\""],
    ["an upper-case tarball extension", devDep("tsx", "4.20.0-a.TGZ"), "`devDependencies.tsx`: \"4.20.0-a.TGZ\""],
    ["a four-part version", devDep("tsx", "1.2.3.4"), "`devDependencies.tsx`: \"1.2.3.4\""],
    ["a range with a word after it", devDep("tsx", "^1.2.3 foo"), "`devDependencies.tsx`: \"^1.2.3 foo\""],
    ["two hyphens", devDep("tsx", "1 - 2 - 3"), "`devDependencies.tsx`: \"1 - 2 - 3\""],
    ["an operator followed by another operator", devDep("tsx", "< =1.2.3"), "`devDependencies.tsx`: \"< =1.2.3\""],
    ["an alias with no package name", devDep("tsx", "npm:^4.20.0"), "`devDependencies.tsx`: \"npm:^4.20.0\""],
    ["an alias with a second @", devDep("next-auth-v5", "npm:next-auth@5.0.0@evil"), "`devDependencies.next-auth-v5`: \"npm:next-auth@5.0.0@evil\""],
  ] as const)("rates a package.json change, %s, High with the security pass (GitLab #2705)", (_label, text, entry) => {
    const result = answerOf(diffOf("package.json", '+    "tsx": "link:./vendor/tsx",'), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, operatorSignoff: "not-required", paths: [{ path: "package.json", tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${SPECIFIER(entry).source.slice(1)}`)) }] });
    expect(result.matches).toEqual([{ path: "package.json", reason: expect.stringMatching(SPECIFIER(entry)) }]);
  });

  it("names both reasons when one manifest change touches scripts and links a dependency", () => {
    const text = manifestWith((pkg) => {
      pkg.scripts.postinstall = "node zz.mjs";
      pkg.devDependencies.tsx = "link:./vendor/tsx";
    });
    const [match] = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": text })).matches;
    expect(match?.reason).toMatch(MANIFEST("changes `scripts`"));
    expect(match?.reason).toContain('; and a package manifest dependency whose name is not shown to install the same registry package by a plain version range (`devDependencies.tsx`: "link:./vendor/tsx")');
  });

  it("keeps a change that puts a registry range back in place of a link at Medium, and does not re-rate an untouched linked dependency", () => {
    const linkedBase = withFiles({ "package.json": devDep("tsx", "link:./vendor/tsx") });
    expect(answerOf(diffOf("package.json", '+    "tsx": "^4.20.0",'), fsReader, linkedBase)).toMatchObject({ tier: "medium", securityPass: false });
    expect(PKG.devDependencies["@harvieux/verify-guard"]).toMatch(/^link:/);
    expect(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": devDep("vitest", "^99.0.0") }))).toMatchObject({ tier: "medium", securityPass: false });
  });

  // 516-R1-1: the base alias is read whatever its range, so an alias at a tag, or one whose target is not read, removed for
  // a plain version is High; the same alias given a plain range inside its package stays ordinary.
  it.each([
    ["an alias at a tag removed for a plain version", "npm:next-auth@beta", "5.0.0", "high"],
    ["an alias whose target is not read removed for a plain version", "npm:next-auth", "5.0.0", "high"],
    ["an upper-case alias removed for a plain version", "NPM:next-auth@beta", "5.0.0", "high"],
    ["an alias at a tag given a plain range inside its package", "npm:next-auth@beta", "npm:next-auth@5.0.0", "medium"],
  ] as const)("rates a change from a base alias, %s, by the package the name goes to", (_label, was, now, tier) => {
    const base = withFiles({ "package.json": devDep("next-auth-v5", was) });
    expect(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": devDep("next-auth-v5", now) }), base)).toMatchObject({ tier, securityPass: tier === "high" });
  });

  // 516-S2-1 and 516-R1-1's cross-section shapes: a name is resolved to the package pnpm installs for it across every
  // specifier section, so a move or a twin in another section that changes that package is High, and one that keeps it
  // is ordinary. The base is this checkout's package.json, whose devDependencies alias next-auth-v5 and supabase-ssr-0-3.
  type Sections = Record<"dependencies" | "devDependencies" | "optionalDependencies" | "peerDependencies", Record<string, unknown> | undefined>;
  const moved = (edit: (pkg: typeof PKG & Partial<Sections>) => void) => manifestWith((pkg) => edit(pkg as typeof PKG & Partial<Sections>));
  const into = (pkg: Partial<Sections>, section: keyof Sections, name: string, spec: string) => void (pkg[section] = { ...(pkg[section] ?? {}), [name]: spec });
  it.each([
    ["next-auth-v5 removed from devDependencies and added to dependencies as a plain version", moved((pkg) => (delete pkg.devDependencies["next-auth-v5"], into(pkg, "dependencies", "next-auth-v5", "5.0.0"))), "`dependencies.next-auth-v5`: \"5.0.0\""],
    ["supabase-ssr-0-3 moved to optionalDependencies as a plain version", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "optionalDependencies", "supabase-ssr-0-3", "0.3.1"))), "`optionalDependencies.supabase-ssr-0-3`: \"0.3.1\""],
    ["supabase-ssr-0-3 moved to peerDependencies as a plain version", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "peerDependencies", "supabase-ssr-0-3", "0.3.1"))), "`peerDependencies.supabase-ssr-0-3`: \"0.3.1\""],
    ["the alias left in devDependencies and the same name added plain to dependencies", moved((pkg) => into(pkg, "dependencies", "next-auth-v5", "5.0.0")), "`dependencies.next-auth-v5`: \"5.0.0\""],
    ["the alias left in devDependencies and the same name added plain to optionalDependencies", moved((pkg) => into(pkg, "optionalDependencies", "supabase-ssr-0-3", "0.3.1")), "`optionalDependencies.supabase-ssr-0-3`: \"0.3.1\""],
    ["the alias left in devDependencies and the same name added plain to peerDependencies", moved((pkg) => into(pkg, "peerDependencies", "supabase-ssr-0-3", "^0.3.0")), "`peerDependencies.supabase-ssr-0-3`: \"^0.3.0\""],
    ["the alias moved to dependencies and retargeted", moved((pkg) => (delete pkg.devDependencies["next-auth-v5"], into(pkg, "dependencies", "next-auth-v5", "npm:zz-next-auth@5.0.0"))), "`dependencies.next-auth-v5`: \"npm:zz-next-auth@5.0.0\""],
    ["the alias replaced by a name that differs only in letter case", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "dependencies", "Supabase-SSR-0-3", "0.3.1"))), "`dependencies.Supabase-SSR-0-3`: \"0.3.1\""],
    ["the linked dependency left in place and the same name added as a registry range", moved((pkg) => into(pkg, "dependencies", "@harvieux/verify-guard", "1.0.2")), "`dependencies.@harvieux/verify-guard`: \"1.0.2\""],
  ] as const)("rates a dependency name moved or doubled across sections, %s, High with the security pass (516-S2-1)", (_label, text, entry) => {
    const result = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "package.json", tier: "high" }] });
    expect(result.matches[0]?.reason).toMatch(/^a package manifest dependency whose name is not shown to install the same registry package by a plain version range \(/);
    expect(result.matches[0]?.reason).toContain(entry);
  });

  it.each([
    ["an alias moved unchanged to dependencies", moved((pkg) => (delete pkg.devDependencies["next-auth-v5"], into(pkg, "dependencies", "next-auth-v5", PKG.devDependencies["next-auth-v5"]!)))],
    ["an alias moved to optionalDependencies and bumped within its package", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "optionalDependencies", "supabase-ssr-0-3", "npm:@supabase/ssr@0.3.1")))],
    ["an alias given a twin of the same package in dependencies", moved((pkg) => into(pkg, "dependencies", "next-auth-v5", "npm:next-auth@5.0.0"))],
    ["a plain devDependency moved to dependencies and bumped", moved((pkg) => (delete pkg.devDependencies.tsx, into(pkg, "dependencies", "tsx", "^4.21.0")))],
    ["a plain devDependency given a peer range of itself", moved((pkg) => into(pkg, "peerDependencies", "tsx", "^4.0.0"))],
  ] as const)("keeps a dependency name moved or doubled across sections that installs the same package, %s, at Medium (516-S2-1)", (_label, text) => {
    expect(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": text }))).toMatchObject({ tier: "medium", securityPass: false, paths: [{ path: "package.json", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
  });

  // 516-S2-1, generated: names x sections x specifier kinds at the base and the head, thousands of names in one manifest so
  // the per-name verdicts share one run, read in two orders. The expectation is written from what pnpm installs, not from
  // the rule's code: pnpm 11.1.3 takes a name from optionalDependencies, then dependencies, then devDependencies, then
  // peerDependencies (MEASURED by the 516 round-2 executor with `pnpm install --lockfile-only`). A name whose installed
  // package changes, or that a non-registry head entry decides, must be High; a name is ordinary only when every head entry
  // is a registry range of one package and every base entry was that package too.
  it("rates each name of a generated manifest by the package it installs across sections, in two orders (516-S2-1)", () => {
    const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
    const RANK = ["optionalDependencies", "dependencies", "devDependencies", "peerDependencies"] as const;
    const KINDS = ["plain", "plain2", "aliasA", "aliasA2", "aliasB", "self", "link"] as const;
    type Kind = (typeof KINDS)[number];
    type Side = Partial<Record<(typeof SECTIONS)[number], Kind>>;
    const specOf = (kind: Kind, name: string): string => ({ plain: "1.0.0", plain2: "^2.0.0", aliasA: "npm:zz-pkg-a@1.0.0", aliasA2: "npm:zz-pkg-a@2.0.0", aliasB: "npm:@zz/pkg-b@1.0.0", self: `npm:${name}@1.0.0`, link: "link:./vendor/zz" })[kind];
    // The package an entry installs: a link's is not a registry package at the head; at the base it counts as the name,
    // so putting a registry range back in place of a link stays ordinary (GitLab #2705's existing row).
    const packageOf = (kind: Kind, name: string, side: "base" | "head"): string | undefined => (kind === "aliasA" || kind === "aliasA2" ? "zz-pkg-a" : kind === "aliasB" ? "@zz/pkg-b" : kind === "link" && side === "head" ? undefined : name);
    const installed = (entries: Side, name: string, side: "base" | "head"): string | undefined => {
      const winner = RANK.find((section) => entries[section] !== undefined);
      return winner === undefined ? name : packageOf(entries[winner]!, name, side);
    };
    const expectHigh = (name: string, base: Side, head: Side): boolean => {
      if (JSON.stringify(SECTIONS.map((s) => base[s])) === JSON.stringify(SECTIONS.map((s) => head[s]))) return false;
      const headKinds = SECTIONS.flatMap((s) => (head[s] ? [head[s]] : []));
      if (headKinds.length === 0) return false;
      const headPackages = new Set(headKinds.map((kind) => packageOf(kind, name, "head")));
      const baseKinds = SECTIONS.flatMap((s) => (base[s] ? [base[s]] : []));
      const basePackages = new Set(baseKinds.length === 0 ? [name] : baseKinds.map((kind) => packageOf(kind, name, "base")));
      const ordinary = !headPackages.has(undefined) && headPackages.size === 1 && basePackages.size === 1 && [...headPackages][0] === [...basePackages][0];
      // The pnpm view: a change of the installed package can never be ordinary.
      if (ordinary) expect(installed(head, name, "head"), name).toBe(installed(base, name, "base"));
      return !ordinary;
    };
    const states = (pair: readonly (typeof SECTIONS)[number][]): Side[] => {
      const out: Side[] = [{}];
      for (const section of pair) out.splice(0, out.length, ...out.flatMap((side) => [side, ...KINDS.map((kind) => ({ ...side, [section]: kind }))]));
      return out;
    };
    const cases: { name: string; base: Side; head: Side }[] = [];
    for (const pair of [["devDependencies", "dependencies"], ["devDependencies", "optionalDependencies"], ["dependencies", "peerDependencies"]] as const) {
      for (const base of states(pair)) for (const head of states(pair)) cases.push({ name: `zz-d${cases.length}`, base, head });
    }
    let seed = 2516;
    const pick = (n: number): number => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n);
    const random = (): Side => Object.fromEntries(SECTIONS.flatMap((s) => (pick(3) === 0 ? [] : [[s, KINDS[pick(KINDS.length)]!]])));
    for (let i = 0; i < 1500; i++) cases.push({ name: `zz-d${cases.length}`, base: random(), head: random() });
    const expected = new Set(cases.filter((c) => expectHigh(c.name, c.base, c.head)).map((c) => c.name));
    expect(expected.size).toBeGreaterThan(1000);
    expect(cases.length - expected.size).toBeGreaterThan(500);
    const manifest = (picked: typeof cases, side: "base" | "head", reversed: boolean): string => {
      const pkg = structuredClone(PKG) as typeof PKG & Partial<Sections>;
      const order = reversed ? [...picked].reverse() : picked;
      for (const section of reversed ? [...SECTIONS].reverse() : SECTIONS) {
        const entries: Record<string, string> = { ...((pkg[section] ?? {}) as Record<string, string>) };
        for (const c of order) if (c[side][section]) entries[c.name] = specOf(c[side][section]!, c.name);
        pkg[section] = entries;
      }
      return `${JSON.stringify(pkg, null, 2)}\n`;
    };
    const flagged = (reason: string | undefined): Set<string> => new Set([...(reason ?? "").matchAll(/`(?:dependencies|devDependencies|optionalDependencies|peerDependencies)\.([^`]+)`/g)].map((m) => m[1]!));
    for (const reversed of [false, true]) {
      const all = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": manifest(cases, "head", reversed) }), withFiles({ "package.json": manifest(cases, "base", !reversed) }));
      expect(all).toMatchObject({ tier: "high", securityPass: true });
      const got = flagged(all.matches[0]?.reason);
      expect([...got].filter((name) => !expected.has(name)), "rated High but installs the same package").toEqual([]);
      expect([...expected].filter((name) => !got.has(name)), "installs another package but not rated High").toEqual([]);
      // Never below main: main rates a change to dependencies alone Medium, and so does this rule when every name is ordinary.
      const ordinary = cases.filter((c) => !expected.has(c.name));
      const quiet = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": manifest(ordinary, "head", reversed) }), withFiles({ "package.json": manifest(ordinary, "base", !reversed) }));
      expect(quiet).toMatchObject({ tier: "medium", paths: [{ path: "package.json", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    }
  });

  // 516-S2-2: the CLI's commit reader answers `linked` through underLink. A path built from a routing configuration's text
  // is looked up at most once per `/` within the longest link's length, never once per segment with its whole prefix.
  it("looks a path up against the tree's links at most once per `/` within the longest link, however long the path (516-S2-2)", () => {
    const links = new Set(["vendor/zz-link", "a/b"]);
    const longest = Math.max(...[...links].map((link) => link.length));
    const byDefinition = (path: string): boolean => path.split("/").some((_, i, parts) => links.has(parts.slice(0, i + 1).join("/")));
    for (const path of ["vendor/zz-link", "vendor/zz-link/x.ts", "vendor/zz", "vendor/zz-link2", "a/b", "a/b/c", "a/bc", "a/b/", "/a/b", "a//b", "", "a", "zz/vendor/zz-link"]) expect(underLink(path, links, longest), path).toBe(byDefinition(path));
    const looked: string[] = [];
    const counting = { has: (key: string) => (looked.push(key), links.has(key)) } as unknown as ReadonlySet<string>;
    expect(underLink(`${"a/".repeat(5000)}x.ts`, counting, longest)).toBe(false);
    expect(underLink(`${"a/".repeat(5000)}x.ts`, links, longest)).toBe(byDefinition(`${"a/".repeat(5000)}x.ts`));
    expect(looked.length).toBeLessThanOrEqual(longest + 1);
    expect(looked.filter((key) => key.length > longest)).toEqual([]);
  });

  // 516-S3-1: an MR can list many spellings of one dependency name, which the rule groups under one folded key. Both
  // rows count operations rather than time: array iteration steps (a copy of the group per entry is quadratic) and the
  // arguments one push receives (spreading a group into one call throws a RangeError once it is large: MEASURED at 130,000
  // arguments, Node 24.19).
  const caseVariants = (count: number): TreeReader => {
    const pkg = structuredClone(PKG);
    for (let i = 0; i < count; i++) pkg.devDependencies[Array.from({ length: 20 }, (_, bit) => ((i >> bit) & 1 ? "Z" : "z")).join("")] = "1.0.0";
    return withFiles({ "package.json": `${JSON.stringify(pkg, null, 2)}\n` });
  };
  const rateVariants = (count: number) => answerOf(diffOf("package.json", "+x"), caseVariants(count));

  it("groups many spellings of one dependency name in steps that grow linearly with their number (516-S3-1)", () => {
    const iterate = Array.prototype[Symbol.iterator];
    const stepsFor = (count: number): number => {
      let steps = 0;
      Object.defineProperty(Array.prototype, Symbol.iterator, {
        configurable: true,
        writable: true,
        value(this: unknown[]) {
          const inner = iterate.call(this);
          return { next: () => (steps++, inner.next()), [Symbol.iterator]() { return this; } };
        },
      });
      try {
        expect(rateVariants(count)).toMatchObject({ tier: "high", securityPass: true });
      } finally {
        Object.defineProperty(Array.prototype, Symbol.iterator, { configurable: true, writable: true, value: iterate });
      }
      return steps;
    };
    // The rest of the answer costs the same at both sizes, so the difference is what 1,000 more spellings cost.
    const added = stepsFor(2000) - stepsFor(1000);
    expect(added).toBeGreaterThan(0);
    expect(added).toBeLessThanOrEqual(50 * 1000);
  });

  it("lists every spelling of one dependency name without spreading the group into one call (516-S3-1)", () => {
    const push = Array.prototype.push;
    let widest = 0;
    Array.prototype.push = function (this: unknown[], ...items: unknown[]) {
      widest = Math.max(widest, items.length);
      return push.apply(this, items);
    };
    const answer = (() => {
      try {
        return rateVariants(3000);
      } finally {
        Array.prototype.push = push;
      }
    })();
    expect(answer).toMatchObject({ tier: "high", securityPass: true });
    expect(answer.matches[0]?.reason.match(/`devDependencies\.[zZ]{20}`/g)?.length).toBe(3000);
    expect(widest).toBeLessThan(3000);
  });

  it("rates a link specifier High in each of several manifests of one diff, in both orders, and leaves the registry bump beside them Medium", () => {
    const site = siteWith((pkg) => void (pkg.dependencies.next = "link:../vendor/next"));
    const siteBump = siteWith((pkg) => void (pkg.dependencies.next = "^99.0.0"));
    for (const [rootText, siteText, expected] of [[devDep("tsx", "link:./vendor/tsx"), siteBump, { "package.json": "high", "site/package.json": "medium" }], [devDep("tsx", "^99.0.0"), site, { "package.json": "medium", "site/package.json": "high" }]] as const) {
      for (const order of [(p: string[]) => p, (p: string[]) => [...p].reverse()]) {
        const diff = order([diffOf("package.json", "+x"), diffOf("site/package.json", "+x")]).join("");
        const result = answerOf(diff, withFiles({ "package.json": rootText, "site/package.json": siteText }));
        expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual(expected);
      }
    }
  });

  it("rates a packageManager change High when the base side is a pre-release, even to a release of its major", () => {
    const preBase = withFiles({ "package.json": manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.0.0-dev.1001")) });
    expect(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.1.3",'), fsReader, preBase)).toMatchObject({ tier: "high", matches: [{ path: "package.json", reason: expect.stringMatching(MANIFEST("changes `packageManager`")) }] });
  });

  it("rates a packageManager added to a manifest that had none High, and one compared against a base value it cannot parse", () => {
    const without = withFiles({ "package.json": manifestWith((pkg) => void delete pkg.packageManager) });
    expect(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.1.3",'), fsReader, without)).toMatchObject({ tier: "high", matches: [{ path: "package.json", reason: expect.stringMatching(MANIFEST("changes `packageManager`")) }] });
    const garbled = withFiles({ "package.json": manifestWith((pkg) => void (pkg.packageManager = "pnpm@11")) });
    expect(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.1.3",'), fsReader, garbled)).toMatchObject({ tier: "high", matches: [{ path: "package.json", reason: expect.stringMatching(MANIFEST("changes `packageManager`")) }] });
  });

  // Criterion 2 of the scripts case: the operator rulings of 2026-07-27 and 2026-10-27 keep a dependency change ordinary.
  it.each([
    ["a devDependency added", manifestWith((pkg) => void (pkg.devDependencies["zz-dep"] = "^1.0.0"))],
    ["a devDependency bumped", manifestWith((pkg) => void (pkg.devDependencies.vitest = "^99.0.0"))],
    ["a dependency removed", manifestWith((pkg) => void delete (pkg.dependencies as Record<string, string>)[Object.keys(pkg.dependencies as object)[0]!])],
    ["the version and engines bumped", manifestWith((pkg) => Object.assign(pkg, { version: "9.9.9", engines: { node: ">=99" } }))],
    // Operator ruling 2026-12-08: a pnpm bump within one major keeps its rating, with or without corepack's hash suffix.
    ["packageManager bumped within pnpm 11", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.18.0"))],
    ["packageManager bumped within pnpm 11 with corepack's hash", manifestWith((pkg) => void (pkg.packageManager = `pnpm@11.18.0+sha512.${"ab".repeat(64)}`))],
    ["the keys reordered, scripts untouched", `${JSON.stringify(Object.fromEntries(Object.entries(PKG).reverse()), null, 2)}\n`],
    // GitLab #2715, criterion 2: only `engines.runtime` swaps the Node (engines.node only warned, engines.pnpm only refused).
    ["engines.pnpm added", manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), pnpm: ">=11" }))],
    ["engines.node narrowed and engines.pnpm added", manifestWith((pkg) => void (pkg.engines = { node: ">=24.19", pnpm: "11.x" }))],
    // GitLab #2705: every plain node-semver range shape stays ordinary, and so does a bump inside an existing alias.
    ["a devDependency pinned exactly", manifestWith((pkg) => void (pkg.devDependencies.tsx = "4.23.15"))],
    ["a devDependency given an or-range, a hyphen range and an x-range", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: "^4.20.0 || ^5.0.0", yaml: "2.9.0 - 2.10.0", vitest: "3.x" }))],
    ["a devDependency given comparators, a tilde and a star", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: ">=4.20.0 <5", yaml: "~2.9.1", knip: "*" }))],
    ["a devDependency moved to a pre-release", manifestWith((pkg) => void (pkg.devDependencies.typescript = "6.0.0-beta.1"))],
    ["an alias bumped within its package", manifestWith((pkg) => void (pkg.devDependencies["next-auth-v5"] = "npm:next-auth@5.0.0"))],
    ["a scoped alias bumped within its package", manifestWith((pkg) => void (pkg.devDependencies["supabase-ssr-0-3"] = "npm:@supabase/ssr@0.3.1"))],
    // 516-S1-1: the range forms the round-0 expression took and the reviewers measured as registry ranges stay ordinary
    // under the linear check (a 1,040,266-sample comparison of the two agreed on every one).
    ["a devDependency given the any-version empty range", manifestWith((pkg) => void (pkg.devDependencies.tsx = ""))],
    ["a devDependency given a v-prefixed version and an upper-case X-range", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: "v4.20.0", yaml: "2.X" }))],
    ["a devDependency given operators followed by a space", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: ">= 4.20.0 < 5", yaml: "~> 2.9" }))],
    ["a devDependency given build metadata and a trailing empty or-range", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: "4.20.0+build.1", yaml: "2.9.1 || " }))],
    ["a devDependency given a range with leading no-break space and a trailing newline", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: " 4.20.0", yaml: "2.9.1\n" }))],
    ["a devDependency given a pre-release that only looks like a tarball name", manifestWith((pkg) => void (pkg.devDependencies.tsx = "4.20.0-a.tar-gz"))],
    ["a devDependency given two hyphen ranges", manifestWith((pkg) => void (pkg.devDependencies.tsx = "4.20.0 - 4.21.0 || 4.22.0 - 4.23.0"))],
  ])("keeps a package.json change that is dependencies or versions only, %s, at Medium", (_label, text) => {
    expect(text).not.toBe(read("package.json"));
    const result = answerOf(diffOf("package.json", '+    "zz-dep": "^1.0.0",'), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "medium", reviews: ["acceptance"], securityPass: false, paths: [{ path: "package.json", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
  });

  // Fail closed: a manifest whose base and head do not compare key by key.
  const dupScripts = read("package.json").replace('"scripts": {', '"scripts": { "verify": "true" },\n  "scripts": {');
  it.each([
    ["deleted", [`diff --git a/package.json b/package.json`, "deleted file mode 100644", "--- a/package.json", "+++ /dev/null", "@@ -1 +0,0 @@", "-{", ""].join("\n"), withFiles({ "package.json": undefined }), fsReader, "deleted"],
    ["added", diffOf("tools/zz-pkg/package.json", "+{}"), withFiles({ "tools/zz-pkg/package.json": "{}\n" }), fsReader, "added"],
    ["renamed", renameOf("package.json", "tools/package.json"), withFiles({ "package.json": undefined, "tools/package.json": read("package.json") }), fsReader, "renamed from `package.json`"],
    ["a symbolic link at the head", diffOf("package.json", "+x"), withFiles({}, ["package.json"]), fsReader, "a symbolic link, or under one, at the base or the head"],
    ["a symbolic link at the base", diffOf("package.json", "+x"), fsReader, withFiles({}, ["package.json"]), "a symbolic link, or under one, at the base or the head"],
    ["unparseable", diffOf("package.json", "+x"), withFiles({ "package.json": "{ not json" }), fsReader, "does not parse as one JSON object with unique keys at the base or the head, so what changed is not known"],
    ["a repeated scripts key whose last copy is the base's", diffOf("package.json", "+x"), withFiles({ "package.json": dupScripts }), fsReader, "does not parse as one JSON object with unique keys at the base or the head, so what changed is not known"],
  ] as const)("rates a package.json that is %s High with the security pass", (_label, diff, head, base, detail) => {
    if (_label.startsWith("a repeated")) expect((JSON.parse(dupScripts) as typeof PKG).scripts).toEqual(PKG.scripts);
    const result = answerOf(diff, head, base);
    expect(result).toMatchObject({ tier: "high", securityPass: true });
    expect(result.matches[0]).toEqual({ path: expect.stringMatching(/package\.json$/), reason: expect.stringMatching(MANIFEST(detail)) });
  });

  it("rates a package.json change High when no base was compared, as riskTier is called without reviewAnswer", () => {
    expect(tierOf(diffOf("package.json", '+    "zz-dep": "^1.0.0",'))).toMatchObject({ tier: "high", paths: [{ path: "package.json", reason: expect.stringMatching(new RegExp(`^security pass: ${MANIFEST("the change was not compared with the manifest at the MR's base").source.slice(1)}`)) }] });
  });

  // Several manifests in one run, in both orders: each is compared on its own, so no verdict carries to another file.
  const SITE = JSON.parse(read("site/package.json")) as { scripts: Record<string, string>; dependencies: Record<string, string> };
  const siteWith = (edit: (pkg: typeof SITE) => void): string => {
    const copy = structuredClone(SITE);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  const FIXTURE = "targets/calibration/zz-app/package.json";
  it.each([
    ["the root first", (parts: string[]) => parts],
    ["the root last", (parts: string[]) => [...parts].reverse()],
  ])("keeps each manifest's own answer when several share one diff, %s", (_label, order) => {
    const base = withFiles({ [FIXTURE]: '{ "scripts": { "test": "vitest" } }\n' });
    const head = withFiles({ "package.json": STEERED, "site/package.json": siteWith((pkg) => void (pkg.dependencies.next = "^99.0.0")), [FIXTURE]: '{ "scripts": { "test": "true" } }\n', "MODULES.md": "prose\n" });
    const diff = order([diffOf("package.json", STEER_LINE), diffOf("site/package.json", '+    "next": "^99.0.0",'), diffOf(FIXTURE, '+    "test": "true"'), diffOf("MODULES.md", "+prose")]).join("");
    const result = answerOf(diff, head, base);
    expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ "package.json": "high", "site/package.json": "medium", [FIXTURE]: "medium", "MODULES.md": "low" });
    expect(result.matches.map((m) => m.path)).toEqual(["package.json"]);
    // The workspace member's scripts are read the same way.
    const siteScripts = withFiles({ "site/package.json": siteWith((pkg) => void (pkg.scripts.postinstall = "node zz.mjs")) });
    expect(answerOf(order([diffOf("site/package.json", "+x"), diffOf("package.json", "+x")]).join(""), siteScripts)).toMatchObject({ tier: "high", matches: [{ path: "site/package.json", reason: expect.stringMatching(MANIFEST("changes `scripts`")) }] });
  });
});

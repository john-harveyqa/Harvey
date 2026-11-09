// #1715 — the light suite has ONE timeout, in vitest.config.ts, with its measurement beside it.
//
// The failure this exists to stop is not a slow test; it is the drift back to per-file literals.
// Four files picked one up incident-by-incident (#1646) while src/fs-walk.test.ts sat in the same
// class with nothing, and each literal carried its own private justification, so nobody could see
// that the DEFAULT was the thing that had never been measured against this suite.
//
// Discovery-backed, not a one-time sweep: the population is recomputed from the tree every run, so
// a new literal fails here instead of quietly becoming the fifth. Same posture as sync-stdio.ts's
// exiting-CLI ratchet and the #1330 conditional-scan registry.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { HEAVY_CLI_TESTS } from "./heavy-cli-tests.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Vitest accepts both a trailing positional timeout (`it(name, fn, 30_000)`) and an options object
// (`it(name, { timeout: 30_000 }, fn)`). A text pattern for the former missed the latter and let 12
// redundant central-value overrides accumulate. Parse each discovered test file instead: Vitest
// import identity excludes child-process/VM options and includes aliased APIs plus vi.setConfig;
// direct numeric literals keep the ratchet scoped to ad-hoc constants.
const VITEST_TIMEOUT_CALLS = new Set(["it", "test", "describe", "beforeAll", "beforeEach", "afterAll", "afterEach"]);
const VITEST_CONFIG_TIMEOUTS = new Set(["testTimeout", "hookTimeout"]);

function expressionPath(expression: ts.Expression): string[] | undefined {
  if (ts.isIdentifier(expression)) return [expression.text];
  if (ts.isCallExpression(expression)) return expressionPath(expression.expression);
  if (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isNonNullExpression(expression)) return expressionPath(expression.expression);
  if (ts.isPropertyAccessExpression(expression)) {
    const parent = expressionPath(expression.expression);
    return parent ? [...parent, expression.name.text] : undefined;
  }
  if (ts.isElementAccessExpression(expression) && expression.argumentExpression && ts.isStringLiteralLike(expression.argumentExpression)) {
    const parent = expressionPath(expression.expression);
    return parent ? [...parent, expression.argumentExpression.text] : undefined;
  }
  return undefined;
}

function propertyName(name: ts.PropertyName): string | undefined {
  return ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : undefined;
}

function timeoutsIn(source: string): string[] {
  const file = ts.createSourceFile("candidate.test.ts", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const calls = new Map<string, string>(); // local name -> imported name; hook-ness follows the import, not the alias
  const configApis = new Set<string>();
  const namespaces = new Set<string>();
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier) || statement.moduleSpecifier.text !== "vitest") continue;
    const bindings = statement.importClause?.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) {
      namespaces.add(bindings.name.text);
      continue;
    }
    if (!bindings || !ts.isNamedImports(bindings)) continue;
    for (const element of bindings.elements) {
      const imported = element.propertyName?.text ?? element.name.text;
      if (VITEST_TIMEOUT_CALLS.has(imported)) calls.set(element.name.text, imported);
      if (imported === "vi") configApis.add(element.name.text);
    }
  }

  // A timeout passed through a name is the same timeout (#1437): resolve an identifier to the one
  // numeric const declared under that name in this file. Zero or several declarations, an import, or
  // any non-numeric initializer leaves it unresolved, which is reported rather than skipped.
  const constants = new Map<string, ts.Expression[]>();
  const functionNames = new Set<string>();
  const collect = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name) functionNames.add(node.name.text);
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) functionNames.add(node.name.text);
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isVariableDeclarationList(node.parent) && node.parent.flags & ts.NodeFlags.Const) {
      constants.set(node.name.text, [...(constants.get(node.name.text) ?? []), node.initializer]);
    }
    ts.forEachChild(node, collect);
  };
  collect(file);
  const unwrap = (node: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node) ? unwrap(node.expression) : node);
  const resolveNumeric = (node: ts.Expression, seen: ReadonlySet<string> = new Set()): string | undefined => {
    const target = unwrap(node);
    if (ts.isNumericLiteral(target)) return target.getText(file);
    if (!ts.isIdentifier(target) || seen.has(target.text)) return undefined;
    const declarations = constants.get(target.text);
    return declarations?.length === 1 && declarations[0] ? resolveNumeric(declarations[0], new Set([...seen, target.text])) : undefined;
  };

  // #1689: `const myTest = test.extend({...})` (chained `.extend` too) builds a test function with the
  // same timeout slots as its root, so the new name inherits the root's imported call name.
  const trackExtended = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const path = expressionPath(unwrap(node.initializer));
      const root = calls.get(path?.[0] ?? "");
      if (path && root !== undefined && path.length > 1 && path[path.length - 1] === "extend") calls.set(node.name.text, root);
    }
    ts.forEachChild(node, trackExtended);
  };
  trackExtended(file);

  const findings: string[] = [];
  const addTimeout = (node: ts.Expression): void => {
    const resolved = resolveNumeric(node);
    findings.push(resolved ?? `unresolved(${node.getText(file)})`);
  };
  // A name declared as a function in this file is a test body, never an options object or a timeout.
  const isFunctionLike = (node: ts.Expression): boolean => ts.isArrowFunction(node) || ts.isFunctionExpression(node) || (ts.isIdentifier(node) && functionNames.has(node.text));
  const addObjectProperties = (node: ts.Expression, names: ReadonlySet<string>): void => {
    const target = unwrap(node);
    // An options argument that is not an object literal (a variable, a call) can hide a timeout.
    if (!ts.isObjectLiteralExpression(target)) {
      findings.push(`unresolved(${node.getText(file)})`);
      return;
    }
    for (const member of target.properties) {
      if (ts.isPropertyAssignment(member) && names.has(propertyName(member.name) ?? "")) addTimeout(member.initializer);
      else if (ts.isShorthandPropertyAssignment(member) && names.has(member.name.text)) addTimeout(member.name);
      else if (ts.isSpreadAssignment(member)) findings.push(`unresolved(...${member.expression.getText(file)})`);
    }
  };
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const path = expressionPath(node.expression);
      // The `.extend(fixtures)` call itself builds a test function; its argument is a fixture table, not options.
      const importedCall = path && path[path.length - 1] !== "extend" && (calls.has(path[0] ?? "") || (namespaces.has(path[0] ?? "") && VITEST_TIMEOUT_CALLS.has(path[1] ?? "")));
      if (importedCall) {
        const hook = /^(before|after)/.test(calls.get(path[0] ?? "") ?? path[1] ?? "");
        const args = node.arguments.map(unwrap);
        // Slots: hook(fn, TIMEOUT); it/describe(name, fn, TIMEOUT) or (name, OPTIONS, fn). A bare identifier
        // can be a body or an options variable, so when the shape is ambiguous both are reported.
        const timeoutAt = hook ? 1 : 2;
        const optionsAt = hook ? -1 : 1;
        const second = args[optionsAt];
        const trailing = args[timeoutAt];
        const optionsForm = second !== undefined && (ts.isObjectLiteralExpression(second) || (trailing !== undefined && isFunctionLike(trailing)));
        if (optionsForm && second !== undefined) addObjectProperties(node.arguments[optionsAt] as ts.Expression, new Set(["timeout"]));
        else if (trailing !== undefined && !isFunctionLike(trailing) && !ts.isObjectLiteralExpression(trailing)) {
          if (second !== undefined && !isFunctionLike(second) && !ts.isNumericLiteral(trailing) && resolveNumeric(trailing) === undefined) findings.push(`unresolved(${node.arguments[optionsAt]?.getText(file)})`);
          addTimeout(node.arguments[timeoutAt] as ts.Expression);
        }
        node.arguments.forEach((argument, index) => {
          if (ts.isNumericLiteral(unwrap(argument)) && index !== timeoutAt) addTimeout(argument);
          if (index !== optionsAt && ts.isObjectLiteralExpression(unwrap(argument))) addObjectProperties(argument, new Set(["timeout"]));
        });
      }
      const setConfig = path && ((configApis.has(path[0] ?? "") && path[1] === "setConfig") || (namespaces.has(path[0] ?? "") && path[1] === "vi" && path[2] === "setConfig"));
      if (setConfig) for (const argument of node.arguments) addObjectProperties(argument, VITEST_CONFIG_TIMEOUTS);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return findings;
}

/**
 * Light-suite files that still carry their own literal, each with the reason the uniform budget
 * does not serve it. This list may only SHRINK: a file that is here and no longer has a literal
 * fails as a stale claim, exactly like TWIN_BACKLOG and the test-only-exports baseline.
 *
 * Heavy files (src/heavy-cli-tests.ts) are not eligible at all — they are excluded from the light
 * suite, their blocking windows ARE the subject of #1120, and their per-test literals are load-
 * bearing rather than incidental.
 */
const AD_HOC_TIMEOUT_BACKLOG: Record<string, string> = {
  "src/audit-readiness-e2e.test.ts":
    "#1437: a computed CASE_TIMEOUT_MS (390_000, the vitest timeout; CHILD_TIMEOUT_MS is a child-process setTimeout, not a vitest timeout): each case spawns real audit children. The whole file is describe.skipIf(!ENABLED), so it is skipped in the light suite (12 of 12 tests skipped, measured 2026-10-31).",
  "src/cli/fix-interactive.test.ts":
    "#1437: TIMEOUT_MS = 60_000 on every test: each runs the fix-interactive CLI in a child over a corpus and the client's own suite. Measured 9 tests in 134.6s under host load average ~90 (individual tests 10-12s), so the 30s default has little headroom under contention.",
  "src/report-render-entry.test.ts":
    "#1437: CHILD_TIMEOUT_MS + 10_000 (130s): spawns the real report-render entry in a child. Measured 41.8s for 2 tests under host load average ~90.",
  "src/scan/mechanical-phase-cross-process.test.ts":
    "#1437: 2 * WALL_CEILING_MS + 60_000 (660s) on the cold/warm cross-process test: two real child scans. Measured 104.4s for the file under host load average ~90; one sibling test (#1463) timed out at the 30s default in that run.",
  "src/cli/dry-run-observe-cli.test.ts": "CPU-progress bound with a 180 s wall backstop (#1668)",
  "src/cli/fix-execute.test.ts":
    "60-120s per test: each one builds a corpus and spawns the CLIENT's own suites concurrently, so its wall time tracks a spawned toolchain, not this repo's. Measured 20.5s for the whole file on an idle machine.",
  "src/environment-dependency-census-heap.test.ts":
    "#1692: 240_000 on the one test: the real-tree census run under a 1536 MB heap cap. Measured 33-40 s for the CLI alone and 67 s for the test at load average 12 on a 10-core host (2026-11-09); the 30s default is below the measured time. Skipped in the light suite (describe.skipIf); the row goes when #1849 registers it as a heavy workload.",
  "src/cli/sync-stdio.test.ts":
    "60s: spawns real children and asserts on reader backpressure, so its clock is the child's, and #1768 records that a timing-anchored assertion here is exactly what went flaky.",
  "src/cli/validate-conservation.test.ts":
    "240s: the HARVEY_CONSERVATION_E2E opt-in (#1105) runs the whole ten-module orchestrator in a child. It is skipped in the light suite and runs in conservation.yml.",
  "src/cli/validate-reasons.test.ts":
    "120s on a beforeAll that builds a git fixture and rebuilds the claim baseline through the real CLI. This file already has the highest non-test time in the suite (10512ms measured under contention).",
  "src/cli/validate-secbench.test.ts":
    "120s: runs real semgrep over the SecBench corpus in a child process.",
  "src/fix/verify.test.ts":
    "20s, TIGHTER than the uniform budget on purpose: these assertions prove a client command that hangs is killed at 300ms, so a generous ceiling would let a broken kill path look like a slow machine.",
  "src/pentest/prisma-v7-cli.test.ts":
    "240s beforeAll / 60s afterAll: the HARVEY_PRISMA_CLI_E2E opt-in (#1267) pulls postgres:16-alpine and npm-installs pinned prisma 7.10.1/6.19.3 before standing the schema up, then removes the container. The whole file is describe.skipIf(!LIVE), so it is skipped in the light suite and runs only under HARVEY_PRISMA_CLI_E2E=1.",
};

function lightSuiteTestFiles(): string[] {
  const heavy = new Set<string>(HEAVY_CLI_TESTS);
  return execFileSync("git", ["ls-files", "*.test.ts"], { cwd: REPO_ROOT, encoding: "utf8" })
    .trim()
    .split("\n")
    .filter((f) => f.length > 0 && !heavy.has(f));
}

/**
 * The seed hooks and CLI-running tests of the corpus-cache-preflight file, with the budget each names (#1757).
 * A test is CLI-running when its body reaches `invoke(`, directly or through a function declared in the
 * file that does; the test forms are `it`/`test` with any modifier chain (`.concurrent`, `.skip`, `.each(rows)(...)`).
 */
function preflightShape(source: string): { hooks: Array<string | undefined>; cliTests: Array<string | undefined> } {
  const file = ts.createSourceFile("preflight.test.ts", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const functions = new Map<string, string>();
  const collect = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) functions.set(node.name.text, node.body.getText(file));
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) functions.set(node.name.text, node.initializer.body.getText(file));
    ts.forEachChild(node, collect);
  };
  collect(file);
  const reaches = new Set(["invoke"]);
  for (let grew = true; grew;) {
    grew = false;
    for (const [name, body] of functions) {
      if (!reaches.has(name) && [...reaches].some((target) => new RegExp(`\\b${target}\\(`).test(body))) { reaches.add(name); grew = true; }
    }
  }
  const reachesInvoke = (text: string): boolean => [...reaches].some((target) => new RegExp(`\\b${target}\\(`).test(text));
  const hooks: Array<string | undefined> = [];
  const cliTests: Array<string | undefined> = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const path = expressionPath(node.expression);
      if (path?.length === 1 && path[0] === "beforeAll") hooks.push(node.arguments[1]?.getText(file));
      const body = node.arguments.findIndex((argument) => ts.isArrowFunction(argument) || ts.isFunctionExpression(argument));
      if (path && (path[0] === "it" || path[0] === "test") && body >= 0 && reachesInvoke(node.arguments[body]!.getText(file))) cliTests.push(node.arguments[body + 1]?.getText(file));
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return { hooks, cliTests };
}

describe("the light suite has one measured timeout, not a literal per incident (#1715)", () => {
  it("no light-suite file carries an unlisted per-test or per-hook timeout literal", () => {
    const files = lightSuiteTestFiles();
    // A discovery that returns nothing would make every assertion below pass vacuously — the shape
    // #1388/#1509 exist to prevent. The population is part of the measurement.
    expect(files.length, "git ls-files found no light-suite test files — the discovery is broken, not the tree").toBeGreaterThan(100);

    const unlisted = files.filter((f) => timeoutsIn(readFileSync(join(REPO_ROOT, f), "utf8")).length > 0 && !(f in AD_HOC_TIMEOUT_BACKLOG));
    expect(
      unlisted,
      "these light-suite files declare their own test/hook timeout. #1715 settled this once: vitest.config.ts carries one measured 30s budget for the whole light suite. Delete the literal, or add the file to AD_HOC_TIMEOUT_BACKLOG with the reason the uniform budget does not serve it.",
    ).toEqual([]);
  });

  it("no backlog row has outlived its literal", () => {
    const stale = Object.keys(AD_HOC_TIMEOUT_BACKLOG).filter((f) => timeoutsIn(readFileSync(join(REPO_ROOT, f), "utf8")).length === 0);
    expect(stale, "these files no longer carry a timeout literal, so their backlog rows are claims that are no longer true. Delete the rows — a backlog that never shrinks is a list, not a ratchet.").toEqual([]);
  });

  it("vitest.config.ts sets ONE budget, and testTimeout and hookTimeout agree", () => {
    const config = readFileSync(join(REPO_ROOT, "vitest.config.ts"), "utf8");
    const declared = /const TIMEOUT_MS = ([\d_]+);/.exec(config)?.[1];
    expect(declared, "vitest.config.ts no longer declares a single TIMEOUT_MS — #1715's whole point is that the number lives in exactly one place, with its measurement beside it").toBeDefined();
    expect(declared, "#1715's measured central timeout changed — remeasure the light suite before changing its 30s test/hook budget").toBe("30_000");
    expect(config).toContain("testTimeout: TIMEOUT_MS");
    expect(config).toContain("hookTimeout: TIMEOUT_MS");
    // Inside #1120's standing ceiling: no single blocking window may approach vitest's hardcoded
    // 60s worker->main RPC ack, and a timeout is the ceiling on exactly such a window.
    expect(Number((declared ?? "0").replaceAll("_", ""))).toBeLessThan(60_000);
  });

  // GitLab #1533 / #1599: the one heavy file whose hooks and CLI-running tests carry a deliberate, measured
  // wall-clock backstop, with the real bound on each invocation's CPU. Heavy files are outside the ratchet
  // above, so this pins the shape: every seed hook and every test that calls invoke() names the backstop
  // constant, and the constants stay inside the measured window (see the measurement beside them).
  it("the corpus-cache-preflight hooks and CLI tests all carry the measured backstop and a CPU bound (#1533, #1599)", () => {
    const source = readFileSync(join(REPO_ROOT, "src/corpus-cache-preflight.test.ts"), "utf8");
    const { hooks, cliTests } = preflightShape(source);
    expect(hooks.length, "the preflight file no longer has its three seed hooks - update this guard with it").toBe(3);
    expect(hooks.filter((budget) => budget !== "WALL_BACKSTOP_MS"), "a seed hook lost its explicit backstop and is back on the 30s default").toEqual([]);
    expect(cliTests.length, "the guard found too few CLI-running tests - its discovery is broken, not the file").toBeGreaterThan(15);
    expect(cliTests.filter((budget) => budget !== "WALL_BACKSTOP_MS"), "a CLI-running test lost its explicit backstop and is back on the 30s default").toEqual([]);
    const constant = (name: string): number => Number(new RegExp(`const ${name} = ([\\d_]+);`).exec(source)?.[1]?.replaceAll("_", ""));
    // 124_044 ms is the worst seed wall measured (load 107); 27_270 ms the worst CPU of one invocation.
    expect(constant("WALL_BACKSTOP_MS")).toBeGreaterThan(124_044);
    expect(constant("WALL_BACKSTOP_MS")).toBeLessThanOrEqual(300_000);
    expect(constant("CPU_BUDGET_MS")).toBeGreaterThanOrEqual(3 * 27_270);
    expect(constant("CPU_BUDGET_MS")).toBeLessThan(constant("WALL_BACKSTOP_MS"));
    expect(constant("CPU_STALL_MS")).toBeGreaterThan(0);
    expect(constant("CPU_STALL_MS")).toBeLessThan(constant("WALL_BACKSTOP_MS"));
    // #1757: the sampler's resolution is a whole second under `ps`, so a stall window near it kills healthy children.
    expect(constant("CPU_STALL_MS")).toBeGreaterThanOrEqual(30_000);
    // #1757: a hang-every-invocation regression must fail test by test inside the shard timeout, not die at job level.
    const shardTimeoutMinutes = Number(/^heavy:cli:\n(?:.*\n)*? {2}timeout: (\d+)m$/m.exec(readFileSync(join(REPO_ROOT, ".gitlab-ci.yml"), "utf8"))?.[1]);
    expect(Number.isFinite(shardTimeoutMinutes), "the heavy:cli timeout could not be read from .gitlab-ci.yml").toBe(true);
    expect(constant("MAX_BOUND_HITS") * constant("WALL_BACKSTOP_MS"), "the hang-cost cap no longer fits half the heavy:cli shard timeout").toBeLessThanOrEqual(shardTimeoutMinutes * 60_000 / 2);
    expect(source, "invoke() no longer consults the hang-cost cap").toMatch(/async function invoke\([^)]*\) \{\n\s+boundHitCap\.assertRoom\(\);/);
    expect(source, "an ended invocation no longer counts toward the hang-cost cap").toContain("boundHitCap.hit();");
  });

  it("NEGATIVE CONTROL: the preflight guard finds CLI tests through test(), it.concurrent and a helper, and reports an unbacked one (#1757)", () => {
    const head = "function invoke() {}\nconst WALL_BACKSTOP_MS = 1;\n";
    expect(preflightShape(`${head}it('a', async () => { await invoke(); }, WALL_BACKSTOP_MS);`).cliTests).toEqual(["WALL_BACKSTOP_MS"]);
    expect(preflightShape(`${head}it.each([1])('a', async () => { await invoke(); }, WALL_BACKSTOP_MS);`).cliTests).toEqual(["WALL_BACKSTOP_MS"]);
    expect(preflightShape(`${head}test('a', async () => { await invoke(); });`).cliTests).toEqual([undefined]);
    expect(preflightShape(`${head}it.concurrent('a', async () => { await invoke(); }, 30_000);`).cliTests).toEqual(["30_000"]);
    expect(preflightShape(`${head}test.concurrent.each([1])('a', async () => { await invoke(); });`).cliTests).toEqual([undefined]);
    expect(preflightShape(`${head}async function viaHelper() { return invoke(); }\nit('a', async () => { await viaHelper(); });`).cliTests).toEqual([undefined]);
    expect(preflightShape(`${head}const inner = async () => invoke();\nconst outer = async () => inner();\ntest('a', async () => { await outer(); }, 5_000);`).cliTests).toEqual(["5_000"]);
    expect(preflightShape(`${head}it('does not run the CLI', () => { expect(1).toBe(1); });`).cliTests).toEqual([]);
    expect(preflightShape(`${head}beforeAll(async () => { await invoke(); }, WALL_BACKSTOP_MS);`).hooks).toEqual(["WALL_BACKSTOP_MS"]);
  });

  it("NEGATIVE CONTROL: a timeout passed by name is resolved, and one that cannot be resolved is reported (#1437)", () => {
    const head = "import { it, describe, beforeAll, vi } from 'vitest';\nfunction fn() {}\nfunction body() {}\n";
    expect(timeoutsIn(`${head}const T = 90_000;\nit('x', fn, T);\n`)).toEqual(["90_000"]);
    expect(timeoutsIn(`${head}const A = 5_000;\nconst T = A;\nit('x', { timeout: T }, fn);\n`)).toEqual(["5_000"]);
    expect(timeoutsIn(`${head}const T = 7_000;\nbeforeAll(async () => {}, T);\n`)).toEqual(["7_000"]);
    expect(timeoutsIn(`${head}const testTimeout = 8_000;\nvi.setConfig({ testTimeout });\n`)).toEqual(["8_000"]);
    expect(timeoutsIn(`${head}import { T } from './t.js';\nit('x', fn, T);\n`)).toEqual(["unresolved(T)"]);
    expect(timeoutsIn(`${head}const T = 2 * 90_000;\nit('x', fn, T);\n`)).toEqual(["unresolved(T)"]);
    expect(timeoutsIn(`${head}it('x', fn, 2 * 90_000);\n`)).toEqual(["unresolved(2 * 90_000)"]);
    expect(timeoutsIn(`${head}let T = 1_000;\nit('x', fn, T);\n`)).toEqual(["unresolved(T)"]);
    // shapes a node-kind allowlist silently skipped: every non-function trailing argument and every
    // non-literal options argument is reported
    expect(timeoutsIn(`${head}const A = 1; const B = 2;\nit('x', fn, cond ? A : B);\n`)).toEqual(["unresolved(cond ? A : B)"]);
    expect(timeoutsIn(`${head}const T = 90_000;\nit('x', fn, T!);\n`)).toEqual(["90_000"]);
    expect(timeoutsIn(`${head}it('x', fn, +T);\n`)).toEqual(["unresolved(+T)"]);
    expect(timeoutsIn(`${head}it('x', fn, C[0]);\n`)).toEqual(["unresolved(C[0])"]);
    expect(timeoutsIn(`${head}it('x', { ...opts }, fn);\n`)).toEqual(["unresolved(...opts)"]);
    expect(timeoutsIn(`${head}vi.setConfig(CONFIG);\n`)).toEqual(["unresolved(CONFIG)"]);
    expect(timeoutsIn(`${head}vi.setConfig({ ...base });\n`)).toEqual(["unresolved(...base)"]);
    expect(timeoutsIn(`${head}it('x', OPTS, async () => {});\n`)).toEqual(["unresolved(OPTS)"]);
    expect(timeoutsIn(`${head}describe('x', OPTS, () => {});\n`)).toEqual(["unresolved(OPTS)"]);
    expect(timeoutsIn(`${head}it('x', OPTS, body);\n`)).toEqual(["unresolved(OPTS)"]);
    expect(timeoutsIn(`${head}beforeAll(fn, cond ? 1_000 : 2_000);\n`)).toEqual(["unresolved(cond ? 1_000 : 2_000)"]);
    // hook-ness follows the IMPORTED name, not the local alias
    expect(timeoutsIn("import { beforeAll as setup } from 'vitest';\nfunction fn() {}\nconst T = 90_000;\nsetup(fn, T);\n")).toEqual(["90_000"]);
    expect(timeoutsIn("import { beforeAll as setup } from 'vitest';\nfunction fn() {}\nsetup(fn, X);\n")).toEqual(["unresolved(X)"]);
    expect(timeoutsIn("import { it as beforeX } from 'vitest';\nfunction fn() {}\nbeforeX('x', fn, 90_000);\n")).toEqual(["90_000"]);
    expect(timeoutsIn("import { it as beforeX } from 'vitest';\nbeforeX('x', async () => {}, X);\n")).toEqual(["unresolved(X)"]);
    expect(timeoutsIn("import * as V from 'vitest';\nfunction fn() {}\nV.beforeEach(fn, X);\n")).toEqual(["unresolved(X)"]);
    // the test name and body are identifiers too, and are not timeouts
    expect(timeoutsIn(`${head}const name = 'n';\nit(name, body);\ndescribe(name, () => {});\n`)).toEqual([]);
  });

  it("NEGATIVE CONTROL: a test function built with test.extend carries the same timeout slots as test (#1689)", () => {
    const head = "import { it, test, beforeAll } from 'vitest';\nfunction fn() {}\n";
    expect(timeoutsIn(`${head}const myTest = test.extend({});\nmyTest('x', fn, 90_000);\n`)).toEqual(["90_000"]);
    expect(timeoutsIn(`${head}const myIt = it.extend({}).extend({});\nmyIt('x', { timeout: 45_000 }, fn);\n`)).toEqual(["45_000"]);
    expect(timeoutsIn(`${head}const T = 70_000;\nconst a = test.extend({});\nconst b = a.extend({});\nb('x', fn, T);\n`)).toEqual(["70_000"]);
    expect(timeoutsIn(`${head}const myTest = test.extend({});\nmyTest('x', fn, X);\n`)).toEqual(["unresolved(X)"]);
    expect(timeoutsIn(`${head}const myTest = test.extend({});\nmyTest.skip('x', fn, 90_000);\n`)).toEqual(["90_000"]);
    expect(timeoutsIn("import { test } from 'vitest';\nconst a = test.extend({ timeout: 5 });\n")).toEqual([]);
    // a name that is not derived from a vitest call stays out of scope
    expect(timeoutsIn(`${head}const other = make.extend({});\nother('x', fn, 90_000);\n`)).toEqual([]);
    expect(timeoutsIn(`${head}const myTest = test.extend({});\nmyTest('x', fn);\n`)).toEqual([]);
  });

  it("NEGATIVE CONTROL: the AST detector covers positional and object timeout literals without matching unrelated options", () => {
    expect(timeoutsIn("import { it } from 'vitest';\nit('x', async () => {\n  await go();\n}, 30_000);\n")).toEqual(["30_000"]);
    expect(timeoutsIn("import { test as spec } from 'vitest';\nspec('x', { timeout: 30_000 }, async () => {\n  await go();\n});\n")).toEqual(["30_000"]);
    expect(timeoutsIn("import * as Vitest from 'vitest';\nVitest.describe('x', { timeout: 30_000 }, () => {});\n")).toEqual(["30_000"]);
    expect(timeoutsIn("import { vi as runtime } from 'vitest';\nruntime.setConfig({ testTimeout: 30_000, hookTimeout: 60_000 });\n")).toEqual(["30_000", "60_000"]);
    expect(timeoutsIn("import { describe } from 'vitest';\ndescribe('x', { retry: 2, concurrent: true }, () => {});\n")).toEqual([]);
    expect(timeoutsIn("import { it } from './fixture.js';\nit('x', () => {}, 30_000);\n")).toEqual([]);
    expect(timeoutsIn("execFileSync('sh', ['-c', c], { timeout: 60_000 });\n")).toEqual([]);
    expect(timeoutsIn("runInNewContext(source, context, { timeout: 1_000 });\n")).toEqual([]);
  });
});

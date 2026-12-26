import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { planJourneyRun } from "./journey-run-plan.js";
import { buildHealthRows, classifyTask, flattenPlaywrightReport, parsePlaywrightJsonReport, type FlattenedSpec, type ParsedTaskReport, type PlaywrightJsonReport, type PlaywrightResult, redactJsonReport } from "./journey-run-report.js";
import { parseVitestJsonReport } from "./journey-run-report-vitest.js";
import type { JourneyRunTaskV1 } from "./journey-run-schema.js";
import type { JourneyInventoryV2 } from "./journey-schema.js";

const temporary: string[] = [];
afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function target(projects?: string[]): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-journey-report-"));
  temporary.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "report-target", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { playwright: "1.61.1" } }));
  writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "report-target", lockfileVersion: 3 }));
  const projectLiteral = projects ? `, projects: [${projects.map((name) => `{ name: '${name}' }`).join(", ")}]` : "";
  writeFileSync(join(root, "playwright.config.ts"), `import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e'${projectLiteral} });\n`);
  mkdirSync(join(root, "e2e"));
  writeFileSync(join(root, "e2e", "a.spec.ts"), "import { test, expect } from 'playwright/test';\ntest('one', () => { expect(1).toBe(1); });\ntest.describe('group', () => { test('two', () => { expect(2).toBe(2); }); });\n");
  mkdirSync(join(root, "node_modules", "playwright"), { recursive: true });
  writeFileSync(join(root, "node_modules", "playwright", "package.json"), JSON.stringify({ name: "playwright", version: "1.61.1" }));
  return root;
}

const passed = (retry = 0): PlaywrightResult => ({ status: "passed", retry, duration: 3 });
const failed = (message = "Error: expect(received).toBe(expected)", retry = 0): PlaywrightResult => ({ status: "failed", retry, duration: 4, error: { message }, errors: [{ message }] });

interface SpecInput { title: string; group?: string; project?: string; results: PlaywrightResult[] }

/** Builds the MEASURED playwright 1.61.1 JSON shape: a file-level suite whose title is the file, nested describe suites, one spec per (test, project, repetition). */
function report(root: string, specs: SpecInput[], config: { repeatEach?: number; retries?: number; projects?: string[]; errors?: string[] } = {}): PlaywrightJsonReport {
  const projects = config.projects ?? [""];
  const topSpecs = specs.filter((spec) => !spec.group);
  const groups = [...new Set(specs.filter((spec) => spec.group).map((spec) => spec.group!))];
  const toSpec = (spec: SpecInput) => ({ title: spec.title, ok: spec.results.every((result) => result.status === "passed"), file: "a.spec.ts", line: 2, tests: [{ projectName: spec.project ?? "", status: "expected" as const, results: spec.results }] });
  return {
    config: { rootDir: join(root, "e2e"), projects: projects.map((name) => ({ id: name, name, outputDir: join(root, "test-results"), repeatEach: config.repeatEach ?? 1, retries: config.retries ?? 0 })) },
    suites: specs.length === 0 ? [] : [{ title: "a.spec.ts", file: "a.spec.ts", specs: topSpecs.map(toSpec), suites: groups.map((group) => ({ title: group, file: "a.spec.ts", specs: specs.filter((spec) => spec.group === group).map(toSpec) })) }],
    errors: (config.errors ?? []).map((message) => ({ message })),
    stats: { expected: 0, unexpected: 0, flaky: 0, skipped: 0 },
  };
}

function plannedTask(inventory: JourneyInventoryV2, root: string, overrides: Partial<JourneyRunTaskV1> = {}): JourneyRunTaskV1 {
  const plan = planJourneyRun(inventory, { root, repeatEach: 1 });
  return {
    ...plan.tasks[0]!,
    admission: { decision: "admitted", reasonCode: "local-browser-run-authorized", reason: "fixture", falsifier: "fixture reaches the network", authority: { source: "test", reason: "fixture", falsifier: "fixture reaches the network" } },
    execution: null, health: "passing", healthReason: null, ...overrides,
  };
}

function rows(root: string, specs: SpecInput[], config: Parameters<typeof report>[2] = {}) {
  const inventory = discoverJourneyInventory(root);
  const task = plannedTask(inventory, root);
  const parsed: ParsedTaskReport = { taskId: task.id, specs: flattenPlaywrightReport(report(root, specs, config), root), repeatEach: config.repeatEach ?? 1, retries: config.retries ?? 0 };
  const built = buildHealthRows(inventory, [task], new Map([[task.id, parsed]]), (text) => text.replace("s3cr3t", "[REDACTED]"));
  const byTitle = (title: string) => built.tests.find((row) => inventory.tests.find((test) => test.id === row.id)?.title === title)!;
  return { inventory, task, built, byTitle };
}

describe("Playwright JSON report parsing", () => {
  it("accepts the measured shape and refuses truncated or foreign documents", () => {
    const root = target();
    const valid = JSON.stringify(report(root, [{ title: "one", results: [passed()] }]));
    expect(parsePlaywrightJsonReport(valid)).toMatchObject({ ok: true });
    expect(parsePlaywrightJsonReport(valid.slice(0, Math.floor(valid.length / 2)))).toMatchObject({ ok: false, problem: expect.stringContaining("not valid JSON") });
    expect(parsePlaywrightJsonReport(JSON.stringify({ config: { rootDir: "/x", projects: [] }, suites: [], errors: [] }))).toMatchObject({ ok: false, problem: "report lacks suites/errors/stats" });
    expect(parsePlaywrightJsonReport(JSON.stringify({ ...JSON.parse(valid), suites: [{ title: "a", file: "a", specs: [{ title: "t", file: "a", tests: [{ projectName: "", results: [{ status: "exploded", retry: 0 }] }] }] }] }))).toMatchObject({ ok: false, problem: expect.stringContaining("is not a result") });
  });

  it("flattens nested describe suites into repo-relative paths and title paths without the file-level suite title", () => {
    const root = target();
    const flattened = flattenPlaywrightReport(report(root, [{ title: "one", results: [passed()] }, { title: "two", group: "group", results: [passed()], project: "beta" }]), root);
    expect(flattened).toEqual([
      { path: "e2e/a.spec.ts", titlePath: ["one"], projectName: "", results: [passed()], line: 2 },
      { path: "e2e/a.spec.ts", titlePath: ["group", "two"], projectName: "beta", results: [passed()], line: 2 },
    ]);
  });
});

describe("run-health binding", () => {
  it("binds passing results to the discovered test identities and closes conservation", () => {
    const { built, byTitle } = rows(target(), [{ title: "one", results: [passed()] }, { title: "two", group: "group", results: [passed()] }]);
    expect(byTitle("one")).toMatchObject({ health: "passing", reason: null, evidence: { denominator: 1, passed: 1, mechanism: "single-run" } });
    expect(byTitle("two").health).toBe("passing");
    expect(built.suites[0]).toMatchObject({ health: "passing", reason: null, evidence: { denominator: 2, passed: 2 } });
    expect(built.projects[0]).toMatchObject({ health: "passing", evidence: { denominator: 2 } });
    expect(built.conservation).toEqual({ suites: { inventory: 1, rows: 1 }, projects: { inventory: 1, rows: 1 }, tests: { inventory: 2, rows: 2, bound: 2, notObserved: 0, reportOnly: 0 }, ok: true, problems: [] });
    expect(built.summary.tests).toMatchObject({ passing: 2, failing: 0 });
  });

  it("keeps failing, flaky-by-repetition and flaky-by-retry distinct and names the denominator", () => {
    const failing = rows(target(), [{ title: "one", results: [failed("Error: \u001b[2mexpect\u001b[22m s3cr3t")] }, { title: "two", group: "group", results: [passed()] }]);
    expect(failing.byTitle("one")).toMatchObject({ health: "failing", evidence: { denominator: 1, failed: 1 }, diagnostics: ["Error: expect [REDACTED]"] });
    expect(failing.built.suites[0]!.health).toBe("failing");
    const repeated = rows(target(), [{ title: "one", results: [failed()] }, { title: "one", results: [passed()] }, { title: "two", group: "group", results: [passed()] }, { title: "two", group: "group", results: [passed()] }], { repeatEach: 2 });
    expect(repeated.byTitle("one")).toMatchObject({ health: "flaky", evidence: { denominator: 2, passed: 1, failed: 1, mechanism: "repeat-each" } });
    expect(repeated.byTitle("two")).toMatchObject({ health: "passing", evidence: { denominator: 2, passed: 2, mechanism: "repeat-each" } });
    expect(repeated.built.suites[0]!.health).toBe("flaky");
    const retried = rows(target(), [{ title: "one", results: [failed(undefined, 0), passed(1)] }, { title: "two", group: "group", results: [passed()] }], { retries: 1 });
    expect(retried.byTitle("one")).toMatchObject({ health: "flaky", evidence: { denominator: 2, mechanism: "retries" } });
  });

  it("reports a skipped test, a test the framework never ran, and report-only tests separately", () => {
    const { built, byTitle } = rows(target(), [{ title: "one", results: [{ status: "skipped", retry: 0 }] }, { title: "stranger", results: [passed()] }]);
    expect(byTitle("one")).toMatchObject({ health: "present-unrun", reason: { reasonCode: "skipped" } });
    expect(byTitle("two")).toMatchObject({ health: "present-unrun", reason: { reasonCode: "not-observed" }, evidence: { denominator: 0, mechanism: "none" } });
    expect(built.reportOnlyTests).toEqual([{ taskId: built.suites[0]!.taskId, path: "e2e/a.spec.ts", titlePath: ["stranger"], projectName: "", health: "passing" }]);
    expect(built.conservation.tests).toEqual({ inventory: 2, rows: 2, bound: 0, notObserved: 1, reportOnly: 1 });
    expect(built.suites[0]!.health).toBe("passing");
  });

  it("turns a browser launch failure into present-unrun missing-browser at test, project and suite level", () => {
    const launch = "Error: browserType.launch: Failed to launch chromium because executable doesn't exist at /nonexistent/harvey-chromium";
    const { built, byTitle } = rows(target(), [{ title: "one", results: [failed(launch)] }, { title: "two", group: "group", results: [failed(launch)] }]);
    expect(byTitle("one")).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-browser", falsifier: expect.stringContaining("playwright install") } });
    expect(built.projects[0]).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-browser" } });
    expect(built.suites[0]).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-browser" } });
    expect(built.summary.tests["present-unrun"]).toBe(2);
  });

  it("reads a diagnostic through redactTerminalText (GitLab #3614)", () => {
    const { byTitle } = rows(target(), [{ title: "one", results: [failed("\u001b[31mexpected\u001b[39m s3\u0007cr3t to be\u0007 set")] }]);
    expect(byTitle("one").diagnostics).toEqual(["expected [REDACTED] to be\u0007 set"]);
  });

  it("cuts a diagnostic that holds controls at the same character as before they are read (GitLab #3614)", () => {
    const message = `${"\u0007".repeat(60)}${"x".repeat(440)} s3cr3t and the late words`;
    const { byTitle } = rows(target(), [{ title: "one", results: [failed(`word\u001b[31ms3\u0007cr3t\u001b[39m ${message}`)] }]);
    const [diagnostic] = byTitle("one").diagnostics;
    expect(diagnostic?.replaceAll("\u0007", "")).toMatch(/^word\[REDACTED\] x+$/);
    expect(diagnostic?.split("\u0007")).toHaveLength(61);
    expect(diagnostic).not.toContain("late");
  });

  it("reads each string of a report it stores, and each error a task's reason quotes, through redactTerminalText (GitLab #3614)", () => {
    const redact = (text: string): string => text.replaceAll("s3cr3t-value", "[REDACTED]");
    const message = "a s3cr3t\u001b[31m-value b";
    const stored = JSON.parse(redactJsonReport(JSON.stringify({ message }), { redact, read: redact })) as { message: string };
    expect(stored.message).toBe("a ***************** b");
    const root = target();
    const task = plannedTask(discoverJourneyInventory(root), root);
    const verdict = classifyTask({ task, state: "exited", exitCode: 1, signal: null, outputText: "", report: { status: "parsed", value: report(root, [], { errors: [message] }) }, timeoutMs: 1000, redact });
    expect(verdict.reason?.reason).toContain("[REDACTED]");
    expect(verdict.reason?.reason).not.toContain("s3cr3t");
  });

  it("binds projects independently", () => {
    const root = target(["alpha", "beta"]);
    const { built, inventory } = rows(root, [
      { title: "one", project: "alpha", results: [passed()] }, { title: "one", project: "beta", results: [failed()] },
      { title: "two", group: "group", project: "alpha", results: [passed()] }, { title: "two", group: "group", project: "beta", results: [passed()] },
    ], { projects: ["alpha", "beta"] });
    const byName = (name: string) => built.projects.find((row) => inventory.projects.find((project) => project.id === row.id)?.name === name)!;
    expect(byName("alpha")).toMatchObject({ health: "passing", evidence: { denominator: 2, passed: 2 } });
    expect(byName("beta")).toMatchObject({ health: "failing", evidence: { denominator: 2, passed: 1, failed: 1 } });
    expect(built.suites[0]!.health).toBe("failing");
  });

  it("passes a non-parsed task's verdict down and marks its tests unassessed when only the exit code is known", () => {
    const root = target();
    const inventory = discoverJourneyInventory(root);
    const timedOut = plannedTask(inventory, root, { health: "timed-out", healthReason: { reasonCode: "run-timed-out", reason: "deadline", falsifier: "rerun with a larger --timeout-ms" } });
    const rowsTimedOut = buildHealthRows(inventory, [timedOut], new Map(), (text) => text);
    expect(rowsTimedOut.suites[0]).toMatchObject({ health: "timed-out", reason: { reasonCode: "run-timed-out" } });
    expect(rowsTimedOut.tests.every((row) => row.health === "timed-out" && row.reason?.reasonCode === "run-timed-out")).toBe(true);
    const exitOnly = plannedTask(inventory, root, { health: "passing", report: { kind: "none", parser: "not-implemented", reason: "no parser", falsifier: "grep -q cypress-json src/journey-run-report.ts" } });
    const rowsExitOnly = buildHealthRows(inventory, [exitOnly], new Map(), (text) => text);
    expect(rowsExitOnly.suites[0]).toMatchObject({ health: "passing", reason: null });
    expect(rowsExitOnly.tests.every((row) => row.health === "not-assessed" && row.reason?.reasonCode === "report-parser-unavailable")).toBe(true);
    expect(rowsExitOnly.conservation.tests.bound).toBe(0);
  });
});

// GitLab #1918. A parametrised source call is one inventory row; the framework reports one result per
// generated title, and each must end on that row instead of in the report-only list.
describe("parametrised tests take the results the framework generated from them", () => {
  const HEAD = "import { test, expect } from 'playwright/test';\n";
  const LOOP = `${HEAD}test('one', () => {});\nfor (const n of [1, 2]) test(\`adds \${n}\`, () => { expect(n).toBe(n); });\n`;

  function bind(source: string, specs: FlattenedSpec[], config: { projects?: string[]; repeatEach?: number; retries?: number } = {}) {
    const root = target(config.projects);
    writeFileSync(join(root, "e2e", "a.spec.ts"), source);
    const inventory = discoverJourneyInventory(root);
    const task = plannedTask(inventory, root);
    const built = buildHealthRows(inventory, [task], new Map([[task.id, { taskId: task.id, specs, repeatEach: config.repeatEach ?? 1, retries: config.retries ?? 0 }]]), (text) => text);
    const at = (line: number) => built.tests.find((row) => row.id === inventory.tests.find((test) => test.location.line === line)!.id)!;
    return { inventory, built, at };
  }
  const spec = (title: string, results: PlaywrightResult[], extra: Partial<FlattenedSpec> = {}): FlattenedSpec => ({ path: "e2e/a.spec.ts", titlePath: [title], projectName: "", results, ...extra });

  it("binds every generated result to the one row of its source call and lists none as report-only", () => {
    const { built, at, inventory } = bind(LOOP, [spec("one", [passed()], { line: 2 }), spec("adds 1", [passed()], { line: 3 }), spec("adds 2", [passed()], { line: 3 })]);
    expect(inventory.tests).toHaveLength(2);
    expect(at(3)).toMatchObject({
      health: "passing", reason: null, evidence: { denominator: 2, passed: 2, mechanism: "single-run" },
      generatedCases: [{ titlePath: ["adds 1"], projectName: "", health: "passing" }, { titlePath: ["adds 2"], projectName: "", health: "passing" }],
    });
    // A literal test carries no generated cases: the field belongs to a parametrised row only.
    expect(at(2)).toMatchObject({ health: "passing", evidence: { denominator: 1 } });
    expect(at(2)).not.toHaveProperty("generatedCases");
    expect(built.reportOnlyTests).toEqual([]);
    expect(built.conservation).toMatchObject({ ok: true, tests: { inventory: 2, rows: 2, bound: 2, notObserved: 0, reportOnly: 0 } });
    expect(built.suites[0]).toMatchObject({ health: "passing", evidence: { denominator: 3, passed: 3 } });
  });

  it("one generated test that fails beside one that passes is a failing call, never a flaky one, at test, project and suite level", () => {
    const { built, at } = bind(LOOP, [spec("one", [passed()]), spec("adds 1", [passed()]), spec("adds 2", [failed()])]);
    expect(at(3)).toMatchObject({
      health: "failing", reason: null, evidence: { denominator: 2, passed: 1, failed: 1 },
      generatedCases: [{ titlePath: ["adds 1"], health: "passing" }, { titlePath: ["adds 2"], health: "failing" }],
    });
    expect(built.projects[0]).toMatchObject({ health: "failing", evidence: { denominator: 3, passed: 2, failed: 1 } });
    expect(built.suites[0]!.health).toBe("failing");
    expect(built.summary.tests).toMatchObject({ passing: 1, failing: 1, flaky: 0 });
  });

  it("a generated test that fails and then passes under repetition is flaky in its own cell", () => {
    const { at } = bind(LOOP, [spec("adds 1", [passed()]), spec("adds 1", [passed()]), spec("adds 2", [failed()]), spec("adds 2", [passed()])], { repeatEach: 2 });
    expect(at(3)).toMatchObject({
      health: "flaky", evidence: { denominator: 4, passed: 3, failed: 1, mechanism: "repeat-each" },
      generatedCases: [{ titlePath: ["adds 1"], health: "passing" }, { titlePath: ["adds 2"], health: "flaky" }],
    });
  });

  it("judges each generated test per project", () => {
    const { built, at, inventory } = bind(LOOP, [
      spec("adds 1", [passed()], { projectName: "alpha" }), spec("adds 2", [passed()], { projectName: "alpha" }),
      spec("adds 1", [passed()], { projectName: "beta" }), spec("adds 2", [failed()], { projectName: "beta" }),
    ], { projects: ["alpha", "beta"] });
    expect(at(3).health).toBe("failing");
    expect(at(3).generatedCases).toEqual([
      { titlePath: ["adds 1"], projectName: "alpha", health: "passing" }, { titlePath: ["adds 1"], projectName: "beta", health: "passing" },
      { titlePath: ["adds 2"], projectName: "alpha", health: "passing" }, { titlePath: ["adds 2"], projectName: "beta", health: "failing" },
    ]);
    const byName = (name: string) => built.projects.find((row) => inventory.projects.find((project) => project.id === row.id)?.name === name)!;
    expect(byName("alpha")).toMatchObject({ health: "passing", evidence: { denominator: 2, passed: 2 } });
    expect(byName("beta")).toMatchObject({ health: "failing", evidence: { denominator: 2, passed: 1, failed: 1 } });
  });

  it("a literal test keeps the result that carries its exact title, even where a parametrised call could have generated it", () => {
    const { built, at } = bind(`${HEAD}test('adds 1', () => {});\nfor (const n of [2, 3]) test(\`adds \${n}\`, () => {});\n`, [spec("adds 1", [failed()]), spec("adds 2", [passed()]), spec("adds 3", [passed()])]);
    expect(at(2)).toMatchObject({ health: "failing", evidence: { denominator: 1, failed: 1 } });
    expect(at(3)).toMatchObject({ health: "passing", evidence: { denominator: 2, passed: 2 }, generatedCases: [{ titlePath: ["adds 2"] }, { titlePath: ["adds 3"] }] });
    expect(built.reportOnlyTests).toEqual([]);
  });

  // Several parametrised calls in one file, read in one run: a result must reach its own call whatever order the report lists them in.
  const TWO_CALLS = `${HEAD}for (const n of [1, 2]) test(\`adds \${n}\`, () => {});\nfor (const n of [1, 2]) test(\`adds \${n} twice\`, () => {});\n`;
  it.each([["as declared", false], ["reversed", true]] as const)("two calls whose titles overlap each take their own results, with the report %s", (_name, reversed) => {
    const specs = [spec("adds 1", [passed()]), spec("adds 2", [passed()]), spec("adds 1 twice", [failed()]), spec("adds 2 twice", [failed()])];
    const { built, at } = bind(TWO_CALLS, reversed ? specs.reverse() : specs);
    // "adds 1 twice" fits both calls; the one with more fixed text in its title wrote it.
    expect(at(2)).toMatchObject({ health: "passing", evidence: { denominator: 2, passed: 2 }, generatedCases: [{ titlePath: ["adds 1"] }, { titlePath: ["adds 2"] }] });
    expect(at(3)).toMatchObject({ health: "failing", evidence: { denominator: 2, failed: 2 }, generatedCases: [{ titlePath: ["adds 1 twice"] }, { titlePath: ["adds 2 twice"] }] });
    expect(built.reportOnlyTests).toEqual([]);
  });

  const TWINS = `${HEAD}for (const n of [1, 2]) test(\`case \${n}\`, () => {});\nfor (const n of [3, 4]) test(\`case \${n}\`, () => {});\n`;
  it.each([["as declared", false], ["reversed", true]] as const)("two calls with the same title text are told apart by the source line the report gives, with the report %s", (_name, reversed) => {
    const specs = [spec("case 1", [passed()], { line: 2 }), spec("case 2", [passed()], { line: 2 }), spec("case 3", [failed()], { line: 3 }), spec("case 4", [passed()], { line: 3 })];
    const { built, at } = bind(TWINS, reversed ? specs.reverse() : specs);
    expect(at(2)).toMatchObject({ health: "passing", generatedCases: [{ titlePath: ["case 1"] }, { titlePath: ["case 2"] }] });
    expect(at(3)).toMatchObject({ health: "failing", generatedCases: [{ titlePath: ["case 3"], health: "failing" }, { titlePath: ["case 4"], health: "passing" }] });
    expect(built.reportOnlyTests).toEqual([]);
  });

  it("where nothing tells two such calls apart, each says so and the results stay listed, bound to neither", () => {
    // The Vitest and Harvey-reporter translations carry no source line.
    const { built, at } = bind(TWINS, [spec("case 1", [passed()]), spec("case 3", [failed()])]);
    for (const line of [2, 3]) {
      expect(at(line)).toMatchObject({ health: "not-assessed", evidence: { denominator: 0 }, generatedCases: [], reason: { reasonCode: "generated-results-tied", reason: expect.stringContaining("2 result(s) in the framework report fit this parametrised test and another parametrised test of the same file equally"), falsifier: expect.stringContaining("fixed text differs") } });
    }
    expect(built.reportOnlyTests.map((row) => [row.titlePath, row.health])).toEqual([[["case 1"], "passing"], [["case 3"], "failing"]]);
    expect(built.conservation.tests).toEqual({ inventory: 2, rows: 2, bound: 0, notObserved: 0, reportOnly: 2 });
    // The results still count toward the suite: they ran.
    expect(built.suites[0]).toMatchObject({ health: "failing", evidence: { denominator: 2 } });
  });

  // Vitest and the Mocha-based frameworks accept two tests of one title, and their runs apply no
  // repetition (MEASURED 2026-12-25, vitest 3.2.7: a table call whose title has no placeholder
  // reports one result per row, all under that one title). Such results are different tests.
  const SAME_TITLE = `${HEAD}test.each([[1], [2], [3]])('rejects a bad input', () => {});\nfor (const kind of ['card', 'card', 'cash']) test(\`pays by \${kind}\`, () => {});\n`;
  it.each([["as reported", false], ["reversed", true]] as const)("generated tests that share a title are separate tests when the run applied no repetition: one failing beside passes is failing, and each is counted, with the report %s", (_name, reversed) => {
    const specs = [spec("rejects a bad input", [passed()]), spec("rejects a bad input", [failed()]), spec("rejects a bad input", [passed()]), spec("pays by card", [failed()]), spec("pays by card", [passed()]), spec("pays by cash", [passed()])];
    const { built, at } = bind(SAME_TITLE, reversed ? specs.reverse() : specs);
    expect(at(2)).toMatchObject({ health: "failing", reason: null, evidence: { denominator: 3, passed: 2, failed: 1, mechanism: "single-run" } });
    expect(at(2).generatedCases).toEqual([
      { titlePath: ["rejects a bad input"], projectName: "", health: "failing" }, { titlePath: ["rejects a bad input"], projectName: "", health: "passing" }, { titlePath: ["rejects a bad input"], projectName: "", health: "passing" },
    ]);
    expect(at(3)).toMatchObject({ health: "failing", reason: null, evidence: { denominator: 3, passed: 2, failed: 1 } });
    expect(at(3).generatedCases).toEqual([
      { titlePath: ["pays by card"], projectName: "", health: "failing" }, { titlePath: ["pays by card"], projectName: "", health: "passing" }, { titlePath: ["pays by cash"], projectName: "", health: "passing" },
    ]);
    expect(built.projects[0]).toMatchObject({ health: "failing", evidence: { denominator: 6, passed: 4, failed: 2 } });
    expect(built.suites[0]).toMatchObject({ health: "failing", evidence: { denominator: 6 } });
    expect(built.summary.tests).toMatchObject({ failing: 2, flaky: 0 });
    expect(built.reportOnlyTests).toEqual([]);
  });

  // `test('checkout works', checkoutFlow)` takes a function reference, so discovery lists no row for it.
  const BARE_AND_FOREIGN = `${HEAD}for (const c of [{ name: 'case a' }]) test(c.name, () => {});\ntest('checkout works', checkoutFlow);\nfor (const view of ['prices']) test(\`guest sees \${view}\`, () => {});\n`;
  it.each([["as reported", false], ["reversed", true]] as const)("a result whose stated source line belongs to another call is not taken on title shape, and stays report-only, with the report %s", (_name, reversed) => {
    const specs = [spec("case a", [passed()], { line: 2 }), spec("checkout works", [failed()], { line: 3 }), spec("guest sees prices", [passed()], { line: 4 }), spec("guest sees totals", [failed()], { line: 9 })];
    const { built, at, inventory } = bind(BARE_AND_FOREIGN, reversed ? specs.reverse() : specs);
    expect(inventory.tests).toHaveLength(2);
    expect(at(2)).toMatchObject({ health: "passing", reason: null, evidence: { denominator: 1, passed: 1 }, generatedCases: [{ titlePath: ["case a"], health: "passing" }] });
    expect(at(2).generatedCases).toHaveLength(1);
    expect(at(4)).toMatchObject({ health: "passing", reason: null, evidence: { denominator: 1, passed: 1 }, generatedCases: [{ titlePath: ["guest sees prices"], health: "passing" }] });
    expect(at(4).generatedCases).toHaveLength(1);
    expect(built.reportOnlyTests.map((row) => [row.titlePath, row.health]).sort()).toEqual([[["checkout works"], "failing"], [["guest sees totals"], "failing"]]);
    expect(built.conservation.tests).toEqual({ inventory: 2, rows: 2, bound: 2, notObserved: 0, reportOnly: 2 });
    expect(built.suites[0]).toMatchObject({ health: "failing", evidence: { denominator: 4, passed: 2, failed: 2 } });
  });

  it.each([["as reported", false], ["reversed", true]] as const)("where the report states no line, a test whose own title has no fixed text takes no result and says so, while a test with fixed text beside it takes its own, with the report %s", (_name, reversed) => {
    // The Vitest and Harvey-reporter translations carry no source line; `from shared helper` is what an imported helper would register in this file.
    const specs = [spec("case a", [passed()]), spec("from shared helper", [failed()]), spec("guest sees prices", [passed()])];
    const { built, at } = bind(BARE_AND_FOREIGN, reversed ? specs.reverse() : specs);
    expect(at(2)).toMatchObject({
      health: "not-assessed", evidence: { denominator: 0 }, generatedCases: [],
      reason: { reasonCode: "generated-results-unattributed", reason: expect.stringContaining("2 result(s) of its file that no other discovered test owns are therefore not bound to it"), falsifier: expect.stringContaining("title with fixed text") },
    });
    expect(at(4)).toMatchObject({ health: "passing", reason: null, generatedCases: [{ titlePath: ["guest sees prices"], health: "passing" }] });
    expect(at(4).generatedCases).toHaveLength(1);
    expect(built.reportOnlyTests.map((row) => [row.titlePath, row.health]).sort()).toEqual([[["case a"], "passing"], [["from shared helper"], "failing"]]);
    expect(built.conservation.tests).toEqual({ inventory: 2, rows: 2, bound: 1, notObserved: 0, reportOnly: 2 });
    // The unbound results still count toward the suite: they ran.
    expect(built.suites[0]).toMatchObject({ health: "failing", evidence: { denominator: 3, passed: 2, failed: 1 } });
  });

  it("a call none of whose generated tests is in the report says that, and a result of another file or another suite path is not taken", () => {
    const { built, at } = bind(`${HEAD}test.describe('group', () => { for (const n of [1, 2]) test(\`adds \${n}\`, () => {}); });\n`, [
      spec("adds 1", [passed()]),
      { path: "e2e/other.spec.ts", titlePath: ["group", "adds 1"], projectName: "", results: [passed()] },
      { path: "e2e/a.spec.ts", titlePath: ["Group", "adds 1"], projectName: "", results: [passed()] },
    ]);
    expect(at(2)).toMatchObject({ health: "present-unrun", generatedCases: [], reason: { reasonCode: "not-observed", reason: expect.stringContaining("No result in the framework report has a title this parametrised test can generate") } });
    expect(built.reportOnlyTests).toHaveLength(3);
    expect(built.conservation.tests).toMatchObject({ bound: 0, notObserved: 1, reportOnly: 3 });
  });

  it("a task that produced no report still closes a parametrised row with an empty list of generated tests", () => {
    const root = target();
    writeFileSync(join(root, "e2e", "a.spec.ts"), LOOP);
    const inventory = discoverJourneyInventory(root);
    const reason = { reasonCode: "run-timed-out", reason: "deadline", falsifier: "rerun with a larger --timeout-ms" };
    for (const tasks of [[plannedTask(inventory, root, { health: "timed-out", healthReason: reason })], []]) {
      const built = buildHealthRows(inventory, tasks, new Map(), (text) => text);
      const row = built.tests.find((entry) => entry.id === inventory.tests.find((test) => test.parametrised)!.id)!;
      expect(row.generatedCases).toEqual([]);
      expect(built.tests.find((entry) => entry.id !== row.id)).not.toHaveProperty("generatedCases");
    }
  });

  // MEASURED 2026-12-25 with vitest 3.2.7 (`vitest run --reporter=json`, node mode) on
  // src/__fixtures__/journey-parametrised/vitest-browser.browser.test.ts.txt: these are the titles its
  // JSON report carried, in this order, all passed. The report states no source line.
  const VITEST_MEASURED: [string[], string][] = [
    [["checkout"], "literal title"], [["checkout"], "adds 1"], [["checkout"], "adds 2"], [["checkout"], "doubles 1"], [["checkout"], "doubles 2"],
    [["checkout"], "row 1 sums to 2"], [["checkout"], "row 2 sums to 4"], [["checkout"], "tagged 1 then 2"], [["checkout"], "tagged 3 then 4"],
    [["checkout"], "runs under a condition"], [["as owner"], "opens the dashboard"], [["as guest"], "opens the dashboard"],
  ];
  it.each([["as reported", false], ["reversed", true]] as const)("Vitest table calls: every title the framework generated is bound to its `.each` call, with the report %s", (_name, reversed) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-journey-report-vitest-"));
    temporary.push(root);
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "each-target", private: true, scripts: { "test:browser": "vitest --browser" }, devDependencies: { vitest: "3.2.7", "@vitest/browser": "3.2.7" } }));
    writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "each-target", lockfileVersion: 3 }));
    writeFileSync(join(root, "vitest.config.ts"), `export default defineConfig({ test: { browser: { enabled: true, instances: [{ browser: "chromium" }] }, include: ["browser/**/*.browser.test.ts"] } });`);
    mkdirSync(join(root, "browser"));
    const path = "browser/parametrised.browser.test.ts";
    copyFileSync(join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "journey-parametrised", "vitest-browser.browser.test.ts.txt"), join(root, path));
    const inventory = discoverJourneyInventory(root);
    expect(inventory.suites.map((suite) => suite.adapterId)).toEqual(["vitest-browser"]);
    const measured = reversed ? [...VITEST_MEASURED].reverse() : VITEST_MEASURED;
    const parsedReport = parseVitestJsonReport(JSON.stringify({ numTotalTests: measured.length, testResults: [{ name: join(root, path), status: "passed", message: "", assertionResults: measured.map(([ancestorTitles, title]) => ({ ancestorTitles, title, status: "passed", failureMessages: [] })) }] }), root);
    if (!parsedReport.ok) throw new Error(parsedReport.problem);
    const task = plannedTask(inventory, root);
    const built = buildHealthRows(inventory, [task], new Map([[task.id, { taskId: task.id, specs: flattenPlaywrightReport(parsedReport.report, root), repeatEach: 1, retries: 0 }]]), (text) => text);
    const cases = Object.fromEntries(built.tests.map((row) => [inventory.tests.find((test) => test.id === row.id)!.titlePath.join(" › "), row.generatedCases?.map((entry) => (entry.titlePath[0] === "checkout" ? entry.titlePath[1] : entry.titlePath[0])) ?? "literal"]));
    expect(cases).toEqual({
      "checkout › literal title": "literal", "checkout › runs under a condition": "literal",
      "checkout › adds ${n}": ["adds 1", "adds 2"], "checkout › doubles %i": ["doubles 1", "doubles 2"],
      "checkout › row $a sums to $sum": ["row 1 sums to 2", "row 2 sums to 4"], "checkout › tagged $a then $b": ["tagged 1 then 2", "tagged 3 then 4"],
      "as %s › opens the dashboard": ["as guest", "as owner"],
    });
    expect(built.tests.every((row) => row.health === "passing")).toBe(true);
    expect(built.reportOnlyTests).toEqual([]);
    expect(built.conservation.tests).toEqual({ inventory: 7, rows: 7, bound: 7, notObserved: 0, reportOnly: 0 });
  });

  // One task can run several suites. Every suite's rows are decided before a result is called
  // report-only, in either suite order and either report order.
  it.each([["suites as discovered", false, false], ["suites reversed", true, false], ["report reversed", false, true], ["both reversed", true, true]] as const)("two suites in one task each keep their own results (%s)", (_name, suitesReversed, reportReversed) => {
    const root = target();
    writeFileSync(join(root, "e2e", "a.spec.ts"), LOOP);
    writeFileSync(join(root, "playwright.smoke.config.ts"), "import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './tests' });\n");
    mkdirSync(join(root, "tests"));
    writeFileSync(join(root, "tests", "b.spec.ts"), `${HEAD}test('three', () => {});\nfor (const n of [1, 2]) test(\`checks \${n}\`, () => {});\n`);
    const discovered = discoverJourneyInventory(root);
    expect(discovered.suites).toHaveLength(2);
    const inventory = suitesReversed ? { ...discovered, suites: [...discovered.suites].reverse() } : discovered;
    const task = { ...plannedTask(discovered, root), suiteIds: discovered.suites.map((suite) => suite.id), testIds: discovered.tests.map((test) => test.id) };
    const smoke = (title: string, results: PlaywrightResult[]): FlattenedSpec => ({ path: "tests/b.spec.ts", titlePath: [title], projectName: "", results });
    const specs = [spec("one", [passed()]), spec("adds 1", [passed()]), spec("adds 2", [passed()]), smoke("three", [passed()]), smoke("checks 1", [passed()]), smoke("checks 2", [failed()])];
    const built = buildHealthRows(inventory, [task], new Map([[task.id, { taskId: task.id, specs: reportReversed ? specs.reverse() : specs, repeatEach: 1, retries: 0 }]]), (text) => text);
    const health = Object.fromEntries(built.tests.map((row) => [discovered.tests.find((test) => test.id === row.id)!.title, row.health]));
    expect(health).toEqual({ one: "passing", "adds ${n}": "passing", three: "passing", "checks ${n}": "failing" });
    expect(built.reportOnlyTests, "no result a discovered test owns is also listed as undiscovered").toEqual([]);
    expect(built.conservation.tests).toEqual({ inventory: 4, rows: 4, bound: 4, notObserved: 0, reportOnly: 0 });
  });
});

describe("task classification", () => {
  const root = () => target();
  const task = (r: string) => plannedTask(discoverJourneyInventory(r), r);
  const base = (r: string) => ({ task: task(r), state: "exited" as const, exitCode: 1, signal: null, outputText: "", timeoutMs: 1000, redact: String });

  it("separates spawn failure, Harvey's deadline and foreign signals from framework verdicts", () => {
    const r = root();
    expect(classifyTask({ ...base(r), state: "spawn-failed", exitCode: null, errorCode: "ENOENT", report: { status: "absent" } })).toMatchObject({ health: "not-assessed", reason: { reasonCode: "spawn-failed", falsifier: "command -v npm >/dev/null 2>&1" } });
    expect(classifyTask({ ...base(r), state: "timed-out", exitCode: null, signal: "SIGTERM", report: { status: "absent" } })).toMatchObject({ health: "timed-out", evidence: "harvey-deadline", reason: { reasonCode: "run-timed-out", reason: expect.stringContaining("1000 ms") } });
    expect(classifyTask({ ...base(r), state: "signaled", exitCode: null, signal: "SIGSEGV", report: { status: "absent" } })).toMatchObject({ health: "crashed", reason: { reasonCode: "process-signaled" } });
  });

  it("reads exit-code-only outcomes without inventing a product failure", () => {
    const r = root();
    expect(classifyTask({ ...base(r), exitCode: 0, report: { status: "not-expected" } })).toMatchObject({ health: "passing", evidence: "exit-code-only" });
    expect(classifyTask({ ...base(r), exitCode: 1, report: { status: "not-expected" } })).toMatchObject({ health: "not-assessed", evidence: "exit-code-only", reason: { reasonCode: "exit-nonzero-unclassified" } });
  });

  it("classifies a missing or damaged report and the measured zero-test error shapes", () => {
    const r = root();
    expect(classifyTask({ ...base(r), outputText: "SyntaxError: /x/playwright.config.ts: Unexpected token (2:48)", report: { status: "absent" } })).toMatchObject({ health: "crashed", reason: { reasonCode: "framework-startup-error" }, matched: ["SyntaxError:"] });
    expect(classifyTask({ ...base(r), report: { status: "absent" } })).toMatchObject({ health: "crashed", reason: { reasonCode: "report-missing" } });
    expect(classifyTask({ ...base(r), exitCode: 0, report: { status: "unreadable", problem: "report is not valid JSON" } })).toMatchObject({ health: "not-assessed", reason: { reasonCode: "report-unreadable" } });
    expect(classifyTask({ ...base(r), report: { status: "parsed", value: report(r, [], { errors: ["Error: Process from config.webServer was not able to start. Exit code: 3"] }) } })).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-service" } });
    expect(classifyTask({ ...base(r), report: { status: "parsed", value: report(r, [], { errors: ["Error: No tests found"] }) } })).toMatchObject({ health: "present-unrun", reason: { reasonCode: "no-tests-found" } });
    expect(classifyTask({ ...base(r), report: { status: "parsed", value: report(r, [], { errors: ["Error: Cannot find module './does-not-exist.js'\nRequire stack: …", "Error: No tests found"] }) } })).toMatchObject({ health: "crashed", reason: { reasonCode: "suite-load-error" } });
    expect(classifyTask({ ...base(r), report: { status: "parsed", value: report(r, [{ title: "one", results: [passed()] }]) } })).toMatchObject({ health: "passing", evidence: "machine-report" });
  });
});

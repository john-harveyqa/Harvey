import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { planJourneyRun } from "./journey-run-plan.js";
import { buildHealthRows, classifyTask, flattenPlaywrightReport, parsePlaywrightJsonReport, type ParsedTaskReport, type PlaywrightJsonReport, type PlaywrightResult } from "./journey-run-report.js";
import type { JourneyRunTaskV1 } from "./journey-run-schema.js";
import type { JourneyInventoryV1 } from "./journey-schema.js";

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

function plannedTask(inventory: JourneyInventoryV1, root: string, overrides: Partial<JourneyRunTaskV1> = {}): JourneyRunTaskV1 {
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
      { path: "e2e/a.spec.ts", titlePath: ["one"], projectName: "", results: [passed()] },
      { path: "e2e/a.spec.ts", titlePath: ["group", "two"], projectName: "beta", results: [passed()] },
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

describe("task classification", () => {
  const root = () => target();
  const task = (r: string) => plannedTask(discoverJourneyInventory(r), r);
  const base = (r: string) => ({ task: task(r), state: "exited" as const, exitCode: 1, signal: null, outputText: "", timeoutMs: 1000 });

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

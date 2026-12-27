import { EventEmitter } from "node:events";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { classifyTask, flattenPlaywrightReport, parseFrameworkReport } from "./journey-run-report.js";
import { parseHarveyReporterReport } from "./journey-run-report-reporter.js";

const ROOT = "/work/target";
const REPORTERS = fileURLToPath(new URL("./journey-reporters/", import.meta.url));
const temporary: string[] = [];
afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); vi.restoreAllMocks(); });
const scratch = (): string => { const dir = mkdtempSync(join(tmpdir(), "harvey-journey-reporter-")); temporary.push(dir); return dir; };

// The document shape both reporters wrote against the real frameworks on 2026-11-10 (cypress 16.2.0 and
// @wdio/cli 10.1.0, `retries: 2`): a passing test, a failing one (three attempts), a flaky one (a failed
// attempt then a pass), a skipped one and a nested describe.
const MEASURED = {
  schemaVersion: 1,
  reporter: "harvey-cypress",
  specs: [
    { file: `${ROOT}/cypress/e2e/account.cy.js`, tests: [{ titlePath: ["account", "profile", "shows the name"], attempts: [{ status: "passed" }] }], errors: [] },
    {
      file: `${ROOT}/cypress/e2e/checkout.cy.js`,
      tests: [
        { titlePath: ["checkout", "renders the cart total"], attempts: [{ status: "passed" }] },
        { titlePath: ["checkout", "rejects an expired coupon"], attempts: [{ status: "failed", message: "expected 2 to equal 3" }, { status: "failed", message: "expected 2 to equal 3" }, { status: "failed", message: "expected 2 to equal 3" }] },
        { titlePath: ["checkout", "recovers on retry"], attempts: [{ status: "failed", message: "expected 1 to be above 1" }, { status: "passed" }] },
        { titlePath: ["checkout", "is skipped by the suite"], attempts: [{ status: "skipped" }] },
      ],
      errors: [],
    },
  ],
};

describe("parseHarveyReporterReport", () => {
  it("normalizes the measured document so flattening binds each test to its spec path and title path", () => {
    const parsed = parseHarveyReporterReport(JSON.stringify(MEASURED), ROOT);
    if (!parsed.ok) throw new Error(parsed.problem);
    expect(parsed.report.stats).toEqual({ expected: 2, unexpected: 1, flaky: 1, skipped: 1 });
    const rows = flattenPlaywrightReport(parsed.report, ROOT);
    expect(rows.map((row) => `${row.path} :: ${row.titlePath.join(" > ")}`)).toEqual([
      "cypress/e2e/account.cy.js :: account > profile > shows the name",
      "cypress/e2e/checkout.cy.js :: checkout > renders the cart total",
      "cypress/e2e/checkout.cy.js :: checkout > rejects an expired coupon",
      "cypress/e2e/checkout.cy.js :: checkout > recovers on retry",
      "cypress/e2e/checkout.cy.js :: checkout > is skipped by the suite",
    ]);
    const byTitle = new Map(rows.map((row) => [row.titlePath.at(-1), row.results.map((result) => `${result.status}@${result.retry}`)]));
    expect(byTitle.get("rejects an expired coupon")).toEqual(["failed@0", "failed@1", "failed@2"]);
    expect(byTitle.get("recovers on retry")).toEqual(["failed@0", "passed@1"]);
    expect(byTitle.get("is skipped by the suite")).toEqual(["skipped@0"]);
    expect(parseFrameworkReport("cypress-harvey-reporter", JSON.stringify(MEASURED), ROOT)).toEqual(parsed);
    expect(parseFrameworkReport("webdriverio-harvey-reporter", JSON.stringify(MEASURED), ROOT)).toEqual(parsed);
  });

  it("carries a failing attempt's message and a spec-level error through to the classifier's inputs", () => {
    const text = JSON.stringify({ ...MEASURED, specs: [{ file: `${ROOT}/e2e/a.e2e.js`, tests: [], errors: ["before each hook failed"] }] });
    const parsed = parseHarveyReporterReport(text, ROOT);
    if (!parsed.ok) throw new Error(parsed.problem);
    expect(parsed.report.errors).toEqual([{ message: "before each hook failed" }]);
    expect(flattenPlaywrightReport(parsed.report, ROOT)).toEqual([]);
  });

  it.each([
    ["not JSON", "{", /not valid JSON/],
    ["a foreign document", JSON.stringify({ numTotalTests: 1, testResults: [] }), /lacks schemaVersion 1 and specs/],
    ["a spec with no file", JSON.stringify({ ...MEASURED, specs: [{ file: null, tests: [], errors: [] }] }), /names no spec file/],
    ["a spec outside the target", JSON.stringify({ ...MEASURED, specs: [{ file: "/elsewhere/a.cy.js", tests: [], errors: [] }] }), /outside the target/],
    ["a test with no attempts", JSON.stringify({ ...MEASURED, specs: [{ file: `${ROOT}/a.cy.js`, tests: [{ titlePath: ["t"], attempts: [] }], errors: [] }] }), /not a test with titlePath and attempts/],
    ["an attempt with an unknown status", JSON.stringify({ ...MEASURED, specs: [{ file: `${ROOT}/a.cy.js`, tests: [{ titlePath: ["t"], attempts: [{ status: "timedOut" }] }], errors: [] }] }), /not a test with titlePath and attempts/],
  ])("refuses %s as a typed problem, never a clean parse", (_name, text, problem) => {
    const parsed = parseHarveyReporterReport(text, ROOT);
    expect(parsed.ok).toBe(false);
    expect(parsed.ok ? "" : parsed.problem).toMatch(problem);
  });

  it("a report with no specs at all is a run that collected nothing, classified like Playwright's empty report", () => {
    const parsed = parseHarveyReporterReport(JSON.stringify({ ...MEASURED, specs: [] }), ROOT);
    if (!parsed.ok) throw new Error(parsed.problem);
    const task = { id: "t", adapterId: "cypress", argv: ["npm"] } as never;
    expect(classifyTask({ task, state: "exited", exitCode: 0, signal: null, outputText: "", report: { status: "parsed", value: parsed.report }, timeoutMs: 1000, redact: String })).toMatchObject({ health: "present-unrun", reason: { reasonCode: "no-tests-found" } });
  });
});

describe("the Cypress reporter module", () => {
  // The event sequence MEASURED 2026-11-10 against cypress 16.2.0: a test event with its parents, a `retry`
  // event per failed attempt carrying a parentless copy (same `order`, `err` set), then the settling event.
  function drive(): { document: { specs: { file: string; tests: { titlePath: string[]; attempts: { status: string; message?: string }[] }[]; errors: string[] }[] }; reportPath: string } {
    const dir = scratch();
    const reportPath = join(dir, "report.json");
    vi.stubEnv("HARVEY_JOURNEY_REPORT_PATH", reportPath);
    const require = createRequire(import.meta.url);
    const Reporter = require("./journey-reporters/cypress-reporter.cjs") as (runner: EventEmitter & { suite: { file: string } }) => void;
    const runner = Object.assign(new EventEmitter(), { suite: { file: "cypress/e2e/checkout.cy.js" } });
    Reporter(runner);
    const root = { title: "" };
    const suite = { title: "checkout", parent: root };
    const test = (order: number, title: string) => ({ order, title, parent: suite });
    const copy = (order: number, title: string, message: string) => ({ order, title, err: { message } });
    const flaky = test(1, "recovers"); const failing = test(2, "rejects"); const skipped = test(3, "later"); const passing = test(0, "renders");
    runner.emit("test", passing); runner.emit("pass", passing);
    runner.emit("test", flaky); runner.emit("retry", copy(1, "recovers", "first attempt failed")); runner.emit("pass", flaky);
    runner.emit("test", failing); runner.emit("retry", copy(2, "rejects", "nope")); runner.emit("fail", failing, { message: "nope" });
    runner.emit("pending", skipped); runner.emit("test", skipped);
    runner.emit("fail", { title: "\"before each\" hook", type: "hook" }, { message: "hook exploded" });
    runner.emit("end");
    vi.unstubAllEnvs();
    return { document: JSON.parse(readFileSync(reportPath, "utf8")), reportPath };
  }

  it("records each attempt in order, binds the title path through the parent chain, and files a hook failure as a spec error", () => {
    const { document } = drive();
    expect(document.specs).toHaveLength(1);
    expect(document.specs[0]!.file.endsWith("/cypress/e2e/checkout.cy.js")).toBe(true);
    expect(document.specs[0]!.tests).toEqual([
      { titlePath: ["checkout", "renders"], attempts: [{ status: "passed" }] },
      { titlePath: ["checkout", "recovers"], attempts: [{ status: "failed", message: "first attempt failed" }, { status: "passed" }] },
      { titlePath: ["checkout", "rejects"], attempts: [{ status: "failed", message: "nope" }, { status: "failed", message: "nope" }] },
      { titlePath: ["checkout", "later"], attempts: [{ status: "skipped" }] },
    ]);
    expect(document.specs[0]!.errors).toEqual(["hook exploded"]);
  });

  it("refuses to run without the report path rather than writing nowhere", () => {
    vi.stubEnv("HARVEY_JOURNEY_REPORT_PATH", "");
    const Reporter = createRequire(import.meta.url)("./journey-reporters/cypress-reporter.cjs") as (runner: EventEmitter) => void;
    expect(() => Reporter(new EventEmitter())).toThrow(/HARVEY_JOURNEY_REPORT_PATH is not set/);
  });
});

describe("the WebdriverIO reporter module", () => {
  // @wdio/reporter is resolved from the worker's working directory, so a stand-in base class is placed where
  // the target's node_modules would be and the module is loaded with that directory as cwd, as wdio's worker does.
  function loadWithStubBase(): { Reporter: new (options: object) => Record<string, (arg: unknown) => void>; reportPath: string } {
    const dir = scratch();
    const stub = join(dir, "node_modules", "@wdio", "reporter");
    mkdirSync(stub, { recursive: true });
    writeFileSync(join(stub, "package.json"), JSON.stringify({ name: "@wdio/reporter", version: "0.0.0", main: "index.cjs" }));
    writeFileSync(join(stub, "index.cjs"), "class WDIOReporter { constructor(options) { this.options = options; } }\nmodule.exports = { default: WDIOReporter };\n");
    const reportPath = join(dir, "report.json");
    vi.spyOn(process, "cwd").mockReturnValue(dir);
    vi.stubEnv("HARVEY_JOURNEY_REPORT_PATH", reportPath);
    const fresh = createRequire(import.meta.url);
    delete fresh.cache[fresh.resolve("./journey-reporters/wdio-reporter.cjs")];
    return { Reporter: fresh("./journey-reporters/wdio-reporter.cjs") as never, reportPath };
  }

  it("records attempts from the retry, pass, fail and skip events, with the title path from the suite stack", () => {
    const { Reporter, reportPath } = loadWithStubBase();
    const reporter = new Reporter({}) as unknown as Record<string, (arg?: unknown) => void>;
    const file = "/work/target/e2e/checkout.e2e.js";
    reporter.onSuiteStart!({ title: "checkout", file });
    reporter.onTestRetry!({ title: "recovers", error: { message: "first" } }); reporter.onTestPass!({ title: "recovers" });
    reporter.onTestRetry!({ title: "rejects", error: { message: "nope" } }); reporter.onTestFail!({ title: "rejects", error: { message: "nope" } });
    reporter.onTestSkip!({ title: "later" });
    reporter.onHookEnd!({ error: { message: "hook exploded" } });
    reporter.onSuiteEnd!();
    reporter.onRunnerEnd!();
    expect(JSON.parse(readFileSync(reportPath, "utf8"))).toEqual({
      schemaVersion: 1, reporter: "harvey-webdriverio",
      specs: [{ file, errors: ["hook exploded"], tests: [
        { titlePath: ["checkout", "recovers"], attempts: [{ status: "failed", message: "first" }, { status: "passed" }] },
        { titlePath: ["checkout", "rejects"], attempts: [{ status: "failed", message: "nope" }, { status: "failed", message: "nope" }] },
        { titlePath: ["checkout", "later"], attempts: [{ status: "skipped" }] },
      ] }],
    });
  });

  it("writes nothing for a worker that never saw a suite, so an empty run is not a spec with a null path", () => {
    const { Reporter, reportPath } = loadWithStubBase();
    (new Reporter({}) as unknown as Record<string, () => void>).onRunnerEnd!();
    expect(existsSync(reportPath)).toBe(false);
  });
});

describe("record-spec under parallel workers", () => {
  it("keeps every spec when many processes append at once, and leaves no lock or staging file behind", async () => {
    const dir = scratch();
    const reportPath = join(dir, "report.json");
    const script = `const record = require(${JSON.stringify(join(REPORTERS, "record-spec.cjs"))}); record(${JSON.stringify(reportPath)}, "harvey-cypress", { file: process.argv[1], tests: [], errors: [] });`;
    const exits = await Promise.all(Array.from({ length: 12 }, (_unused, index) => new Promise<number | null>((resolveExit) => {
      const child = spawn(process.execPath, ["-e", script, `/work/target/spec-${index}.cy.js`], { stdio: "ignore" });
      child.on("exit", resolveExit);
    })));
    expect(exits).toEqual(Array<number>(12).fill(0));
    const document = JSON.parse(readFileSync(reportPath, "utf8")) as { specs: { file: string }[] };
    expect(document.specs.map((spec) => spec.file).sort()).toEqual(Array.from({ length: 12 }, (_unused, index) => `/work/target/spec-${index}.cy.js`).sort());
    expect(existsSync(`${reportPath}.lock`)).toBe(false);
    expect(existsSync(`${reportPath}.staging`)).toBe(false);
  });
});

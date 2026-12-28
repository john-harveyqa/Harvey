// M8 Journey Coverage — framework report parsing, identity binding and run-health classification
// (GitLab #1159).
//
// The Playwright JSON reporter shape below was MEASURED 2026-10-20 against playwright 1.61.1:
// `{ config: { rootDir, projects: [{ id, name, outputDir, repeatEach, retries }] }, suites: [...],
// errors: [{ message }], stats: { expected, unexpected, flaky, skipped } }`; a file-level suite
// carries `title === file`; `--repeat-each N` emits N spec entries with the same title and line;
// `--retries` emits one spec whose test has `status: "flaky"` and N+1 results; a missing web server
// or no tests produce zero suites and a top-level `errors[]` entry; a missing browser is a result
// error beginning `browserType.launch:`.
import { relative, resolve } from "node:path";
import { parseHarveyReporterReport } from "./journey-run-report-reporter.js";
import { parseVitestJsonReport } from "./journey-run-report-vitest.js";
import { executionProfileFor, type JourneyExecutionProfile } from "./journey-run-registry.js";
import { matchesGeneratedTitlePath, type JourneyInventoryV2, type JourneyProject, type JourneyTest } from "./journey-schema.js";
import { NOTHING_REMOVED, redactTerminalText, stripTerminalControls, type TerminalRedactor } from "./terminal-controls.js";
import {
  emptyEvidence,
  emptyHealthCounts,
  type JourneyClassificationEvidence,
  type JourneyGeneratedCaseV1,
  type JourneyHealthCounts,
  type JourneyHealthEvidence,
  type JourneyHealthState,
  type JourneyProjectHealthV1,
  type JourneyReportExpectation,
  type JourneyReportOnlyTestV1,
  type JourneyRunConservationV1,
  type JourneyRunReason,
  type JourneyRunTaskV1,
  type JourneySuiteHealthV1,
  type JourneyTestHealthV1,
} from "./journey-run-schema.js";

export interface PlaywrightResult {
  status: "passed" | "failed" | "timedOut" | "skipped" | "interrupted";
  retry: number;
  duration?: number;
  error?: { message?: string };
  errors?: { message?: string }[];
  attachments?: { name: string; contentType: string; path?: string }[];
}

interface PlaywrightTest {
  projectName: string;
  projectId?: string;
  status: "expected" | "unexpected" | "flaky" | "skipped";
  results: PlaywrightResult[];
}

interface PlaywrightSpec {
  title: string;
  ok: boolean;
  file: string;
  line: number;
  tests: PlaywrightTest[];
}

interface PlaywrightSuite {
  title: string;
  file: string;
  specs?: PlaywrightSpec[];
  suites?: PlaywrightSuite[];
}

export interface PlaywrightJsonReport {
  config: { rootDir: string; projects: { id?: string; name: string; outputDir: string; repeatEach?: number; retries?: number }[] };
  suites: PlaywrightSuite[];
  errors: { message?: string }[];
  stats: { expected: number; unexpected: number; flaky: number; skipped: number };
}

export interface FlattenedSpec {
  /** Repository-relative POSIX path of the spec file. */
  path: string;
  titlePath: string[];
  projectName: string;
  results: PlaywrightResult[];
  /** The 1-based source line of the test call, when the report states one. */
  line?: number;
}

const RESULT_STATUSES = new Set(["passed", "failed", "timedOut", "skipped", "interrupted"]);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Structural validation of the measured reporter shape; a truncated or foreign file is a typed problem, never a clean parse. */
export function parsePlaywrightJsonReport(text: string): { ok: true; report: PlaywrightJsonReport } | { ok: false; problem: string } {
  let value: unknown;
  try { value = JSON.parse(text); } catch (error) { return { ok: false, problem: `report is not valid JSON (${error instanceof Error ? error.message.slice(0, 120) : "parse error"})` }; }
  if (!isObject(value)) return { ok: false, problem: "report is not an object" };
  if (!isObject(value.config) || typeof value.config.rootDir !== "string" || !Array.isArray(value.config.projects)) return { ok: false, problem: "report.config lacks rootDir/projects" };
  if (!Array.isArray(value.suites) || !Array.isArray(value.errors) || !isObject(value.stats)) return { ok: false, problem: "report lacks suites/errors/stats" };
  for (const key of ["expected", "unexpected", "flaky", "skipped"]) if (!Number.isInteger(value.stats[key])) return { ok: false, problem: `report.stats.${key} is not an integer` };
  const checkSuite = (suite: unknown, at: string): string | null => {
    if (!isObject(suite) || typeof suite.title !== "string" || typeof suite.file !== "string") return `${at} is not a suite`;
    for (const [index, spec] of (Array.isArray(suite.specs) ? suite.specs : []).entries()) {
      if (!isObject(spec) || typeof spec.title !== "string" || typeof spec.file !== "string" || !Array.isArray(spec.tests)) return `${at}.specs[${index}] is not a spec`;
      for (const [testIndex, test] of spec.tests.entries()) {
        if (!isObject(test) || typeof test.projectName !== "string" || !Array.isArray(test.results)) return `${at}.specs[${index}].tests[${testIndex}] is not a test`;
        for (const [resultIndex, result] of test.results.entries()) {
          if (!isObject(result) || !RESULT_STATUSES.has(String(result.status)) || !Number.isInteger(result.retry)) return `${at}.specs[${index}].tests[${testIndex}].results[${resultIndex}] is not a result`;
        }
      }
    }
    for (const [index, child] of (Array.isArray(suite.suites) ? suite.suites : []).entries()) {
      const problem = checkSuite(child, `${at}.suites[${index}]`);
      if (problem) return problem;
    }
    return null;
  };
  for (const [index, suite] of value.suites.entries()) {
    const problem = checkSuite(suite, `report.suites[${index}]`);
    if (problem) return { ok: false, problem };
  }
  return { ok: true, report: value as unknown as PlaywrightJsonReport };
}

export function flattenPlaywrightReport(report: PlaywrightJsonReport, targetRoot: string): FlattenedSpec[] {
  const rows: FlattenedSpec[] = [];
  const root = resolve(targetRoot);
  const walk = (suite: PlaywrightSuite, titles: readonly string[]): void => {
    const own = suite.title === suite.file ? titles : [...titles, suite.title];
    for (const spec of suite.specs ?? []) {
      const absolute = resolve(report.config.rootDir, spec.file);
      const path = relative(root, absolute).split("\\").join("/");
      for (const test of spec.tests) rows.push({ path, titlePath: [...own, spec.title], projectName: test.projectName, results: test.results, ...(Number.isInteger(spec.line) && spec.line > 0 ? { line: spec.line } : {}) });
    }
    for (const child of suite.suites ?? []) walk(child, own);
  };
  for (const suite of report.suites) walk(suite, []);
  return rows;
}

function reportErrorMessages(report: PlaywrightJsonReport): string[] {
  return report.errors.map((error) => (typeof error.message === "string" ? error.message : "")).filter(Boolean);
}

function resultMessages(results: readonly PlaywrightResult[]): string[] {
  const messages: string[] = [];
  for (const result of results) {
    if (typeof result.error?.message === "string") messages.push(result.error.message);
    for (const error of result.errors ?? []) if (typeof error.message === "string") messages.push(error.message);
  }
  return [...new Set(messages)];
}

function matches(patterns: readonly RegExp[], texts: readonly string[]): string[] {
  const matched: string[] = [];
  for (const pattern of patterns) for (const text of texts) if (pattern.test(text)) { matched.push(pattern.source); break; }
  return matched;
}

function evidenceOf(results: readonly PlaywrightResult[], repeatEach: number, retries: number): JourneyHealthEvidence {
  const evidence = emptyEvidence();
  for (const result of results) {
    evidence.denominator += 1;
    if (result.status === "passed") evidence.passed += 1;
    else if (result.status === "failed") evidence.failed += 1;
    else if (result.status === "timedOut") evidence.timedOut += 1;
    else if (result.status === "skipped") evidence.skipped += 1;
    else evidence.interrupted += 1;
  }
  const retried = results.some((result) => result.retry > 0) || retries > 0;
  evidence.mechanism = results.length === 0 ? "none" : repeatEach > 1 && retried ? "repeat-each+retries" : repeatEach > 1 ? "repeat-each" : retried ? "retries" : "single-run";
  return evidence;
}

const PRIORITY: readonly JourneyHealthState[] = ["crashed", "timed-out", "failing", "flaky", "passing", "not-assessed", "present-unrun"];

function worst(states: readonly JourneyHealthState[]): JourneyHealthState | undefined {
  for (const state of PRIORITY) if (states.includes(state)) return state;
  return undefined;
}

function sumEvidence(rows: readonly JourneyHealthEvidence[]): JourneyHealthEvidence {
  const total = emptyEvidence();
  const mechanisms = new Set<JourneyHealthEvidence["mechanism"]>();
  for (const row of rows) {
    total.denominator += row.denominator; total.passed += row.passed; total.failed += row.failed;
    total.timedOut += row.timedOut; total.skipped += row.skipped; total.interrupted += row.interrupted;
    if (row.mechanism !== "none") mechanisms.add(row.mechanism);
  }
  total.mechanism = mechanisms.size === 1 ? [...mechanisms][0]! : mechanisms.size > 1 ? "repeat-each+retries" : "none";
  return total;
}

interface TestClassification {
  health: JourneyHealthState;
  reason: JourneyRunReason | null;
  evidence: JourneyHealthEvidence;
  diagnostics: string[];
}

// Playwright colorizes expect() messages inside the JSON report even under NO_COLOR/FORCE_COLOR=0
// (MEASURED 2026-10-20); diagnostics are plain text for the client deliverable, so its colours go.
const COLOUR = new RegExp(`${String.fromCharCode(0x1b)}\\[[0-9;]*[A-Za-z]`, "g");
const MAX_DIAGNOSTIC = 512;

/** A redaction, with the one other readings of a text are given when it is not the same. */
type Redaction = ((text: string) => string) | TerminalRedactor;
const redactorOf = (redaction: Redaction): TerminalRedactor => (typeof redaction === "function" ? { redact: redaction, read: redaction } : redaction);

/** `text`, a string of the parsed report, as a reason or a row quotes it. */
export const quotedFromReport = (text: string, redact: Redaction, cut = (whole: string): string => whole): string => {
  if (typeof redact === "function" && stripTerminalControls(text) === text) return cut(text);
  return redactTerminalText(text, { ...redactorOf(redact), redact: (written) => written }, { removes: NOTHING_REMOVED, cut });
};

function classifyResults(results: readonly PlaywrightResult[], profile: JourneyExecutionProfile, repeatEach: number, retries: number, redact: Redaction): TestClassification {
  const evidence = evidenceOf(results, repeatEach, retries);
  const messages = resultMessages(results);
  const diagnostics = messages.slice(0, 3).map((message) => redactTerminalText(message, redactorOf(redact), { removes: [COLOUR], cut: (whole) => whole.slice(0, MAX_DIAGNOSTIC) }));
  const browser = matches(profile.classifiers.missingBrowser, messages);
  if (browser.length > 0) {
    return { health: "present-unrun", evidence, diagnostics, reason: { reasonCode: "missing-browser", reason: `The framework could not launch the declared browser (${diagnostics[0] ?? "launch failure"}); this is missing provisioning, not a product failure.`, falsifier: "Install the browser the suite declares (for Playwright: `npx playwright install <browser>` in the target) so the launch error disappears, then rerun." } };
  }
  const failures = evidence.failed + evidence.timedOut + evidence.interrupted;
  if (evidence.denominator === 0) return { health: "present-unrun", evidence, diagnostics, reason: { reasonCode: "not-observed", reason: "The discovered test produced no result in the framework report; it was present but not executed in this run.", falsifier: "Run the declared command with the framework's list mode and confirm the test is collected under the same file and title path." } };
  if (evidence.skipped === evidence.denominator) return { health: "present-unrun", evidence, diagnostics, reason: { reasonCode: "skipped", reason: "Every result for this test was skipped by the suite itself.", falsifier: "Remove the skip annotation or condition in the test source so at least one result executes, then rerun." } };
  if (evidence.passed > 0 && failures > 0) return { health: "flaky", evidence, diagnostics, reason: null };
  if (failures > 0) return { health: "failing", evidence, diagnostics, reason: null };
  return { health: "passing", evidence, diagnostics, reason: null };
}

export interface ParsedTaskReport {
  taskId: JourneyRunTaskV1["id"];
  specs: FlattenedSpec[];
  repeatEach: number;
  retries: number;
}

interface HealthRows {
  suites: JourneySuiteHealthV1[];
  projects: JourneyProjectHealthV1[];
  tests: JourneyTestHealthV1[];
  reportOnlyTests: JourneyReportOnlyTestV1[];
  conservation: JourneyRunConservationV1;
  summary: { suites: JourneyHealthCounts; projects: JourneyHealthCounts; tests: JourneyHealthCounts };
}

/** Worst-of over bound classifications; a non-executed state inherits the reason of the row that produced it. */
function aggregateClassifications(rows: readonly TestClassification[], fallback: JourneyRunReason): TestClassification {
  const health = worst(rows.map((row) => row.health));
  const evidence = sumEvidence(rows.map((row) => row.evidence));
  const diagnostics = [...new Set(rows.flatMap((row) => row.diagnostics))].slice(0, 3);
  if (!health) return { health: "present-unrun", reason: fallback, evidence, diagnostics };
  if (health === "passing" || health === "failing" || health === "flaky") return { health, reason: null, evidence, diagnostics };
  return { health, reason: rows.find((row) => row.health === health && row.reason)?.reason ?? fallback, evidence, diagnostics };
}

function inheritedReason(task: JourneyRunTaskV1): JourneyRunReason {
  return task.healthReason ?? { reasonCode: task.admission.reasonCode, reason: task.admission.reason, falsifier: task.admission.falsifier };
}

function parserUnavailable(task: JourneyRunTaskV1): JourneyRunReason {
  const report = task.report;
  if (report.parser === "not-implemented") return { reasonCode: "report-parser-unavailable", reason: report.reason, falsifier: report.falsifier };
  return { reasonCode: "report-parser-unavailable", reason: "No machine-readable report bound this test's result.", falsifier: "Run with a report expectation whose parser is implemented." };
}

function counts(states: readonly JourneyHealthState[]): JourneyHealthCounts {
  const result = emptyHealthCounts();
  for (const state of states) result[state] += 1;
  return result;
}

/** A parametrised test's row always says which generated tests were bound to it, also when no report was read. */
function noGeneratedCases(test: JourneyTest): { generatedCases?: [] } {
  return test.parametrised ? { generatedCases: [] } : {};
}

interface SpecBinding {
  /** The report rows bound to each discovered test of each suite. */
  bySuite: Map<string, Map<string, FlattenedSpec[]>>;
  /** Parametrised tests that fit report rows another parametrised test fits equally, with how many such rows. */
  tied: Map<string, number>;
  /** Parametrised tests whose own title has no fixed text, with how many rows only their shape fits and no stated line attributes. */
  shapeOnly: Map<string, number>;
  claimed: Set<FlattenedSpec>;
}

/**
 * Decide which report rows belong to which discovered test, for every suite one task ran. A suite's
 * literal tests bind by file and exact title path. A parametrised test (GitLab #1918) then takes each
 * remaining row of its file that its title pieces can have generated. Where the report gives the row's
 * source line, only a test declared on that line takes it: a row another call declared stays
 * report-only. Where it gives none, the test with the most fixed text takes it, but only on the
 * evidence of fixed text in the test's own title: a title that is all computed (`test(c.name, fn)`)
 * fits every row of its file, so such a row stays report-only and the test says so. No test takes a
 * row two fit equally. The whole task is decided before any row is called report-only, so a row one
 * suite's test owns is never listed as undiscovered while another suite of the task is read.
 *
 * MEASURED 2026-12-25 with the Playwright JSON reporter (report version 1.65.2): a spec's `line` is
 * the line of the `test(...)` call that declared it, the same for every title a loop or a helper
 * generates from that call. The Vitest and Harvey-reporter translations state no line.
 */
function bindSpecs(report: ParsedTaskReport, suiteIds: readonly string[], testsBySuite: ReadonlyMap<string, readonly JourneyTest[]>): SpecBinding {
  const binding: SpecBinding = { bySuite: new Map(), tied: new Map(), shapeOnly: new Map(), claimed: new Set() };
  const key = (path: string, titlePath: readonly string[]): string => `${path}\0${JSON.stringify(titlePath)}`;
  for (const suiteId of suiteIds) {
    const suiteTests = testsBySuite.get(suiteId) ?? [];
    const bound = new Map<string, FlattenedSpec[]>(suiteTests.map((test) => [test.id, []]));
    const literal = new Map<string, JourneyTest>();
    for (const test of suiteTests) if (!test.parametrised) literal.set(key(test.location.path, test.titlePath), test);
    const parametrised = suiteTests.filter((test) => test.parametrised);
    for (const spec of report.specs) {
      const exact = literal.get(key(spec.path, spec.titlePath));
      if (exact) { bound.get(exact.id)!.push(spec); binding.claimed.add(spec); continue; }
      let candidates = parametrised.filter((test) => test.location.path === spec.path && matchesGeneratedTitlePath(test.parametrised!.titlePieces, spec.titlePath));
      if (spec.line !== undefined) candidates = candidates.filter((test) => test.location.line === spec.line);
      const fixedText = (test: JourneyTest): number => test.parametrised!.titlePieces.reduce((sum, pieces) => sum + pieces.join("").length, 0);
      const most = Math.max(...candidates.map(fixedText));
      candidates = candidates.filter((test) => fixedText(test) === most);
      const [only] = candidates;
      if (only && candidates.length === 1 && spec.line === undefined && only.parametrised!.titlePieces.at(-1)!.join("") === "") binding.shapeOnly.set(only.id, (binding.shapeOnly.get(only.id) ?? 0) + 1);
      else if (only && candidates.length === 1) { bound.get(only.id)!.push(spec); binding.claimed.add(spec); }
      else for (const test of candidates) binding.tied.set(test.id, (binding.tied.get(test.id) ?? 0) + 1);
    }
    binding.bySuite.set(suiteId, bound);
  }
  return binding;
}

/**
 * Close every inventory suite/project/test on exactly one health row. Tasks that never produced a
 * machine report pass their own health/reason down; parsed reports bind per-test results by file
 * path and title path (bindSpecs), and report rows nobody discovered are kept as report-only evidence.
 */
export function buildHealthRows(inventory: JourneyInventoryV2, tasks: readonly JourneyRunTaskV1[], parsed: ReadonlyMap<string, ParsedTaskReport>, redact: Redaction): HealthRows {
  const taskBySuite = new Map<string, JourneyRunTaskV1>();
  for (const task of tasks) for (const suiteId of task.suiteIds) taskBySuite.set(suiteId, task);
  const projectsBySuite = new Map<string, JourneyProject[]>();
  for (const project of inventory.projects) projectsBySuite.set(project.suiteId, [...(projectsBySuite.get(project.suiteId) ?? []), project]);
  const testsBySuite = new Map<string, JourneyTest[]>();
  for (const test of inventory.tests) testsBySuite.set(test.suiteId, [...(testsBySuite.get(test.suiteId) ?? []), test]);
  const projectName = new Map(inventory.projects.map((project) => [project.id, project.name]));

  const tests: JourneyTestHealthV1[] = [];
  const projects: JourneyProjectHealthV1[] = [];
  const suites: JourneySuiteHealthV1[] = [];
  const reportOnly: JourneyReportOnlyTestV1[] = [];
  const consumedSpecs = new Set<FlattenedSpec>();
  const bindings = new Map<string, SpecBinding>();

  for (const suite of inventory.suites) {
    const task = taskBySuite.get(suite.id);
    const report = task ? parsed.get(task.id) : undefined;
    const suiteTests = testsBySuite.get(suite.id) ?? [];
    const suiteProjects = projectsBySuite.get(suite.id) ?? [];
    const taskId = task?.id ?? null;
    if (!task) {
      const reason: JourneyRunReason = { reasonCode: "no-task", reason: "The planner produced no task for this suite.", falsifier: "Rerun the planner; every suite must map to exactly one task." };
      suites.push({ id: suite.id, taskId, health: "not-assessed", reason, evidence: emptyEvidence() });
      for (const project of suiteProjects) projects.push({ id: project.id, suiteId: suite.id, taskId, health: "not-assessed", reason, evidence: emptyEvidence() });
      for (const test of suiteTests) tests.push({ id: test.id, suiteId: suite.id, taskId, health: "not-assessed", reason, evidence: emptyEvidence(), diagnostics: [], ...noGeneratedCases(test) });
      continue;
    }
    if (!report) {
      const inherited = inheritedReason(task);
      const perTest: { health: JourneyHealthState; reason: JourneyRunReason } = task.health === "passing" || (task.health === "failing" && task.execution?.classification.evidence === "exit-code-only")
        ? { health: "not-assessed", reason: parserUnavailable(task) }
        : { health: task.health, reason: inherited };
      suites.push({ id: suite.id, taskId, health: task.health, reason: task.health === "passing" || task.health === "failing" || task.health === "flaky" ? null : inherited, evidence: emptyEvidence() });
      for (const project of suiteProjects) projects.push({ id: project.id, suiteId: suite.id, taskId, health: perTest.health, reason: perTest.reason, evidence: emptyEvidence() });
      for (const test of suiteTests) tests.push({ id: test.id, suiteId: suite.id, taskId, health: perTest.health, reason: perTest.reason, evidence: emptyEvidence(), diagnostics: [], ...noGeneratedCases(test) });
      continue;
    }
    const profile = executionProfileFor(task.adapterId);
    const suiteClassifications: TestClassification[] = [];
    const perProject = new Map<string, TestClassification[]>();
    let binding = bindings.get(task.id);
    if (!binding) {
      binding = bindSpecs(report, task.suiteIds, testsBySuite);
      bindings.set(task.id, binding);
      for (const spec of binding.claimed) consumedSpecs.add(spec);
    }
    const unobserved = classifyResults([], profile, report.repeatEach, report.retries, redact);
    // Flakiness is judged inside one cell across repetitions and retries: one title in one project.
    // A test that passes in one browser and fails in another is failing there, not flaky, and one
    // generated case that passes beside one that fails is a failing parametrised test, not a flaky one.
    // Rows that share a title are one test only where the run repeated it (Playwright's repeat-each,
    // which refuses two tests of one title in a file). Without repetition they are different tests:
    // a table title with no placeholder, or a loop label that repeats, which Vitest and Mocha accept.
    const cellsOf = (group: readonly FlattenedSpec[], cellKey: (spec: FlattenedSpec) => string): { spec: FlattenedSpec; classification: TestClassification }[] => {
      const cells = new Map<string, FlattenedSpec[]>();
      for (const [index, spec] of group.entries()) {
        const cell = report.repeatEach > 1 ? cellKey(spec) : String(index);
        cells.set(cell, [...(cells.get(cell) ?? []), spec]);
      }
      return [...cells.values()].map((cell) => ({ spec: cell[0]!, classification: classifyResults(cell.flatMap((spec) => spec.results), profile, report.repeatEach, report.retries, redact) }));
    };
    for (const test of suiteTests) {
      const specs = binding.bySuite.get(suite.id)?.get(test.id) ?? [];
      const cells = cellsOf(specs, (spec) => `${spec.projectName}\0${JSON.stringify(spec.titlePath)}`);
      const tied = binding.tied.get(test.id) ?? 0;
      const shapeOnly = binding.shapeOnly.get(test.id) ?? 0;
      const classification: TestClassification = cells.length > 0 ? aggregateClassifications(cells.map((cell) => cell.classification), unobserved.reason!)
        : shapeOnly > 0 ? { health: "not-assessed", evidence: emptyEvidence(), diagnostics: [], reason: { reasonCode: "generated-results-unattributed", reason: `This parametrised test's own title has no fixed text, so it fits any title, and the framework report does not state which call declared a result. ${shapeOnly} result(s) of its file that no other discovered test owns are therefore not bound to it and are listed with the tests discovery did not list.`, falsifier: "Give the test call a title with fixed text (for example a prefix before the computed part), then rerun discovery and the run." } }
        : tied === 0 ? (test.parametrised ? { ...unobserved, reason: { ...unobserved.reason!, reason: "No result in the framework report has a title this parametrised test can generate, so none of its generated tests was observed in this run." } } : unobserved)
          : { health: "not-assessed", evidence: emptyEvidence(), diagnostics: [], reason: { reasonCode: "generated-results-tied", reason: `${tied} result(s) in the framework report fit this parametrised test and another parametrised test of the same file equally, so they are bound to neither and are listed with the tests discovery did not list.`, falsifier: "Give the two test calls titles whose fixed text differs, then rerun discovery and the run." } };
      const generatedCases: JourneyGeneratedCaseV1[] | undefined = test.parametrised
        ? cells.map((cell) => ({ titlePath: cell.spec.titlePath.map((title) => quotedFromReport(title, redact)), projectName: quotedFromReport(cell.spec.projectName, redact), health: cell.classification.health })).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))
        : undefined;
      tests.push({ id: test.id, suiteId: suite.id, taskId, health: classification.health, reason: classification.reason, evidence: classification.evidence, diagnostics: classification.diagnostics, ...(generatedCases ? { generatedCases } : {}) });
      if (cells.length > 0 && classification.reason?.reasonCode !== "not-observed") suiteClassifications.push(classification);
      for (const projectId of test.projectIds) {
        const name = projectName.get(projectId) ?? "default";
        const projectSpecs = specs.filter((spec) => (spec.projectName === "" ? "default" : spec.projectName) === name || (spec.projectName === "" && suiteProjects.length === 1));
        const projectCells = cellsOf(projectSpecs, (spec) => JSON.stringify(spec.titlePath)).map((cell) => cell.classification);
        const bucket = perProject.get(projectId) ?? [];
        const projectClassification = projectCells.length === 0 ? unobserved : projectCells.length === 1 ? projectCells[0]! : aggregateClassifications(projectCells, unobserved.reason!);
        if (projectClassification.reason?.reasonCode !== "not-observed") bucket.push(projectClassification);
        perProject.set(projectId, bucket);
      }
    }
    for (const project of suiteProjects) {
      const bucket = perProject.get(project.id) ?? [];
      const aggregate = aggregateClassifications(bucket, { reasonCode: "not-observed", reason: `No executed result in this run was bound to project ${project.name}.`, falsifier: "Run the declared command with the framework's list mode and confirm the project collects at least one discovered test." });
      projects.push({ id: project.id, suiteId: suite.id, taskId, health: aggregate.health, reason: aggregate.reason, evidence: aggregate.evidence });
    }
    const unbound = report.specs.filter((spec) => !consumedSpecs.has(spec));
    for (const spec of unbound) {
      const classification = classifyResults(spec.results, profile, report.repeatEach, report.retries, redact);
      reportOnly.push({ taskId: task.id, path: quotedFromReport(spec.path, redact), titlePath: spec.titlePath.map((title) => quotedFromReport(title, redact)), projectName: quotedFromReport(spec.projectName, redact), health: classification.health });
      suiteClassifications.push(classification);
      consumedSpecs.add(spec);
    }
    if (task.health === "crashed" || task.health === "timed-out") {
      suites.push({ id: suite.id, taskId, health: task.health, reason: inheritedReason(task), evidence: sumEvidence(suiteClassifications.map((row) => row.evidence)) });
      continue;
    }
    const aggregate = aggregateClassifications(suiteClassifications, inheritedReason(task));
    suites.push({ id: suite.id, taskId, health: aggregate.health, reason: aggregate.reason, evidence: aggregate.evidence });
  }

  const bound = tests.filter((row) => row.health === "passing" || row.health === "failing" || row.health === "flaky").length;
  const notObserved = tests.filter((row) => row.reason?.reasonCode === "not-observed").length;
  const problems: string[] = [];
  if (suites.length !== inventory.suites.length) problems.push(`suites: ${suites.length} rows for ${inventory.suites.length} inventory suites`);
  if (projects.length !== inventory.projects.length) problems.push(`projects: ${projects.length} rows for ${inventory.projects.length} inventory projects`);
  if (tests.length !== inventory.tests.length) problems.push(`tests: ${tests.length} rows for ${inventory.tests.length} inventory tests`);
  return {
    suites, projects, tests, reportOnlyTests: reportOnly,
    conservation: {
      suites: { inventory: inventory.suites.length, rows: suites.length },
      projects: { inventory: inventory.projects.length, rows: projects.length },
      tests: { inventory: inventory.tests.length, rows: tests.length, bound, notObserved, reportOnly: reportOnly.length },
      ok: problems.length === 0,
      problems,
    },
    summary: { suites: counts(suites.map((row) => row.health)), projects: counts(projects.map((row) => row.health)), tests: counts(tests.map((row) => row.health)) },
  };
}

interface TaskClassificationInput {
  task: JourneyRunTaskV1;
  state: "exited" | "signaled" | "timed-out" | "spawn-failed";
  exitCode: number | null;
  signal: string | null;
  errorCode?: string;
  outputText: string;
  report: { status: "parsed"; value: PlaywrightJsonReport } | { status: "absent" } | { status: "unreadable"; problem: string } | { status: "not-expected" };
  timeoutMs: number;
  redact: Redaction;
}

interface TaskClassification {
  health: JourneyHealthState;
  reason: JourneyRunReason | null;
  evidence: JourneyClassificationEvidence;
  matched: string[];
}

function countSpecs(report: PlaywrightJsonReport): number {
  const walk = (suite: PlaywrightSuite): number => (suite.specs?.length ?? 0) + (suite.suites ?? []).reduce((sum, child) => sum + walk(child), 0);
  return report.suites.reduce((sum, suite) => sum + walk(suite), 0);
}

/** Suite-level verdict from the process outcome and the report, before per-test binding. */
export function classifyTask(input: TaskClassificationInput): TaskClassification {
  const profile = executionProfileFor(input.task.adapterId);
  const output = [input.outputText];
  if (input.state === "spawn-failed") return { health: "not-assessed", matched: [], evidence: "none", reason: { reasonCode: "spawn-failed", reason: `The package manager process could not be started (${input.errorCode ?? "unknown error"}); nothing about the suite was observed.`, falsifier: `command -v ${input.task.argv[0]} >/dev/null 2>&1` } };
  if (input.state === "timed-out") return { health: "timed-out", matched: [], evidence: "harvey-deadline", reason: { reasonCode: "run-timed-out", reason: `The suite exceeded Harvey's ${input.timeoutMs} ms deadline and its process group was terminated; partial framework output is retained and no per-test verdict is inferred from it.`, falsifier: `Rerun with --timeout-ms larger than the suite's observed duration, or make the declared command finish inside ${input.timeoutMs} ms.` } };
  if (input.state === "signaled") return { health: "crashed", matched: [], evidence: "framework-output", reason: { reasonCode: "process-signaled", reason: `The suite process ended by signal ${input.signal ?? "unknown"} that Harvey did not send.`, falsifier: "Rerun the declared command directly and confirm it exits with a code instead of a signal." } };
  if (input.report.status === "not-expected") {
    if (input.exitCode === 0) return { health: "passing", matched: [], evidence: "exit-code-only", reason: null };
    return { health: "not-assessed", matched: [], evidence: "exit-code-only", reason: { reasonCode: "exit-nonzero-unclassified", reason: `The declared command exited ${input.exitCode} and no machine-readable report distinguishes a product failure from missing provisioning for ${input.task.adapterId}; the full output is retained for review.`, falsifier: profile.report("<report>", "<output>").expectation.parser === "implemented" ? "Rerun; the parser exists." : (profile.report("<report>", "<output>").expectation as { falsifier: string }).falsifier } };
  }
  if (input.report.status === "absent") {
    const startup = matches(profile.classifiers.startupError, output);
    if (startup.length > 0) return { health: "crashed", matched: startup, evidence: "framework-output", reason: { reasonCode: "framework-startup-error", reason: "The framework failed before any test ran (config or module load error in its output) and wrote no report.", falsifier: "Run the declared command directly; it must load its config and spec files without a startup error." } };
    return { health: "crashed", matched: [], evidence: "framework-output", reason: { reasonCode: "report-missing", reason: `The framework exited ${input.exitCode} without writing the requested JSON report, so no verdict can be read from it.`, falsifier: "Run the declared command with the Harvey observation flags and confirm the report file is written." } };
  }
  if (input.report.status === "unreadable") {
    return { health: "not-assessed", matched: [], evidence: "framework-output", reason: { reasonCode: "report-unreadable", reason: `The framework wrote a report Harvey could not parse (${input.report.problem}); a truncated or foreign artifact is never read as a clean run.`, falsifier: "Produce a complete Playwright JSON report at the requested path and rerun." } };
  }
  const report = input.report.value;
  const errors = reportErrorMessages(report);
  const firstError = (cut: (text: string) => string): string | undefined => (errors[0] === undefined ? undefined : quotedFromReport(errors[0], input.redact, cut));
  if (countSpecs(report) === 0) {
    const browser = matches(profile.classifiers.missingBrowser, [...errors, ...output]);
    if (browser.length > 0) return { health: "present-unrun", matched: browser, evidence: "machine-report", reason: { reasonCode: "missing-browser", reason: "The framework could not launch the declared browser and collected no results; this is missing provisioning, not a product failure.", falsifier: "Install the browser the suite declares (for Playwright-backed runners: `npx playwright install <browser>` in the target) so the launch error disappears, then rerun." } };
    const service = matches(profile.classifiers.missingService, [...errors, ...output]);
    if (service.length > 0) return { health: "present-unrun", matched: service, evidence: "machine-report", reason: { reasonCode: "missing-service", reason: `The suite's declared web server did not start (${firstError((text) => text.slice(0, 200)) ?? "webServer failure"}); the tests are present but their service was missing.`, falsifier: "Start the declared web server command successfully (or point webServer.url at a reachable loopback service), then rerun." } };
    const noTests = matches(profile.classifiers.noTests, [...errors, ...output]);
    const load = matches(profile.classifiers.suiteLoadError, errors);
    if (load.length > 0) return { health: "crashed", matched: load, evidence: "machine-report", reason: { reasonCode: "suite-load-error", reason: `A spec file failed to load (${firstError((text) => text.split("\n")[0]!.slice(0, 200)) ?? "load error"}); no test executed.`, falsifier: "Fix the module/import error in the spec file so the framework collects its tests, then rerun." } };
    if (noTests.length > 0 || input.exitCode === 0) return { health: "present-unrun", matched: noTests, evidence: "machine-report", reason: { reasonCode: "no-tests-found", reason: "The framework collected zero tests for the declared command even though discovery found this suite.", falsifier: "Align the framework's testDir/testMatch with the discovered spec files so the framework collects at least one test, then rerun." } };
    return { health: "crashed", matched: [], evidence: "machine-report", reason: { reasonCode: "framework-error", reason: `The framework exited ${input.exitCode} with no tests and errors Harvey could not classify: ${firstError((text) => text.slice(0, 200)) ?? "none"}.`, falsifier: "Resolve the framework error reported in the retained logs, then rerun." } };
  }
  return { health: "passing", matched: [], evidence: "machine-report", reason: null };
}

export function reportRepetitionAndRetries(report: PlaywrightJsonReport): { repeatEach: number; retries: number } {
  return {
    repeatEach: Math.max(1, ...report.config.projects.map((project) => (Number.isInteger(project.repeatEach) ? project.repeatEach! : 1))),
    retries: Math.max(0, ...report.config.projects.map((project) => (Number.isInteger(project.retries) ? project.retries! : 0))),
  };
}

export function reportOutputDirs(report: PlaywrightJsonReport): string[] {
  return [...new Set(report.config.projects.map((project) => project.outputDir).filter((dir): dir is string => typeof dir === "string" && dir.length > 0))].sort();
}

/** Dispatch on the report mechanism the task's profile requested; every mechanism yields the one normalized shape. */
export function parseFrameworkReport(kind: Exclude<JourneyReportExpectation["kind"], "none">, text: string, targetRoot: string): { ok: true; report: PlaywrightJsonReport } | { ok: false; problem: string } {
  if (kind === "playwright-json") return parsePlaywrightJsonReport(text);
  if (kind === "vitest-json") return parseVitestJsonReport(text, targetRoot);
  return parseHarveyReporterReport(text, targetRoot);
}

/**
 * Redact the string VALUES of a JSON report rather than its raw text. MEASURED 2026-11-04: the
 * redactor treats a URL query inside a Vitest failure stack (`...test.ts?import&browserv=17:10:19`
 * followed by an escaped newline) as secret-bearing and consumes through the JSON `\n` escape, so
 * redacting the file's bytes left a document that no longer parsed and the whole report was lost as
 * `unreadable`. Text that is not JSON falls back to whole-text redaction; JSON that no redaction
 * touched keeps its exact bytes.
 *
 * Object keys and numbers are scalars an approved value reaches too (GitLab #1732: a value used as a
 * metadata key, or cast with Number()). A number is matched on its source text, so one wider than a
 * double is seen as written; a redacted number becomes a string, and an untouched one keeps its bytes.
 * Two keys that redact to the same text both survive, the later one suffixed `#2`, `#3`, ...
 */
export function redactJsonReport(text: string, redaction: Redaction): string {
  const redactor = redactorOf(redaction);
  let changed = false;
  const scrub = (value: string): string => {
    // A plain function is applied as it is. A stored value keeps its controls, so what is hidden is written `*`: the `[` of
    // a `[REDACTED]` after an escape character would start a sequence.
    const next = typeof redaction === "function" ? redaction(value) : redactTerminalText(value, redactor, { removes: NOTHING_REMOVED, sameLength: true });
    if (next !== value) changed = true;
    return next;
  };
  let redacted: unknown;
  try {
    redacted = parseWithSource(text, (_key, value, context) => {
      if (typeof value === "string") return scrub(value);
      if (typeof value === "number" && context.source !== undefined) {
        const next = scrub(context.source);
        return next === context.source ? rawJSON(context.source) : next;
      }
      if (!isObject(value)) return value;
      const rebuilt = Object.create(null) as Record<string, unknown>;
      for (const [key, entry] of Object.entries(value)) {
        const base = scrub(key);
        let name = base;
        for (let suffix = 2; Object.hasOwn(rebuilt, name); suffix++) name = `${base}#${suffix}`;
        rebuilt[name] = entry;
      }
      return rebuilt;
    });
  } catch (error) {
    if (error instanceof SyntaxError) return redactor.redact(text);
    throw error;
  }
  return changed ? JSON.stringify(redacted) : text;
}

// Node >= 24 (package.json engines) implements TC39 JSON.parse source text access: a reviver's third
// argument carries each primitive's source, and JSON.rawJSON re-emits it verbatim. TypeScript 5.9's
// lib declares neither.
const parseWithSource = JSON.parse as (text: string, reviver: (key: string, value: unknown, context: { source?: string }) => unknown) => unknown;
const rawJSON = (JSON as unknown as { rawJSON: (text: string) => unknown }).rawJSON;

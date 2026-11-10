// M8 Journey Coverage — translation of the report Harvey's own Cypress and WebdriverIO reporters write
// (GitLab #1727, the Cypress and WebdriverIO thirds of #1434 criterion 5a). The reporters live in
// src/journey-reporters/*.cjs, are passed on the framework's command line, and record one document:
// `{ schemaVersion: 1, reporter, specs: [{ file: <absolute path>, tests: [{ titlePath, attempts:
// [{ status: "passed"|"failed"|"skipped", message? }] }], errors: string[] }] }`. A failed attempt that
// was retried is its own attempt row, so the attempt sequence is recoverable (a pass after failures is
// flaky), which neither framework's built-in report preserves (see the measurements in the reporters).
//
// The translation targets the same normalized shape the Playwright parser produces
// (`PlaywrightJsonReport`) so identity binding, flaky/failing classification, evidence counts and the
// conservation equation stay one implementation across adapters.
import { relative, resolve } from "node:path";
import type { PlaywrightJsonReport, PlaywrightResult } from "./journey-run-report.js";

const ATTEMPT_STATUS = new Set(["passed", "failed", "skipped"]);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function resultsOf(attempts: readonly { status: string; message?: string }[]): PlaywrightResult[] {
  return attempts.map((attempt, retry) => (attempt.status === "skipped"
    ? { status: "skipped", retry }
    : { status: attempt.status === "passed" ? "passed" : "failed", retry, ...(attempt.message ? { error: { message: attempt.message } } : {}) }));
}

export function parseHarveyReporterReport(text: string, targetRoot: string): { ok: true; report: PlaywrightJsonReport } | { ok: false; problem: string } {
  let value: unknown;
  try { value = JSON.parse(text); } catch (error) { return { ok: false, problem: `report is not valid JSON (${error instanceof Error ? error.message.slice(0, 120) : "parse error"})` }; }
  if (!isObject(value) || value.schemaVersion !== 1 || !Array.isArray(value.specs)) return { ok: false, problem: "report lacks schemaVersion 1 and specs" };
  const root = resolve(targetRoot);
  const errors: { message: string }[] = [];
  const suites: PlaywrightJsonReport["suites"] = [];
  const stats = { expected: 0, unexpected: 0, flaky: 0, skipped: 0 };
  for (const [index, spec] of value.specs.entries()) {
    if (!isObject(spec) || typeof spec.file !== "string" || spec.file === "" || !Array.isArray(spec.tests)) return { ok: false, problem: `report.specs[${index}] names no spec file` };
    const path = relative(root, resolve(spec.file)).split("\\").join("/");
    if (path.startsWith("..")) return { ok: false, problem: `report.specs[${index}] names a spec outside the target (${path})` };
    for (const message of Array.isArray(spec.errors) ? spec.errors : []) if (typeof message === "string" && message !== "") errors.push({ message });
    const fileSuite: PlaywrightJsonReport["suites"][number] = { title: path, file: path, specs: [], suites: [] };
    for (const [at, test] of spec.tests.entries()) {
      if (!isObject(test) || !Array.isArray(test.titlePath) || test.titlePath.length === 0 || !test.titlePath.every((title) => typeof title === "string")
        || !Array.isArray(test.attempts) || test.attempts.length === 0
        || !test.attempts.every((attempt) => isObject(attempt) && ATTEMPT_STATUS.has(String(attempt.status)))) return { ok: false, problem: `report.specs[${index}].tests[${at}] is not a test with titlePath and attempts` };
      const titles = test.titlePath as string[];
      const attempts = (test.attempts as { status: string; message?: unknown }[]).map((attempt) => ({ status: attempt.status, ...(typeof attempt.message === "string" ? { message: attempt.message } : {}) }));
      let parent = fileSuite;
      for (const title of titles.slice(0, -1)) {
        let child = parent.suites!.find((suite) => suite.title === title);
        if (!child) { child = { title, file: path, specs: [], suites: [] }; parent.suites!.push(child); }
        parent = child;
      }
      const last = attempts.at(-1)!;
      const flaky = last.status === "passed" && attempts.length > 1;
      const status = flaky ? "flaky" : last.status === "passed" ? "expected" : last.status === "skipped" ? "skipped" : "unexpected";
      stats[status] += 1;
      parent.specs!.push({ title: titles.at(-1)!, ok: last.status === "passed", file: path, line: 0, tests: [{ projectName: "", status, results: resultsOf(attempts) }] });
    }
    suites.push(fileSuite);
  }
  return { ok: true, report: { config: { rootDir: root, projects: [] }, suites, errors, stats } };
}

// M8 Journey Coverage — Vitest report translation (GitLab #1434, criteria 5a and 5b of #1159).
//
// MEASURED 2026-11-04 against vitest 3.2.7 + @vitest/browser 3.2.7 (playwright provider, chromium
// headless shell) with `vitest run --retry 2 --reporter=json --outputFile.json=<path>`:
// `{ numTotalTests, success, testResults: [{ name: <absolute file>, status, message, assertionResults:
// [{ ancestorTitles, title, fullName, status: "passed"|"failed"|"skipped"|"pending"|"todo",
// failureMessages: string[] }] }] }`. Under `retry: N` a failing test carries N+1 failureMessages and
// a test that passed on a later attempt keeps its earlier failures with `status: "passed"`, so the
// attempt sequence is recoverable (failures first, then the pass). The report names no browser
// project or instance and carries no seed, and its assertionResults are in DECLARATION order even
// under --sequence.shuffle (seeds 1, 2, 3, 7, 11 and 42 all produced the declared order), so the
// report is not evidence of the order a shuffled run used. That order is read from the verbose
// reporter's stdout, which prints each test as it finishes (parseVitestVerboseOrder).
//
// The translation targets the same normalized shape the Playwright parser produces
// (`PlaywrightJsonReport`) so identity binding, flaky/failing classification, evidence counts and
// the conservation equation stay one implementation across adapters.
import { relative, resolve } from "node:path";
import type { PlaywrightJsonReport, PlaywrightResult } from "./journey-run-report.js";

interface VitestAssertion {
  ancestorTitles: string[];
  title: string;
  status: string;
  failureMessages: string[];
}

interface VitestFile {
  name: string;
  status: string;
  message: string;
  assertionResults: VitestAssertion[];
}

const SKIPPED = new Set(["skipped", "pending", "todo"]);
const KNOWN_STATUS = new Set(["passed", "failed", "skipped", "pending", "todo"]);

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}

/** Attempt sequence recovered from failureMessages: every message is one failed attempt; a pass is the final attempt. */
function resultsOf(assertion: VitestAssertion): PlaywrightResult[] {
  if (SKIPPED.has(assertion.status)) return [{ status: "skipped", retry: 0 }];
  const failed: PlaywrightResult[] = assertion.failureMessages.map((message, retry) => ({ status: "failed", retry, error: { message } }));
  if (assertion.status === "passed") return [...failed, { status: "passed", retry: failed.length }];
  return failed.length > 0 ? failed : [{ status: "failed", retry: 0 }];
}

export function parseVitestJsonReport(text: string, targetRoot: string): { ok: true; report: PlaywrightJsonReport } | { ok: false; problem: string } {
  let value: unknown;
  try { value = JSON.parse(text); } catch (error) { return { ok: false, problem: `report is not valid JSON (${error instanceof Error ? error.message.slice(0, 120) : "parse error"})` }; }
  if (!isObject(value) || !Array.isArray(value.testResults) || !Number.isInteger(value.numTotalTests)) return { ok: false, problem: "report lacks testResults/numTotalTests" };
  const files: VitestFile[] = [];
  for (const [index, entry] of value.testResults.entries()) {
    if (!isObject(entry) || typeof entry.name !== "string" || typeof entry.status !== "string" || !Array.isArray(entry.assertionResults)) return { ok: false, problem: `report.testResults[${index}] is not a file result` };
    const assertions: VitestAssertion[] = [];
    for (const [at, raw] of entry.assertionResults.entries()) {
      if (!isObject(raw) || typeof raw.title !== "string" || !stringArray(raw.ancestorTitles) || !stringArray(raw.failureMessages) || !KNOWN_STATUS.has(String(raw.status))) return { ok: false, problem: `report.testResults[${index}].assertionResults[${at}] is not an assertion result` };
      assertions.push({ ancestorTitles: raw.ancestorTitles, title: raw.title, status: String(raw.status), failureMessages: raw.failureMessages });
    }
    files.push({ name: entry.name, status: entry.status, message: typeof entry.message === "string" ? entry.message : "", assertionResults: assertions });
  }
  const root = resolve(targetRoot);
  const errors: { message: string }[] = [];
  const suites: PlaywrightJsonReport["suites"] = [];
  for (const file of files) {
    const path = relative(root, resolve(file.name)).split("\\").join("/");
    // A file that failed to load has no assertions; its message is the report-level error the classifier reads.
    if (file.assertionResults.length === 0 && file.status === "failed" && file.message) errors.push({ message: file.message });
    const fileSuite: PlaywrightJsonReport["suites"][number] = { title: path, file: path, specs: [], suites: [] };
    for (const assertion of file.assertionResults) {
      let parent = fileSuite;
      for (const title of assertion.ancestorTitles) {
        let child = parent.suites!.find((suite) => suite.title === title);
        if (!child) { child = { title, file: path, specs: [], suites: [] }; parent.suites!.push(child); }
        parent = child;
      }
      const flaky = assertion.status === "passed" && assertion.failureMessages.length > 0;
      parent.specs!.push({
        title: assertion.title, ok: assertion.status === "passed", file: path, line: 0,
        tests: [{ projectName: "", status: flaky ? "flaky" : assertion.status === "passed" ? "expected" : SKIPPED.has(assertion.status) ? "skipped" : "unexpected", results: resultsOf(assertion) }],
      });
    }
    suites.push(fileSuite);
  }
  const all = files.flatMap((file) => file.assertionResults);
  return {
    ok: true,
    report: {
      config: { rootDir: root, projects: [] },
      suites,
      errors,
      stats: {
        expected: all.filter((a) => a.status === "passed" && a.failureMessages.length === 0).length,
        unexpected: all.filter((a) => a.status === "failed").length,
        flaky: all.filter((a) => a.status === "passed" && a.failureMessages.length > 0).length,
        skipped: all.filter((a) => SKIPPED.has(a.status)).length,
      },
    },
  };
}

// MEASURED 2026-11-04 (vitest 3.2.7, NO_COLOR=1): `--reporter=verbose` prints one line per finished
// test, `<mark> |<project>| <file> > <describe> > <test> [<n>ms]` with mark ✓, × or ↓, in completion
// order; retry attempts do not repeat the line (failure detail follows later under `FAIL`).
const VERBOSE_LINE = /^\s*[✓×↓]\s+\|[^|]*\|\s+(\S+?) > (.+?)(?:\s+\d+ms)?\s*$/;

/** `path::describe > test` for each test the verbose reporter finished, in the order it finished them. */
export function parseVitestVerboseOrder(stdout: string): string[] {
  const order: string[] = [];
  for (const line of stdout.split("\n")) {
    const match = VERBOSE_LINE.exec(line);
    if (match) order.push(`${match[1]}::${match[2]}`);
  }
  return order;
}

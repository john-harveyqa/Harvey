import { testReaders, type Manifest } from "./test-deps.js";

// GitLab #2695. A sweep executor's report carries a `reader_report` field: for every changed
// non-test file, the light-suite readers `test-deps readers <path>` lists, each run (with the
// number of tests that passed) or NOT RUN with a reason. On !504 the executor changed
// src/scan/mechanical-dependency-registry.ts, never ran src/scan/mechanical-context-membrane.test.ts
// (21 rows failed on the first full hosted run), and its reports named only the files it did run, so
// nobody compared that list with the readers. This module is that comparison.

interface ReaderEntry {
  test: string;
  status: "run" | "NOT RUN";
  /** Tests that passed, for a `run` entry. */
  count?: number;
  /** Why, for a `NOT RUN` entry. */
  reason?: string;
}

export interface FileReaders {
  file: string;
  readers: ReaderEntry[];
  /**
   * One reason for every BROAD reader of the file that `readers` does not name: a reader that depends
   * on every change (it spawns a tool or runs git in the repo), on a whole directory's contents, or on
   * the listing of a directory the file was added to or removed from. A reader that imports, reads or
   * runs the file is never covered by it.
   */
  broadReason?: string;
}

export type ReaderReport = FileReaders[];

const TEST_FILE = /\.test\.[cm]?[jt]sx?$/;

const isTestFile = (path: string, manifest: Manifest): boolean => TEST_FILE.test(path) || Object.hasOwn(manifest.tests, path);

/** A reader selected by every change, by anything under a directory, or by a file added or removed in a directory it lists: the whole-tree jobs answer for it. */
const isBroadReason = (why: string): boolean => why.startsWith("under content-dependent ") || why.includes(" under listed ") || why.includes("(every change)") || why.includes("in the repo");

interface ExpectedReader {
  test: string;
  broad: boolean;
}

function expectedReaders(manifest: Manifest, path: string): ExpectedReader[] {
  return [...testReaders(manifest, path)]
    .map(([test, why]) => ({ test, broad: why.every(isBroadReason) }))
    .sort((a, b) => a.test.localeCompare(b.test));
}

export function parseReaderReport(text: string): ReaderReport {
  const parsed = JSON.parse(text) as unknown;
  const value = Array.isArray(parsed) ? parsed : (parsed as { reader_report?: unknown } | null)?.reader_report;
  if (!Array.isArray(value)) throw new Error("the report has no `reader_report` array");
  return value.map((row, i): FileReaders => {
    const r = row as Partial<FileReaders> | null;
    if (!r || typeof r.file !== "string" || !Array.isArray(r.readers)) throw new Error(`reader_report[${i}] needs a string \`file\` and a \`readers\` array`);
    for (const [j, e] of r.readers.entries()) {
      const entry = e as Partial<ReaderEntry> | null;
      if (!entry || typeof entry.test !== "string" || (entry.status !== "run" && entry.status !== "NOT RUN")) {
        throw new Error(`reader_report[${i}].readers[${j}] needs a string \`test\` and a \`status\` of "run" or "NOT RUN"`);
      }
    }
    if (r.broadReason !== undefined && typeof r.broadReason !== "string") throw new Error(`reader_report[${i}].broadReason must be a string`);
    return r as FileReaders;
  });
}

interface ReaderReportVerdict {
  /** Each line is one unmet requirement; empty means the report accounts for every reader. */
  failures: string[];
  /** Readers reported NOT RUN with a reason, for the supervisor to read. */
  notRun: string[];
  /** Readers run, with their counts. */
  run: string[];
}

/** Whether `report` accounts for every reader of every changed non-test file in `changed`. */
export function checkReaderReport(manifest: Manifest, changed: readonly string[], report: ReaderReport): ReaderReportVerdict {
  const verdict: ReaderReportVerdict = { failures: [], notRun: [], run: [] };
  for (const file of [...new Set(changed)].sort()) {
    if (isTestFile(file, manifest)) continue;
    const row = report.find((r) => r.file === file);
    if (!row) {
      verdict.failures.push(`${file}: no reader_report row for a changed non-test file`);
      continue;
    }
    const named = new Map(row.readers.map((e) => [e.test, e]));
    const blanket = row.broadReason?.trim() ?? "";
    for (const { test, broad } of expectedReaders(manifest, file)) {
      const entry = named.get(test);
      const label = `${file} <- ${test}`;
      if (!entry) {
        if (broad && blanket) verdict.notRun.push(`${label}: NOT RUN (broadReason) ${blanket}`);
        else verdict.failures.push(`${label}: reader not in the report${broad ? " (a broad reader may be covered by a non-empty `broadReason`)" : ""}`);
      } else if (entry.status === "run") {
        if (!Number.isInteger(entry.count) || (entry.count as number) < 1) verdict.failures.push(`${label}: run without a positive \`count\``);
        else verdict.run.push(`${label}: run, ${entry.count} passed`);
      } else if (!entry.reason || !entry.reason.trim()) {
        verdict.failures.push(`${label}: NOT RUN without a reason`);
      } else verdict.notRun.push(`${label}: NOT RUN ${entry.reason.trim()}`);
    }
  }
  return verdict;
}

/** The report skeleton for `changed`: every reader NOT RUN with an empty reason, for the executor to fill in. */
export function reportTemplate(manifest: Manifest, changed: readonly string[]): ReaderReport {
  return [...new Set(changed)].sort().filter((file) => !isTestFile(file, manifest)).map((file) => ({
    file,
    readers: expectedReaders(manifest, file).filter((r) => !r.broad).map((r): ReaderEntry => ({ test: r.test, status: "NOT RUN", reason: "" })),
    broadReason: "",
  }));
}

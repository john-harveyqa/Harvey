import { testReaders, type Manifest } from "./test-deps.js";

// GitLab #2695. A sweep executor's report carries a `reader_report` field: for every changed
// file, the light-suite readers `test-deps readers <path>` lists, each run (with the number of
// tests that passed) or NOT RUN with a reason. On !504 the executor changed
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
   * One reason for every BROAD reader of the file that `readers` does not name: a reader selected by an
   * every-change marker (it spawns a tool or runs git in the repo), or by an edge on the repository root
   * or on a top-level directory (`src`, `docs`, `tools`). A reader whose edge is the file itself (an
   * import, a read, a child), a test's own file, or a directory below the top level (`src/cli`) is NARROW:
   * it must be named, and the template lists it. A guard that judges each file of `src/cli` is a reader of
   * every file added there, and only a narrow edge makes it show.
   */
  broadReason?: string;
}

export type ReaderReport = FileReaders[];

const TEST_FILE = /\.test\.[cm]?[jt]sx?$/;

export interface ExpectedReader {
  test: string;
  broad: boolean;
}

/** One manifest reason: an every-change marker, or a listing or content edge on a prefix, is broad at the root and at a top-level directory. */
function isBroadReason(why: string): boolean {
  if (why.includes("(every change)") || why.includes("in the repo")) return true;
  const edge = /^(?:(?:added|removed) under listed|under content-dependent) (.+)\/$/.exec(why);
  if (!edge) return false;
  return edge[1] === "<repo root>" || !edge[1]!.includes("/");
}

/** Every light-suite reader of `path`, from main's manifest; a changed test file is also its own narrow reader, known to the manifest or not. */
function expectedReaders(manifest: Manifest, path: string): ExpectedReader[] {
  const found = new Map<string, boolean>();
  for (const [test, why] of testReaders(manifest, path)) found.set(test, why.every(isBroadReason));
  if (TEST_FILE.test(path)) found.set(path, false);
  return [...found].map(([test, broad]) => ({ test, broad })).sort((a, b) => a.test.localeCompare(b.test));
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

/** Whether `report` accounts for every reader of every changed file in `changed` (deleted files are not in the list). */
export function checkReaderReport(manifest: Manifest, changed: readonly string[], report: ReaderReport): ReaderReportVerdict {
  const verdict: ReaderReportVerdict = { failures: [], notRun: [], run: [] };
  for (const file of [...new Set(changed)].sort()) {
    const row = report.find((r) => r.file === file);
    if (!row) {
      verdict.failures.push(`${file}: no reader_report row for a changed file`);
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

/** The report skeleton for `changed`: every narrow reader NOT RUN with an empty reason, for the executor to fill in. */
export function reportTemplate(manifest: Manifest, changed: readonly string[]): ReaderReport {
  return [...new Set(changed)].sort().map((file) => ({
    file,
    readers: expectedReaders(manifest, file).filter((r) => !r.broad).map((r): ReaderEntry => ({ test: r.test, status: "NOT RUN", reason: "" })),
    broadReason: "",
  }));
}

/** What the run reads and does, injected so a test needs neither the network nor a manifest on disk. */
export interface ReaderReportDeps {
  /** Run one git command in the checkout; stdout, or undefined when git exits non-zero. */
  git: (args: readonly string[]) => string | undefined;
  /** main's manifest, fetched and verified in this run. */
  manifest: () => Promise<{ manifest: Manifest } | { reason: string }>;
  readReport: (path: string) => string;
}

export interface ReaderReportOptions {
  mode: "check" | "template";
  base: string;
  head: string;
  main: string;
  report?: string;
}

export interface ReaderReportResult {
  code: 0 | 1 | 2;
  stdout: string[];
  stderr: string[];
}

const SHA = /^[0-9a-f]{40}$/;

/**
 * The comparison the CLI runs. Exit 2 means it could not answer: a ref that is not a commit, a base that is not an ancestor of the head or
 * not an ancestor of `main`, an empty change list (swapped refs, a head that is an ancestor of the base, a
 * check run before the commit), no verified manifest, or an unreadable report. Exit 1 is an unmet reader.
 */
export async function runReaderReport(options: ReaderReportOptions, deps: ReaderReportDeps): Promise<ReaderReportResult> {
  const out: ReaderReportResult = { code: 0, stdout: [], stderr: [] };
  const refuse = (message: string): ReaderReportResult => ({ code: 2, stdout: out.stdout, stderr: [`reader-report: ${message}`] });
  const resolved: Record<string, string> = {};
  for (const [name, ref] of [["--base", options.base], ["--head", options.head], ["--main", options.main]] as const) {
    if (ref.startsWith("-")) return refuse(`${name} ${ref} starts with a dash`);
    const sha = deps.git(["rev-parse", "--verify", "--end-of-options", `${ref}^{commit}`])?.trim();
    if (!sha || !SHA.test(sha)) return refuse(`${name} ${ref} does not resolve to a commit in this checkout`);
    resolved[name] = sha;
  }
  const base = resolved["--base"]!;
  const head = resolved["--head"]!;
  if (deps.git(["merge-base", "--is-ancestor", base, resolved["--main"]!]) === undefined) {
    return refuse(`--base ${options.base} (${base}) is not an ancestor of --main ${options.main} (${resolved["--main"]}); pass the merge request's base, not a later commit`);
  }
  if (deps.git(["merge-base", "--is-ancestor", base, head]) === undefined) {
    return refuse(`--base ${options.base} (${base}) is not an ancestor of --head ${options.head} (${head}); swapped refs or a head that has not been rebased would diff the wrong change`);
  }
  const listed = deps.git(["diff", "--name-only", "--no-renames", "--diff-filter=d", "-z", base, head]);
  if (listed === undefined) return refuse(`git could not diff ${base} ${head}`);
  const changed = listed.split("\0").filter(Boolean);
  if (changed.length === 0) return refuse(`no changed files between --base ${options.base} (${base}) and --head ${options.head} (${head}); nothing was examined`);
  const fetched = await deps.manifest();
  if ("reason" in fetched) return refuse(`no manifest: ${fetched.reason}`);
  if (options.mode === "template") {
    out.stdout.push(JSON.stringify({ reader_report: reportTemplate(fetched.manifest, changed) }, null, 2));
    return out;
  }
  let parsed: ReaderReport;
  try {
    parsed = parseReaderReport(deps.readReport(options.report!));
  } catch (error) {
    return refuse(`${options.report} is unreadable: ${error instanceof Error ? error.message : String(error)}`);
  }
  const verdict = checkReaderReport(fetched.manifest, changed, parsed);
  for (const line of verdict.run) out.stdout.push(`run      ${line}`);
  for (const line of verdict.notRun) out.stdout.push(`NOT RUN  ${line}`);
  for (const line of verdict.failures) out.stderr.push(`FAIL     ${line}`);
  out.stdout.push(`reader-report: ${changed.length} changed file(s) ${base.slice(0, 12)}..${head.slice(0, 12)}, ${verdict.run.length} reader(s) run, ${verdict.notRun.length} NOT RUN with a reason, ${verdict.failures.length} unmet`);
  out.code = verdict.failures.length === 0 ? 0 : 1;
  return out;
}

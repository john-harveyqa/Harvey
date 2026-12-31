import { lstatSync, readFileSync } from "node:fs";
import { posix, resolve } from "node:path";
import type { Freshness } from "./manifest-freshness.js";
import { importClosure, launchConfigChain, type Git } from "./review-scope.js";
import { testReaders, type Manifest, type TestRow } from "./test-deps.js";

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
  /** Written by `template`: the broad readers it left to `broadReason`. `check` derives its own set and ignores this. */
  broadReaders?: string[];
}

export type ReaderReport = FileReaders[];

const TEST_FILE = /\.test\.[cm]?[jt]sx?$/;

interface ExpectedReader {
  test: string;
  broad: boolean;
}

/**
 * One manifest reason of one test: an every-change marker, or a listing or content edge on the repository root or a
 * top-level directory, is broad, unless the same test also reads or imports a non-test file directly under that
 * directory (a guard that lists `src` and judges each `src/x.ts` it names is a reader of a new `src/y.ts`). A listing
 * or content edge on a directory below the top level is always narrow.
 */
function isBroadReason(why: string, row: TestRow | undefined, path: string): boolean {
  if (why.includes("(every change)") || why.includes("in the repo")) return true;
  const edge = /^(?:(?:added|removed) under listed|under content-dependent) (.+)\/$/.exec(why);
  if (!edge) return false;
  const prefix = edge[1] === "<repo root>" ? "" : edge[1]!;
  if (prefix.includes("/")) return false;
  const siblings = [...(row?.imports ?? []), ...(row?.reads ?? [])].filter((file) => file !== path && !TEST_FILE.test(file) && posix.dirname(file) === (prefix === "" ? "." : prefix));
  return siblings.length === 0;
}

/**
 * Every light-suite reader of `path`, from main's manifest; a changed test file that still exists is also its own narrow
 * reader, known to the manifest or not. A deleted path keeps the readers of its content, gains those that list its
 * directory, and has no self-reader.
 */
function expectedReaders(manifest: Manifest, path: string, deleted: boolean): ExpectedReader[] {
  const found = new Map<string, boolean>();
  for (const [test, why] of testReaders(manifest, path, true, deleted)) found.set(test, why.every((reason) => isBroadReason(reason, manifest.tests[test], path)));
  if (TEST_FILE.test(path) && !deleted) found.set(path, false);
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

/** Whether `report` accounts for every reader of every changed file in `changed`; `deleted` names the ones removed, which need no self-reader. */
export function checkReaderReport(manifest: Manifest, changed: readonly string[], report: ReaderReport, deleted: ReadonlySet<string> = new Set()): ReaderReportVerdict {
  const verdict: ReaderReportVerdict = { failures: [], notRun: [], run: [] };
  for (const file of [...new Set(changed)].sort()) {
    const row = report.find((r) => r.file === file);
    if (!row) {
      verdict.failures.push(`${file}: no reader_report row for a changed file`);
      continue;
    }
    const named = new Map(row.readers.map((e) => [e.test, e]));
    const blanket = row.broadReason?.trim() ?? "";
    for (const { test, broad } of expectedReaders(manifest, file, deleted.has(file))) {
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

/**
 * The report skeleton for `changed`, naming every reader `checkReaderReport` requires: each narrow one as a NOT RUN entry
 * with an empty reason for the executor to fill in, each broad one under `broadReaders` (GitLab #3330: on PR 241 the
 * skeleton dropped them without a word, and the check then failed on readers the executor had never seen).
 */
export function reportTemplate(manifest: Manifest, changed: readonly string[], deleted: ReadonlySet<string> = new Set()): ReaderReport {
  return [...new Set(changed)].sort().map((file) => {
    const expected = expectedReaders(manifest, file, deleted.has(file));
    return {
      file,
      readers: expected.filter((r) => !r.broad).map((r): ReaderEntry => ({ test: r.test, status: "NOT RUN", reason: "" })),
      broadReason: "",
      broadReaders: expected.filter((r) => r.broad).map((r) => r.test),
    };
  });
}

/** What the run reads and does, injected so a test needs neither the network nor a manifest on disk. */
export interface ReaderReportDeps {
  /** Run one git command in the checkout; stdout, or undefined when git exits non-zero. */
  git: (args: readonly string[]) => string | undefined;
  /** main's manifest, fetched and verified in this run. */
  manifest: () => Promise<{ manifest: Manifest } | { reason: string }>;
  readReport: (path: string) => string;
  /** GitLab #3877: whether a manifest traced at `commit` is new enough to answer from, and whether main is red past it. */
  freshness: (commit: string) => Promise<Freshness>;
}

interface ReaderReportOptions {
  mode: "check" | "template";
  base: string;
  head: string;
  main: string;
  report?: string;
}

interface ReaderReportResult {
  code: 0 | 1 | 2;
  stdout: string[];
  stderr: string[];
}

const SHA = /^[0-9a-f]{40}$/;

/**
 * The comparison the CLI runs. Exit 2 means it could not answer: a ref that is not a commit, a base that is not an ancestor of the head or
 * not an ancestor of `main`, an empty change list (swapped refs, a head that is an ancestor of the base, a
 * check run before the commit), no verified manifest, a manifest older than one main has published since, or one
 * that never traced a test file the head holds (GitLab #3877), or an unreadable report. Exit 1 is an unmet
 * reader. While main's newer push runs failed without publishing, the test files they added are reported as
 * UNTRACED instead, never as met, and the report must name each one.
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
  const listed = deps.git(["diff", "--name-only", "--no-renames", "-z", base, head]);
  const removed = deps.git(["diff", "--name-only", "--no-renames", "--diff-filter=D", "-z", base, head]);
  if (listed === undefined || removed === undefined) return refuse(`git could not diff ${base} ${head}`);
  const changed = listed.split("\0").filter(Boolean);
  const deleted = new Set(removed.split("\0").filter(Boolean));
  if (changed.length === 0) return refuse(`no changed files between --base ${options.base} (${base}) and --head ${options.head} (${head}); nothing was examined`);
  const fetched = await deps.manifest();
  if ("reason" in fetched) return refuse(`no manifest: ${fetched.reason}`);
  const { commit } = fetched.manifest;
  const freshness = await deps.freshness(commit);
  if ("refusal" in freshness) return refuse(freshness.refusal);
  const { red } = freshness;
  if (deps.git(["cat-file", "-e", `${commit}^{commit}`]) === undefined) return refuse(`the manifest's commit ${commit} is not in this checkout, so the test files added since it cannot be listed; run \`git fetch origin main\``);
  // Three dots: what the head adds since it last shared history with the manifest's commit, so a test main has deleted since is not one.
  const added = deps.git(["diff", "--name-only", "--no-renames", "--diff-filter=A", "-z", `${commit}...${head}`]);
  if (added === undefined) return refuse(`git could not list the files added between the manifest's commit ${commit} and ${head}`);
  // A changed test file is already its own reader; targets/ holds fixtures the light suite never collects.
  const untraced = added.split("\0").filter((path) => TEST_FILE.test(path) && !path.startsWith("targets/") && !changed.includes(path) && !Object.hasOwn(fetched.manifest.tests, path));
  // What main added up to its newest failed run could not have been published; any other untraced file still refuses.
  let unpublished = new Set<string>();
  if (red && untraced.length > 0) {
    const failedAt = red.runs[0]!.commit;
    const added = deps.git(["diff", "--name-only", "--no-renames", "--diff-filter=A", "-z", `${commit}...${failedAt}`]);
    if (added === undefined) return refuse(`git could not list the files added up to ${failedAt}, main's newest failed run; run \`git fetch origin main\``);
    unpublished = new Set(added.split("\0"));
  }
  const unexplained = untraced.filter((path) => !unpublished.has(path));
  if (unexplained.length > 0) {
    return refuse(`the manifest traced at ${commit} never saw ${unexplained.length} test file(s) the head holds from outside this change, so what they read is unknown: ${unexplained.slice(0, 5).join(", ")}${unexplained.length > 5 ? `, +${unexplained.length - 5} more` : ""}. Run again once a push run of main that holds them has published its manifest`);
  }
  const redNote = red
    ? `MAIN IS RED: push run(s) ${red.runs.map((run) => `${run.id} (${run.conclusion} at ${run.commit.slice(0, 12)})`).join(", ")} of ${red.branch} failed without publishing; the manifest is ${red.behind} commit(s) behind ${red.branch}; ${untraced.length} untraced test file(s) to account for${untraced.length > 0 ? `: ${untraced.join(", ")}` : ""}`
    : undefined;
  if (redNote) out.stderr.push(`reader-report: ${redNote}`);
  if (options.mode === "template") {
    const template = reportTemplate(fetched.manifest, changed, deleted);
    for (const test of untraced) if (!template[0]!.readers.some((entry) => entry.test === test)) template[0]!.readers.push({ test, status: "NOT RUN", reason: "" });
    out.stdout.push(JSON.stringify({ reader_report: template }, null, 2));
    const count = (pick: (row: FileReaders) => readonly unknown[]): number => template.reduce((sum, row) => sum + pick(row).length, 0);
    out.stderr.push(`reader-report: ${count((row) => row.readers)} reader(s) to fill in under \`readers\`; ${count((row) => row.broadReaders!)} broad reader(s) left under \`broadReaders\`, which check refuses while that file's \`broadReason\` is empty`);
    return out;
  }
  let parsed: ReaderReport;
  try {
    parsed = parseReaderReport(deps.readReport(options.report!));
  } catch (error) {
    return refuse(`${options.report} is unreadable: ${error instanceof Error ? error.message : String(error)}`);
  }
  const verdict = checkReaderReport(fetched.manifest, changed, parsed, deleted);
  // An untraced test belongs to no changed file the manifest knows, so any row may name it.
  for (const test of untraced) {
    const entry = parsed.flatMap((row) => row.readers).find((e) => e.test === test);
    if (!entry) verdict.failures.push(`${test}: untraced test file not in the report (main is red)`);
    else if (entry.status === "run" ? !Number.isInteger(entry.count) || (entry.count as number) < 1 : !entry.reason?.trim()) verdict.failures.push(`${test}: untraced test file named without a positive \`count\` or a reason`);
    else out.stdout.push(`UNTRACED ${test}: ${entry.status === "run" ? `run, ${entry.count} passed` : `NOT RUN ${entry.reason!.trim()}`}`);
  }
  for (const line of verdict.run) out.stdout.push(`run      ${line}`);
  for (const line of verdict.notRun) out.stdout.push(`NOT RUN  ${line}`);
  for (const line of verdict.failures) out.stderr.push(`FAIL     ${line}`);
  out.stdout.push(`reader-report: ${changed.length} changed file(s) ${base.slice(0, 12)}..${head.slice(0, 12)}, ${verdict.run.length} reader(s) run, ${verdict.notRun.length} NOT RUN with a reason, ${verdict.failures.length} unmet${redNote ? `; ${redNote}` : ""}`);
  out.code = verdict.failures.length === 0 ? 0 : 1;
  return out;
}

/**
 * GitLab #2695 (508-S2-1), the rule of src/cli/review-scope.ts (254-R1-1, GitLab #1961): the answer is only as good as the
 * code that gives it, so that code, the CLI and the `src/` modules it imports (found from the imports) with this checkout's
 * tsconfig.json chain, must be what HEAD of the checkout it runs from holds. An edited, staged, untracked or ignored copy
 * is refused, as the supervisor's credential would otherwise go to code no reviewer bound. Returns the refusal, or undefined.
 */
export function runningCodeRefusal(root: string, entry: string, git: Git): string | undefined {
  const readHere = (path: string): string | undefined => {
    try {
      return readFileSync(resolve(root, path), "utf8");
    } catch {
      return undefined;
    }
  };
  if (git(["rev-parse", "--verify", "HEAD^{commit}"])?.trim() === undefined) return `the checkout ${root} this tool runs from has no readable HEAD commit`;
  const chain = launchConfigChain({ read: readHere, linked: (path) => { try { return lstatSync(resolve(root, path)).isSymbolicLink(); } catch { return false; } } });
  const files = [...new Set([entry, "src/reader-report.ts", ...importClosure(entry, readHere), ...chain.keys()])].sort();
  const status = git(["status", "--porcelain", "--untracked-files=all", "--ignored", "--", ...files]);
  if (status === undefined) return "git status of the tool's own code failed, so it is not known to match HEAD";
  const edited = status.split("\n").filter(Boolean).map((line) => line.slice(3));
  if (edited.length === 0) return undefined;
  return `the code this tool runs is not HEAD's of ${root}; differing: ${edited.join(", ")}. An edited copy can pass any report. Commit or restore it, or run the tool from a clean checkout of main with --repo naming the checkout under review`;
}

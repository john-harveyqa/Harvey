// GitLab#2649: derives `weightProvenance.workloadEvidence` of src/heavy-test-workloads.json from the
// heavy:cli job list and the jobs' vitest reports. Every job that ended success or failed stays in the
// output: a killed or failed run is never a timing sample, so this record is the only trace of it
// (operator ruling 2026-12-07 on the job that was killed).
import { heldCredentials, redactSecrets } from "./secret-redact.js";
import { FORMER_REMOVED, heldRedactor, NODE_REMOVED, redactTerminalLine, redactTerminalText, REMOVED_BY_LINE } from "./terminal-controls.js";
import type { HeavyExcludedSample, HeavyFailureCause, HeavyKilledJob, HeavyOtherFailedJob, HeavyRegistry } from "./heavy-test-plan.mjs";

export interface SavedJob {
  id: number;
  name: string;
  status: string;
  failure_reason?: string;
  started_at: string | null;
  duration: number | null;
  ref: string;
  pipeline: { id: number; source?: string };
  commit: { id: string };
}

export interface VitestReport {
  startTime: number;
  testResults: {
    name: string;
    status: string;
    startTime: number;
    endTime: number;
    assertionResults: { status: string; title: string; duration?: number | null; failureMessages: string[] }[];
  }[];
}

interface Window { since: string; until: string }

interface EvidenceOptions {
  window: Window;
  /** A sample above this multiple of its file's median is a host-load outlier. */
  cut: number;
  /** file to test count: a report listing any other count ran the file before it was split, so it is not a sample. */
  splitTests: ReadonlyMap<string, number>;
  /** The test file's source at the job's commit, or undefined when it is not there to read. */
  sourceAt(sha: string, file: string): string | undefined;
}

interface JobFact { jobId: number; shard: number; pipelineId: number; wallSeconds: number; suiteSeconds: number | undefined; status: string }

interface GeneratedEvidence {
  excludedSamples: {
    outliers: HeavyExcludedSample[];
    failedRuns: (HeavyExcludedSample & { cause: HeavyFailureCause })[];
    unsplitInventory: HeavyExcludedSample[];
  };
  killedJobs: HeavyKilledJob[];
  otherFailedJobs: HeavyOtherFailedJob[];
  population: { jobs: number; withTimings: number; killedAtJobLimit: number; failedFileRuns: number };
  /** The largest counted sample of each file: what a weight receipt records. */
  largest: (HeavyExcludedSample)[];
  jobs: JobFact[];
}

const JOB_LIMIT_KILL = "job_execution_timeout";
const NO_TIMINGS = "none: the job left no .vitest-heavy-shard-N.json artifact, so no file in it is a sample";
const round = (x: number): number => Math.round(x * 1000) / 1000;

export function heavyShardOf(name: string): number | undefined {
  const match = /^heavy:cli:? \[(\d+)\]$/.exec(name);
  return match ? Number(match[1]) : undefined;
}

/** The window rule: heavy:cli jobs that ended success or failed and started at or after `since` and before `until`. */
export function jobsInWindow(jobs: readonly SavedJob[], { since, until }: Window): SavedJob[] {
  const [from, to] = [Date.parse(since), Date.parse(until)];
  if (Number.isNaN(from) || Number.isNaN(to) || from >= to) throw new Error(`not a window: ${since} to ${until}`);
  const byId = new Map<number, SavedJob>();
  for (const job of jobs) {
    const started = Date.parse(job.started_at ?? "");
    if (heavyShardOf(job.name) === undefined || (job.status !== "success" && job.status !== "failed") || !(started >= from && started < to)) continue;
    byId.set(job.id, job);
  }
  return [...byId.values()].sort((a, b) => a.started_at!.localeCompare(b.started_at!));
}

const relativeFile = (name: string): string => {
  const at = name.lastIndexOf("/src/");
  const file = at === -1 ? name : name.slice(at + 1);
  // The name is committed and read back from git, so one outside src/ (a path of the job's machine) stops the run.
  if (!file.startsWith("src/")) throw new Error("a report names a test file outside src/");
  return file;
};

// A quoted absolute path is taken whole, spaces included; an unquoted one runs on through later words that hold a "/".
// The lookbehind keeps a relative path (src/x, ./x) and takes one glued to a short flag (-I/x) or to a written \n.
const ABSOLUTE_PATH = /(["'`])~?\/(?:(?!\1)[^\n])*\1|(?:(?<![\w.@+~/-])|(?<=(?<![\w-])-[A-Za-z])|(?<=\\[nrt]))~?\/+(?=[^\s"'`/])(?:[^\s"'`]|[ \t](?=[^\s"'`/]*\/))*/g;

// A colour code written out as text, as a printed string escapes it.
const WRITTEN_COLOUR = /\\(?:u001b|x1b|033|e)\[[\d;]*m/gi;

/**
 * One line of a private job's report, made fit for the public registry: colour codes are removed, credentials the shared
 * rules know are hidden and each absolute path that starts a word is replaced, all before any cut. The codes go first
 * because one ends in a letter, which the rules would read as part of the next word. A host name or a secret in a form
 * no rule knows can still be there, so the cause texts are read before they are committed.
 */
function publicText(line: string): string {
  // NODE_REMOVED takes out more than it did, so what each removal it replaced left out is still marked (`former`).
  const uncoloured = redactTerminalText(line.replace(WRITTEN_COLOUR, ""), heldRedactor(heldCredentials(), redactSecrets), {
    removes: [...NODE_REMOVED, ...REMOVED_BY_LINE],
    former: FORMER_REMOVED.map((removes) => [...removes, ...REMOVED_BY_LINE]),
  });
  // redactTerminalLine turns any control left over into a space.
  return redactTerminalLine(uncoloured).replace(ABSOLUTE_PATH, (path: string, quote?: string) => {
    const label = /^["'`]?\/tmp\//.test(path) ? "<tmp>" : "<path>";
    return quote ? `${quote}${label}${quote}` : label;
  });
}

/** Both halves of the `cat-file blob` operand came from GitLab: anything but a full commit id and a repository path is refused. */
function checkOperands(sha: string, file: string): void {
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error("a job's commit id is not 40 hex characters");
  if (/^[-/]|\.\.|\0/.test(file)) throw new Error("a test file path is not a plain repository-relative path");
}

function sourceTimeout(source: string | undefined, title: string): number | undefined {
  const at = source?.indexOf(title) ?? -1;
  if (at < 0) return undefined;
  const match = /\n {2}\}, ([\d_]+)\);/.exec(source!.slice(at));
  return match ? Number(match[1]!.replaceAll("_", "")) : undefined;
}

const shortTitle = (raw: string): string => {
  const title = publicText(raw);
  return title.length > 90 ? `${title.slice(0, 87)}...` : title;
};

function causeOf(result: VitestReport["testResults"][number], file: string, sha: string, sourceAt: EvidenceOptions["sourceAt"]): HeavyFailureCause {
  const at = sha.slice(0, 9);
  const failed = result.assertionResults.filter((a) => a.status === "failed");
  const first = failed[0];
  if (!first) return { kind: "unknown", detail: "the file is reported failed but no test entry in its report carries a failure message", failedTests: 0 };
  const message = first.failureMessages.join("\n");
  const failedTests = failed.length;
  const child = /timed out after (\d+)ms \(signal (\w+)\)/.exec(message);
  if (child) return { kind: "child-process-timeout", detail: `a child process the test started was killed (${child[2]}) after ${child[1]} ms: "${shortTitle(first.title)}"`, failedTests };
  if (/^Error: STACK_TRACE_ERROR/.test(message)) {
    checkOperands(sha, file);
    const limit = sourceTimeout(sourceAt(sha, file), first.title);
    const ran = first.duration ?? 0;
    if (limit !== undefined && ran >= limit) return { kind: "test-timeout", detail: `vitest test timeout of ${limit} ms (read from ${file} at ${at}); the test ran ${Math.round(ran)} ms: "${shortTitle(first.title)}"`, failedTests };
    return { kind: "unknown", detail: `vitest reported STACK_TRACE_ERROR after ${Math.round(ran)} ms but the test's timeout at ${at} could not be read from the source`, failedTests };
  }
  const line = publicText(message.split("\n")[0]!).slice(0, 140);
  return { kind: "test-failure", detail: `the test failed without a timeout: "${shortTitle(first.title)}": ${line}`, failedTests };
}

const median = (values: readonly number[]): number => {
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  return n % 2 ? sorted[(n - 1) / 2]! : (sorted[n / 2 - 1]! + sorted[n / 2]!) / 2;
};

/** `reports` holds each job's parsed artifact; a job that left none has no entry. */
export function buildEvidence(allJobs: readonly SavedJob[], reports: ReadonlyMap<number, VitestReport>, options: EvidenceOptions): GeneratedEvidence {
  const window = jobsInWindow(allJobs, options.window);
  if (window.length === 0) throw new Error(`no heavy:cli job started in the window ${options.window.since} to ${options.window.until}`);
  interface Sample { file: string; sec: number; job: SavedJob; result: VitestReport["testResults"][number] }
  const samples: Sample[] = [];
  const jobs: JobFact[] = [];
  const killedJobs: HeavyKilledJob[] = [];
  let withoutReport = 0;
  for (const job of window) {
    const report = reports.get(job.id);
    const wallSeconds = Math.round(job.duration ?? 0);
    const shard = heavyShardOf(job.name)!;
    if (job.failure_reason === JOB_LIMIT_KILL) {
      killedJobs.push({ jobId: job.id, pipelineId: job.pipeline.id, ref: job.ref, shard, startedAt: job.started_at!, durationSeconds: wallSeconds, failureReason: job.failure_reason, timings: report ? "a report was left" : NO_TIMINGS });
    }
    if (!report) {
      // A job that passed did upload its report, so its absence means the pull is incomplete (or the artifact expired).
      if (job.status === "success") throw new Error(`job ${job.id} passed but its report is missing from the input: fetch it again before weighing`);
      withoutReport++;
    } else {
      for (const result of report.testResults) samples.push({ file: relativeFile(result.name), sec: (result.endTime - result.startTime) / 1000, job, result });
    }
    const spans = report?.testResults ?? [];
    const suiteSeconds = spans.length === 0 ? undefined : Math.floor((Math.max(...spans.map((r) => r.endTime)) - Math.min(...spans.map((r) => r.startTime))) / 1000);
    jobs.push({ jobId: job.id, shard, pipelineId: job.pipeline.id, wallSeconds: Math.floor(job.duration ?? 0), suiteSeconds, status: job.status });
  }

  const failed = samples.filter((s) => s.result.status !== "passed");
  const unsplit = samples.filter((s) => {
    const tests = options.splitTests.get(s.file);
    return s.result.status === "passed" && tests !== undefined && s.result.assertionResults.length !== tests;
  });
  const unsplitSet = new Set(unsplit);
  const counted = samples.filter((s) => s.result.status === "passed" && !unsplitSet.has(s));
  const outliers: Sample[] = [];
  const largest: Sample[] = [];
  const byFile = new Map<string, Sample[]>();
  for (const sample of counted) byFile.set(sample.file, [...(byFile.get(sample.file) ?? []), sample]);
  for (const group of byFile.values()) {
    const limit = options.cut * median(group.map((s) => s.sec));
    const kept = group.filter((s) => s.sec <= limit);
    outliers.push(...group.filter((s) => s.sec > limit));
    if (kept.length > 0) largest.push(kept.reduce((a, b) => (b.sec > a.sec ? b : a)));
  }

  const entry = (s: Sample): HeavyExcludedSample => ({ file: s.file, seconds: round(s.sec), jobId: s.job.id });
  const order = (a: HeavyExcludedSample, b: HeavyExcludedSample): number => a.file.localeCompare(b.file) || b.seconds - a.seconds;
  const failedRuns = failed.map((s) => ({ ...entry(s), cause: causeOf(s.result, s.file, s.job.commit.id, options.sourceAt) })).sort(order);

  const recorded = new Set([...killedJobs.map((k) => k.jobId), ...failedRuns.map((r) => r.jobId)]);
  const otherFailedJobs = window
    .filter((job) => job.status === "failed" && !recorded.has(job.id))
    .map((job) => ({ jobId: job.id, pipelineId: job.pipeline.id, ref: job.ref, failureReason: job.failure_reason ?? "none given", timings: reports.has(job.id) ? "a report was left and no file in it failed" : NO_TIMINGS }));

  return {
    excludedSamples: { outliers: outliers.map(entry).sort(order), failedRuns, unsplitInventory: unsplit.map(entry).sort(order) },
    killedJobs,
    otherFailedJobs,
    population: { jobs: window.length, withTimings: window.length - withoutReport, killedAtJobLimit: killedJobs.length, failedFileRuns: failedRuns.length },
    largest: largest.map(entry).sort(order),
    jobs,
  };
}

/** The clauses of `workloadEvidence.method` that carry numbers; the sentences around them are written by hand. */
function methodClauses(evidence: GeneratedEvidence): { pattern: RegExp; text: string }[] {
  const { excludedSamples, killedJobs, population } = evidence;
  const kinds = new Map<string, number>();
  for (const run of excludedSamples.failedRuns) kinds.set(run.cause.kind, (kinds.get(run.cause.kind) ?? 0) + 1);
  return [
    {
      pattern: /\(\d+ of \d+ jobs;.*?neither samples nor outliers\)/,
      text: `(${population.withTimings} of ${population.jobs} jobs; ${population.killedAtJobLimit} ended at the job limit with failure_reason job_execution_timeout and left none: jobs ${killedJobs.map((k) => k.jobId).join(", ") || "none"}, listed with pipeline, ref and date in killedJobs; their files have no timings, so they are neither samples nor outliers)`,
    },
    {
      pattern: /\(outliers: \d+ across \d+ files;[^)]*\)/,
      text: `(outliers: ${excludedSamples.outliers.length} across ${new Set(excludedSamples.outliers.map((o) => o.file)).size} files; failedRuns: ${excludedSamples.failedRuns.length} failed file entries; unsplitInventory: ${excludedSamples.unsplitInventory.length})`,
    },
    {
      pattern: /\(kind [^;]*;/,
      text: `(kind ${[...kinds].map(([kind, n]) => `${kind}: ${n}`).join(", ") || "none"};`,
    },
  ];
}

/** The fields of the registry's evidence that are derived; `pipelines`, `head` and `event` follow the jobs listed in weightProvenance.jobs. */
function derivedEvidence(registry: HeavyRegistry, window: readonly SavedJob[], generated: GeneratedEvidence) {
  const byId = new Map(window.map((job) => [job.id, job]));
  const listed = registry.weightProvenance.jobs.flatMap((job) => byId.get(job.id) ?? []);
  const pipelines = new Map(listed.map((job) => [job.pipeline.id, job]));
  return {
    pipelines: [...pipelines.keys()],
    head: [...pipelines.values()].map((job) => job.commit.id).join(","),
    event: [...new Set([...pipelines.values()].map((job) => job.pipeline.source ?? "unknown"))].join(","),
    excludedSamples: generated.excludedSamples,
    killedJobs: generated.killedJobs,
    ...(generated.otherFailedJobs.length > 0 ? { otherFailedJobs: generated.otherFailedJobs } : {}),
    population: generated.population,
  };
}

/** What of the committed evidence differs from what the input gives. Empty means the input reproduces it. */
export function evidenceDifferences(registry: HeavyRegistry, window: readonly SavedJob[], generated: GeneratedEvidence): string[] {
  const committed = registry.weightProvenance.workloadEvidence;
  if (!committed) return ["the registry has no workloadEvidence"];
  const derived: Record<string, unknown> = { otherFailedJobs: undefined, ...derivedEvidence(registry, window, generated) };
  const problems = Object.entries(derived)
    .filter(([key, value]) => JSON.stringify(value) !== JSON.stringify((committed as unknown as Record<string, unknown>)[key]))
    .map(([key]) => `workloadEvidence.${key} differs from what the input gives`);
  for (const clause of methodClauses(generated)) {
    if (!committed.method.includes(clause.text)) problems.push(`workloadEvidence.method does not say "${clause.text}"`);
  }
  return problems;
}

/** The registry with the derived evidence in place. A method that has lost one of its numbered clauses is refused. */
export function withEvidence(registry: HeavyRegistry, window: readonly SavedJob[], generated: GeneratedEvidence, capturedAt: string): HeavyRegistry {
  const next = structuredClone(registry);
  const committed = next.weightProvenance.workloadEvidence;
  if (!committed) throw new Error("the registry has no workloadEvidence to rewrite");
  let method = committed.method;
  for (const clause of methodClauses(generated)) {
    if (!clause.pattern.test(method)) throw new Error(`workloadEvidence.method has no clause matching ${clause.pattern.source}: restore it before writing`);
    method = method.replace(clause.pattern, () => clause.text);
  }
  delete committed.otherFailedJobs;
  Object.assign(committed, derivedEvidence(registry, window, generated), { method, capturedAt });
  return next;
}

/**
 * The record against the forge's own job list, which does not come from the artifacts the record was
 * built from. Per-file failures are only in the artifacts, so a file run dropped from a job that keeps
 * another failed file is not visible here.
 */
export function jobListProblems(registry: HeavyRegistry, jobs: readonly SavedJob[], window: Window): string[] {
  const evidence = registry.weightProvenance.workloadEvidence;
  if (!evidence?.population || !evidence.killedJobs || !evidence.excludedSamples) return ["the registry has no population, killedJobs or excludedSamples"];
  const listed = jobsInWindow(jobs, window);
  const { population, killedJobs, excludedSamples, otherFailedJobs = [] } = evidence;
  const problems: string[] = [];
  const killed = listed.filter((job) => job.failure_reason === JOB_LIMIT_KILL);
  if (listed.length !== population.jobs) problems.push(`the job list has ${listed.length} heavy:cli jobs in the window; population.jobs is ${population.jobs}`);
  if (killed.length !== population.killedAtJobLimit) problems.push(`the job list has ${killed.length} jobs killed at the limit; population.killedAtJobLimit is ${population.killedAtJobLimit}`);
  const named = new Set(killedJobs.map((k) => k.jobId));
  for (const job of killed) if (!named.has(job.id)) problems.push(`job ${job.id} was killed at the limit and killedJobs does not name it`);
  const failedIds = new Set([...named, ...excludedSamples.failedRuns.map((r) => r.jobId), ...otherFailedJobs.map((o) => o.jobId)]);
  for (const job of listed) if (job.status === "failed" && !failedIds.has(job.id)) problems.push(`job ${job.id} failed and nothing in the record names it`);
  const byId = new Map(listed.map((job) => [job.id, job]));
  for (const id of failedIds) if (byId.get(id)?.status !== "failed") problems.push(`job ${id} is recorded as failed or killed; the job list does not have it as a failed job in the window`);
  const noTimings = killedJobs.filter((k) => k.timings === NO_TIMINGS).length + otherFailedJobs.filter((o) => o.timings === NO_TIMINGS).length;
  if (population.withTimings + noTimings !== population.jobs) problems.push(`population ${population.jobs} jobs is not ${population.withTimings} with timings plus ${noTimings} without`);
  if (excludedSamples.failedRuns.length !== population.failedFileRuns) problems.push(`${excludedSamples.failedRuns.length} failed file runs are recorded; population.failedFileRuns is ${population.failedFileRuns}`);
  return problems;
}

/** The most list pages one query may take; 100 per page. */
const PAGE_LIMIT = 100;

/**
 * Every heavy:cli job that can fall in the window, read from GitLab. heavy:cli runs only in schedule,
 * api and web pipelines; two days of padding take in a job queued before the window opened.
 */
export function listHeavyJobs(read: (path: string) => unknown, project: string, window: Window): SavedJob[] {
  const all = <T>(path: string): T[] => {
    const rows: T[] = [];
    for (let page = 1; ; page++) {
      if (page > PAGE_LIMIT) throw new Error(`more than ${PAGE_LIMIT} pages of ${path}: narrow the window`);
      const batch = read(`projects/${project}/${path}&per_page=100&page=${page}`) as T[];
      rows.push(...batch);
      if (batch.length < 100) return rows;
    }
  };
  const after = new Date(Date.parse(window.since) - 2 * 86_400_000).toISOString();
  const before = new Date(Date.parse(window.until)).toISOString();
  return ["schedule", "api", "web"]
    .flatMap((source) => all<{ id: number }>(`pipelines?source=${source}&created_after=${after}&created_before=${before}`))
    .flatMap((pipeline) => all<SavedJob>(`pipelines/${pipeline.id}/jobs?include_retried=true`))
    .filter((job) => heavyShardOf(job.name) !== undefined);
}

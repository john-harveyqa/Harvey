// GitLab #3778: the hosted `verify` test step as parallel shards. One job plans (the selection, made once, and which
// shard runs each file), each shard runs its files and leaves a record, and the job named `verify` accepts the run only
// when `shardProblems` finds every selected file run by exactly one shard. This module is the pure half; the
// commands are `plan`, `shard` and `merge` of src/cli/test-deps.ts.
import type { TestRow } from "./test-deps.js";

export interface ShardPlan {
  /** HEAD of the tree the plan was made on. */
  commit: string;
  /** Why this run traces the suite and publishes the manifest, or null for a run that only tests. */
  publish: string | null;
  /** The selection as `test-deps run` prints it. */
  text: string;
  /** Every file one job would have run. */
  files: string[];
  shards: string[][];
}

/** What one shard ran, from the reporter's own list of finished files and not from the plan. */
export interface ShardRecord {
  /** SHA-256 of the plan file the shard read: a record of another plan is no evidence for this one. */
  plan: string;
  /** SHA-256 of the file list the rows were classified against. */
  universe: string;
  shard: number;
  status: number;
  /** Kept as a list, so a file the run reports twice shows up twice. */
  files: FileResult[];
  /** The traced rows of this shard's files, on a run that publishes. */
  rows?: Record<string, TestRow>;
}

export interface FileResult { file: string; passed: boolean; seconds: number }

/**
 * Seconds of test time per byte of test file, used while no measured time is known. MEASURED on main's ci run
 * 53203556707 (2027-01-01): 8,781 s over the 21.8 MB of 907 files. Only the balance of the shards rests on it.
 */
const SECONDS_PER_BYTE = 8781 / 21.8e6;

/** Seconds each file is expected to take: what main measured, else its size at the rate the measured files show. */
export function expectedSeconds(files: readonly { file: string; bytes: number }[], measured: Readonly<Record<string, number>>): Map<string, number> {
  const known = (file: string): number | undefined => {
    const seconds = Object.hasOwn(measured, file) ? measured[file] : undefined;
    return typeof seconds === "number" && Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
  };
  let seconds = 0;
  let bytes = 0;
  for (const { file, bytes: size } of files) {
    const own = known(file);
    if (own !== undefined) { seconds += own; bytes += size; }
  }
  const rate = seconds > 0 && bytes > 0 ? seconds / bytes : SECONDS_PER_BYTE;
  return new Map(files.map(({ file, bytes: size }) => [file, known(file) ?? size * rate]));
}

/** Split `files` over `count` shards, longest first, each to the shard with the least time so far. */
export function partition(files: readonly string[], seconds: ReadonlyMap<string, number>, count: number): string[][] {
  if (!Number.isInteger(count) || count < 1) throw new Error(`test-deps: a run has at least one shard, not ${count}`);
  const shards = Array.from({ length: count }, () => ({ seconds: 0, files: [] as string[] }));
  const weight = (file: string): number => seconds.get(file) ?? 0;
  for (const file of [...files].sort((a, b) => weight(b) - weight(a) || (a < b ? -1 : 1))) {
    const least = shards.reduce((best, shard) => (shard.seconds < best.seconds || (shard.seconds === best.seconds && shard.files.length < best.files.length) ? shard : best));
    least.files.push(file);
    least.seconds += weight(file);
  }
  return shards.map((shard) => shard.files.sort());
}

/**
 * Every way the shards fall short of what one job would have run, empty when they equal it: each selected file is
 * assigned to one shard, each shard left one record of this plan, and the files it reports are its own, each once and
 * passed. `records` is whatever the run left, so a shard that was cancelled or timed out has none.
 */
export function shardProblems(plan: ShardPlan, planSha: string, universe: string, records: readonly ShardRecord[]): string[] {
  const problems: string[] = [];
  const count = (list: readonly string[]): Map<string, number> => {
    const seen = new Map<string, number>();
    for (const item of list) seen.set(item, (seen.get(item) ?? 0) + 1);
    return seen;
  };
  const assigned = count(plan.shards.flat());
  for (const file of plan.files) if (assigned.get(file) !== 1) problems.push(`${file} is selected and planned in ${assigned.get(file) ?? 0} shards, not one`);
  const selected = new Set(plan.files);
  for (const file of assigned.keys()) if (!selected.has(file)) problems.push(`${file} is planned in a shard and not selected`);
  for (const record of records) if (!plan.shards[record.shard - 1]) problems.push(`a record names shard ${record.shard}, which the plan does not have`);
  for (const [index, own] of plan.shards.entries()) {
    const name = `shard ${index + 1}`;
    const left = records.filter((record) => record.shard === index + 1);
    if (left.length !== 1) {
      problems.push(left.length === 0 ? `${name} left no record: it was cancelled, ran into its time limit, or died before its tests ended` : `${name} left ${left.length} records`);
      continue;
    }
    const record = left[0]!;
    if (record.plan !== planSha) { problems.push(`${name} ran another plan (${record.plan.slice(0, 12)}, this run's is ${planSha.slice(0, 12)})`); continue; }
    if (record.universe !== universe) problems.push(`${name} ran on a tree with other files than this job's`);
    const ran = count(record.files.map((result) => result.file));
    for (const file of own) if (ran.get(file) !== 1) problems.push(`${file} ran ${ran.get(file) ?? 0} times in ${name}, not once`);
    for (const file of ran.keys()) if (!own.includes(file)) problems.push(`${file} ran in ${name}, which was not given it`);
    for (const result of record.files) if (!result.passed) problems.push(`FAILED ${result.file} (${name})`);
    if (record.status !== 0) problems.push(`${name} exited ${record.status}`);
    if (plan.publish !== null) {
      const rows = new Set(Object.keys(record.rows ?? {}));
      for (const file of own) if (!rows.delete(file)) problems.push(`${name} traced no row for ${file}`);
      for (const file of rows) problems.push(`${name} traced a row for ${file}, which was not given to it`);
    }
  }
  return problems;
}

/**
 * The jobs the verdict waited for that did not succeed, from the workflow's `needs` context, one line each. Anything
 * but `success` counts: GitHub reports a job stopped at its time limit as `cancelled` and one behind a failed job as `skipped`.
 */
export function unmetNeeds(text: string | undefined): string[] {
  let needs: unknown;
  try { needs = JSON.parse(text ?? ""); } catch { /* said below */ }
  if (needs === null || typeof needs !== "object" || Array.isArray(needs) || Object.keys(needs).length === 0) return ["the results of the jobs before this one were not handed over (VERIFY_NEEDS), so nothing shows they passed"];
  return Object.entries(needs).flatMap(([job, entry]) => {
    const result = (entry as { result?: unknown } | null)?.result;
    return result === "success" ? [] : [`job ${job} ended ${String(result)}`];
  });
}

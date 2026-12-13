// Coverage receipts, union assembly and the measured ratchet for Harvey's own suites (GitLab #1121).
//
// Coverage is a REACHABILITY signal: it says a location ran, never that a test would notice it
// break. Guard-mutation (src/guard-mutation-census.ts) answers that second question. Nothing here
// treats a percentage as adequacy, and percentages are display values only: every comparison is over
// integer covered/total counts.
//
// The pipeline, each step refusing rather than guessing:
//   1. `buildReceipt` turns one consumer's raw Istanbul map (coverage-final.json) into a
//      CoverageReceiptV1. It reconciles the map's file set against the independent census
//      (src/coverage-census.ts) row by row, recomputes the totals and requires the provider's own
//      json-summary to agree, and refuses a run in which any test failed: a failing suite's map is
//      partial.
//   2. `assembleUnion` merges receipts of one head/config/census into a union, refusing a missing,
//      duplicated or foreign producer.
//   3. `compareToBaseline` is the ratchet. Its failure rules, and why the edited-file rule is
//      weaker than the unchanged-file rule, are documented in docs/design/coverage-ratchets.md.
import { createHash } from "node:crypto";
import { relative, sep } from "node:path";
import { type Census, censusDigest } from "./coverage-census.js";

export const METRICS = ["statements", "branches", "functions", "lines"] as const;
type Metric = (typeof METRICS)[number];

interface Count {
  covered: number;
  total: number;
}
export type Counts = Record<Metric, Count>;

interface Position {
  line: number;
  column: number;
}
interface Range {
  start: Position;
  end: Position;
}
/** One file of an Istanbul coverage map, as the istanbul provider writes coverage-final.json. */
export interface IstanbulFile {
  path: string;
  statementMap: Record<string, Range>;
  s: Record<string, number>;
  fnMap: Record<string, unknown>;
  f: Record<string, number>;
  branchMap: Record<string, unknown>;
  b: Record<string, number[]>;
}
export type IstanbulMap = Record<string, IstanbulFile>;

/** The provider's json-summary output, used only as an independent cross-check of our arithmetic. */
type Summary = Record<string, Partial<Record<Metric, { covered: number; total: number }>>>;

/** The fields of Vitest's JSON reporter output this module reads. */
export interface VitestReport {
  numTotalTests: number;
  numPassedTests: number;
  numFailedTests: number;
  /** False when Vitest saw a failed suite or an unhandled error, even with every test passing. */
  success: boolean;
  testResults: { name: string; status: string }[];
}

const zero = (): Counts => ({ statements: { covered: 0, total: 0 }, branches: { covered: 0, total: 0 }, functions: { covered: 0, total: 0 }, lines: { covered: 0, total: 0 } });

/** Istanbul's own summary arithmetic (istanbul-lib-coverage FileCoverage.toSummary), over integers. */
export function fileCounts(file: IstanbulFile): Counts {
  const counts = zero();
  for (const id of Object.keys(file.statementMap)) {
    counts.statements.total++;
    if ((file.s[id] ?? 0) > 0) counts.statements.covered++;
  }
  for (const id of Object.keys(file.fnMap)) {
    counts.functions.total++;
    if ((file.f[id] ?? 0) > 0) counts.functions.covered++;
  }
  for (const id of Object.keys(file.branchMap)) {
    for (const hits of file.b[id] ?? []) {
      counts.branches.total++;
      if (hits > 0) counts.branches.covered++;
    }
  }
  // A line's count is the highest count of any statement that starts on it.
  const lines = new Map<number, number>();
  for (const [id, range] of Object.entries(file.statementMap)) {
    const hits = file.s[id] ?? 0;
    lines.set(range.start.line, Math.max(lines.get(range.start.line) ?? 0, hits));
  }
  counts.lines.total = lines.size;
  counts.lines.covered = [...lines.values()].filter((hits) => hits > 0).length;
  return counts;
}

function addCounts(into: Counts, add: Counts): void {
  for (const metric of METRICS) {
    into[metric].covered += add[metric].covered;
    into[metric].total += add[metric].total;
  }
}

export const display = (count: Count): string => `${count.covered}/${count.total} (${count.total === 0 ? "n/a" : `${((100 * count.covered) / count.total).toFixed(2)}%`})`;

export interface ReceiptFile extends Counts {
  /** Blob id of the measured source, from the census. */
  blob: string;
}

export interface CoverageReceiptV1 {
  schema: "harvey.coverage-receipt";
  version: 1;
  /** `light`, `heavy-shard-<n>`, `heavy-union` or `union`. */
  consumer: string;
  /** For a union, the consumers it merged; for a producer, itself. */
  components: string[];
  head: string;
  platform: string;
  tools: { node: string; vitest: string; provider: string };
  configDigest: string;
  censusDigest: string;
  tests: { files: string[]; digest: string; total: number; passed: number; failed: number };
  rawInputs: { name: string; sha256: string }[];
  /** Rows name original sources: the provider instruments Vite's output and remaps through its source map. */
  sourceMaps: "provider-remapped";
  totals: Counts;
  files: Record<string, ReceiptFile>;
}

export const sha256 = (data: string | Buffer): string => `sha256:${createHash("sha256").update(data).digest("hex")}`;

const toRepoPath = (root: string, absolute: string): string | null => {
  const rel = relative(root, absolute);
  if (rel.startsWith("..") || rel === "" || rel.startsWith(sep)) return null;
  return rel.split(sep).join("/");
};

export interface ReceiptInput {
  consumer: string;
  root: string;
  map: IstanbulMap;
  summary: Summary;
  report: VitestReport;
  census: Census;
  /** The census-measured paths this consumer is responsible for. */
  measured: readonly string[];
  head: string;
  platform: string;
  tools: { node: string; vitest: string; provider: string };
  configDigest: string;
  rawInputs: { name: string; sha256: string }[];
}

/** Build a receipt, or return every reason the raw inputs are not trustworthy as one. */
export function buildReceipt(input: ReceiptInput): { receipt: CoverageReceiptV1; map: IstanbulMap } | { problems: string[] } {
  const problems: string[] = [];
  const blobs = new Map(input.census.rows.map((row) => [row.path, row.blob]));
  const measured = new Set(input.measured);
  const files: Record<string, ReceiptFile> = {};
  const relativeMap: IstanbulMap = {};
  const totals = zero();
  for (const [key, file] of Object.entries(input.map)) {
    const path = toRepoPath(input.root, key);
    if (path === null) {
      problems.push(`scope leak: coverage row ${key} is outside the repository`);
      continue;
    }
    const counts = fileCounts(file);
    if (!measured.has(path)) {
      // A row with no executable location adds nothing to either side of the ratio; a type-only
      // module the census excluded can appear this way. A row that counts anything is a leak.
      if (METRICS.some((m) => counts[m].total > 0)) problems.push(`scope leak: coverage row ${path} is not a census-measured file for ${input.consumer}`);
      continue;
    }
    files[path] = { blob: blobs.get(path) ?? "", ...counts };
    relativeMap[path] = { ...file, path };
    addCounts(totals, counts);
  }
  for (const path of input.measured) {
    if (!files[path]) problems.push(`denominator deletion: ${path} is census-measured for ${input.consumer} but has no coverage row`);
  }
  const summaryTotal = input.summary.total;
  for (const metric of METRICS) {
    const theirs = summaryTotal?.[metric];
    if (!theirs || theirs.covered !== totals[metric].covered || theirs.total !== totals[metric].total) {
      problems.push(`raw input disagreement: recomputed ${metric} ${totals[metric].covered}/${totals[metric].total} but coverage-summary.json says ${theirs ? `${theirs.covered}/${theirs.total}` : "nothing"}`);
    }
  }
  const testFiles = input.report.testResults.map((t) => toRepoPath(input.root, t.name) ?? t.name).sort();
  if (input.report.numTotalTests <= 0 || testFiles.length === 0) problems.push(`liveness: the ${input.consumer} run reported no executed tests`);
  if (input.report.numFailedTests > 0) problems.push(`liveness: ${input.report.numFailedTests} test(s) failed in the ${input.consumer} run, so its coverage map is partial`);
  else if (input.report.success !== true) problems.push(`liveness: the ${input.consumer} run did not succeed (a failed suite or an unhandled error with no failed test), so its coverage map may be partial`);
  if (problems.length > 0) return { problems };
  const sortedFiles = Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)));
  return {
    map: relativeMap,
    receipt: {
      schema: "harvey.coverage-receipt",
      version: 1,
      consumer: input.consumer,
      components: [input.consumer],
      head: input.head,
      platform: input.platform,
      tools: input.tools,
      configDigest: input.configDigest,
      censusDigest: censusDigest(input.census),
      tests: { files: testFiles, digest: sha256(testFiles.join("\n")), total: input.report.numTotalTests, passed: input.report.numPassedTests, failed: input.report.numFailedTests },
      rawInputs: input.rawInputs,
      sourceMaps: "provider-remapped",
      totals,
      files: sortedFiles,
    },
  };
}

/** Parse a receipt and refuse any version or shape this code does not know. */
export function parseReceipt(text: string): CoverageReceiptV1 {
  const value = JSON.parse(text) as Partial<CoverageReceiptV1>;
  if (value.schema !== "harvey.coverage-receipt" || value.version !== 1) throw new Error(`not a CoverageReceiptV1 (schema ${String(value.schema)}, version ${String(value.version)})`);
  for (const field of ["consumer", "head", "platform", "configDigest", "censusDigest"] as const) {
    if (typeof value[field] !== "string" || value[field] === "") throw new Error(`CoverageReceiptV1 is missing ${field}`);
  }
  if (!value.files || !value.totals || !value.tests || !Array.isArray(value.components)) throw new Error("CoverageReceiptV1 is missing files, totals, tests or components");
  return value as CoverageReceiptV1;
}

/**
 * Merge two raw maps of the same sources. A location ran in the union if it ran in either input.
 * Maps of one file are mergeable only when both producers instrumented the same locations; a
 * different statement/branch/function map means a different transform or source, and summing their
 * counters would be arithmetic over unrelated indices.
 */
function mergeMaps(a: IstanbulMap, b: IstanbulMap): IstanbulMap {
  const out: IstanbulMap = structuredClone(a);
  for (const [key, file] of Object.entries(b)) {
    const mine = out[key];
    if (!mine) {
      out[key] = structuredClone(file);
      continue;
    }
    if (JSON.stringify(mine.statementMap) !== JSON.stringify(file.statementMap) || JSON.stringify(mine.fnMap) !== JSON.stringify(file.fnMap) || JSON.stringify(mine.branchMap) !== JSON.stringify(file.branchMap)) {
      throw new Error(`cannot merge ${key}: the producers instrumented different locations (source or transform differs)`);
    }
    for (const [id, hits] of Object.entries(file.s)) mine.s[id] = (mine.s[id] ?? 0) + hits;
    for (const [id, hits] of Object.entries(file.f)) mine.f[id] = (mine.f[id] ?? 0) + hits;
    for (const [id, hits] of Object.entries(file.b)) mine.b[id] = hits.map((h, i) => h + (mine.b[id]?.[i] ?? 0));
  }
  return out;
}

/**
 * Assemble a union receipt from exactly the expected producers. A missing producer is a red
 * result, never an empty merge: the union would otherwise report a smaller suite's coverage under
 * the union's name.
 */
export function assembleUnion(consumer: string, expected: readonly string[], inputs: readonly { receipt: CoverageReceiptV1; map: IstanbulMap }[]): { receipt: CoverageReceiptV1; map: IstanbulMap } | { problems: string[] } {
  const problems: string[] = [];
  const names = inputs.flatMap((i) => i.receipt.components);
  for (const name of expected) {
    const n = names.filter((x) => x === name).length;
    if (n === 0) problems.push(`missing producer: ${consumer} expects ${name} and no input carries it`);
    if (n > 1) problems.push(`double count: ${name} appears in ${n} inputs to ${consumer}`);
  }
  for (const name of names) if (!expected.includes(name)) problems.push(`unexpected producer ${name} in ${consumer}`);
  const first = inputs[0]?.receipt;
  for (const { receipt } of inputs) {
    for (const field of ["head", "configDigest", "censusDigest", "platform"] as const) {
      if (first && receipt[field] !== first[field]) problems.push(`identity mismatch: ${receipt.consumer} has ${field} ${receipt[field]} but ${first.consumer} has ${field} ${first[field]}`);
    }
  }
  if (problems.length > 0 || !first) return { problems: problems.length > 0 ? problems : [`${consumer}: no inputs`] };
  let map: IstanbulMap = {};
  try {
    for (const input of inputs) map = mergeMaps(map, input.map);
  } catch (error) {
    return { problems: [error instanceof Error ? error.message : String(error)] };
  }
  const files: Record<string, ReceiptFile> = {};
  const totals = zero();
  const blobs = new Map(inputs.flatMap((i) => Object.entries(i.receipt.files).map(([p, f]) => [p, f.blob] as const)));
  for (const [path, file] of Object.entries(map)) {
    if (!blobs.has(path)) return { problems: [`raw map row ${path} is in no input receipt; maps must be the repository-relative maps their receipts were built from`] };
    const counts = fileCounts(file);
    files[path] = { blob: blobs.get(path) ?? "", ...counts };
    addCounts(totals, counts);
  }
  for (const path of blobs.keys()) if (!map[path]) return { problems: [`receipt row ${path} has no raw map row; a producer's map and receipt disagree`] };
  const testFiles = [...new Set(inputs.flatMap((i) => i.receipt.tests.files))].sort();
  return {
    map,
    receipt: {
      ...first,
      consumer,
      components: [...names].sort(),
      tests: {
        files: testFiles,
        digest: sha256(testFiles.join("\n")),
        total: inputs.reduce((n, i) => n + i.receipt.tests.total, 0),
        passed: inputs.reduce((n, i) => n + i.receipt.tests.passed, 0),
        failed: inputs.reduce((n, i) => n + i.receipt.tests.failed, 0),
      },
      rawInputs: inputs.flatMap((i) => i.receipt.rawInputs.map((r) => ({ name: `${i.receipt.consumer}/${r.name}`, sha256: r.sha256 }))),
      totals,
      files: Object.fromEntries(Object.entries(files).sort(([a], [b]) => a.localeCompare(b))),
    },
  };
}

// ---------------------------------------------------------------------------------------------
// The ratchet.

/** Per consumer: what one reviewed measurement found, file by file. */
export interface BaselineConsumer {
  head: string;
  platform: string;
  tools: { node: string; vitest: string; provider: string };
  configDigest: string;
  censusDigest: string;
  testFileCount: number;
  /** The executed test files, sorted. Absent only in a row written before the list existed, which is compared by count. */
  testFiles?: string[];
  totals: Counts;
  files: Record<string, ReceiptFile>;
}

export interface CoverageBaseline {
  version: 1;
  generator: string;
  /** Files whose rows are held to the strict per-file rule even when edited, with the reason. */
  controlPlane: Record<string, string>;
  consumers: Record<string, BaselineConsumer>;
  /** What the last update accepted, so a blessed regression is visible in the diff that blessed it. */
  lastUpdate?: { head: string; acceptedRegressions: string[]; reason: string; tightened?: string[] };
}

export type FindingKind = "regression" | "stale" | "identity" | "edited" | "improved";

export interface Finding {
  kind: FindingKind;
  /** `regression`, `stale` and `identity` fail the gate; `edited` and `improved` are reported only. */
  failing: boolean;
  consumer: string;
  file?: string;
  metric?: Metric;
  message: string;
}

const uncovered = (c: Count) => c.total - c.covered;

/** A file with executable statements and none executed. */
const isNewUncovered = (row: ReceiptFile) => row.statements.total > 0 && row.statements.covered === 0;
const newUncoveredMessage = (consumer: string, path: string, row: ReceiptFile, strict: boolean) => `new uncovered production file ${path}${strict ? " (control-plane)" : ""}: ${row.statements.total} statements, none executed by ${consumer}`;

/** covered/total of `a` is strictly below `b`, compared without division. */
const ratioBelow = (a: Count, b: Count) => a.covered * b.total < b.covered * a.total;

/**
 * Compare one consumer's receipt with its baseline row. `isTracked` answers whether a path still
 * exists in Git at all, so a baseline row can be told apart as deleted (gone) or reclassified (still
 * tracked, no longer measured).
 */
export function compareToBaseline(receipt: CoverageReceiptV1, baseline: CoverageBaseline, isTracked: (path: string) => boolean): Finding[] {
  const consumer = receipt.consumer;
  const base = baseline.consumers[consumer];
  const findings: Finding[] = [];
  const improved = (message: string, file?: string, metric?: Metric) => findings.push({ kind: "improved", failing: false, consumer, file, metric, message });
  const fail = (kind: Exclude<FindingKind, "edited" | "improved">, message: string, file?: string, metric?: Metric) => findings.push({ kind, failing: true, consumer, file, metric, message });
  if (!base) {
    fail("identity", `no baseline row for consumer ${consumer}; run the update command to record its first measurement`);
    return findings;
  }
  if (base.platform !== receipt.platform) fail("identity", `the baseline was measured on ${base.platform} and this receipt on ${receipt.platform}; platform-specific branches make the two incomparable, so re-baseline from this platform's receipt`);
  for (const tool of ["vitest", "provider"] as const) {
    if (base.tools[tool] !== receipt.tools[tool]) fail("identity", `${tool} changed from ${base.tools[tool]} to ${receipt.tools[tool]}; a tool change moves denominators, so re-baseline`);
  }
  if (base.configDigest !== receipt.configDigest) fail("identity", `coverage options changed (${base.configDigest} -> ${receipt.configDigest}); re-baseline`);
  if (findings.length > 0) return findings;

  // Fewer executed test files is a shrunken measurement even when every counter held: the lost files
  // were reaching code nothing else checks the same way.
  const testLoss = testSetLoss(receipt, base);
  if (testLoss) fail("regression", testLoss);

  for (const [path, old] of Object.entries(base.files)) {
    const now = receipt.files[path];
    if (now) continue;
    const cp = path in baseline.controlPlane ? " (control-plane)" : "";
    fail("stale", isTracked(path) ? `baseline row ${path}${cp} is still tracked but no longer measured (reclassified); review the census change and update the baseline` : `baseline row ${path}${cp} names a source that no longer exists (deleted or renamed); update the baseline`, path);
    if (isTracked(path) && old.statements.total > 0) fail("regression", `denominator shrink: ${path}${path in baseline.controlPlane ? " (control-plane)" : ""} carried ${old.statements.total} statements and left the measured set while still tracked`, path);
  }

  for (const [path, now] of Object.entries(receipt.files)) {
    const old = base.files[path];
    const strict = path in baseline.controlPlane;
    if (!old) {
      if (isNewUncovered(now)) fail("regression", newUncoveredMessage(consumer, path, now, strict), path);
      else findings.push({ kind: "edited", failing: false, consumer, file: path, message: `new file ${path} is not in the baseline yet (${display(now.statements)} statements)` });
      continue;
    }
    // The same blob is the same source, so every counter must match exactly in both directions. An
    // edited source legitimately moves its counters; only control-plane rows still answer for
    // their uncovered count then, and the aggregate floor below answers for everything else.
    const unchanged = old.blob !== "" && old.blob === now.blob;
    for (const metric of METRICS) {
      const o = old[metric];
      const n = now[metric];
      if (unchanged) {
        if (n.total !== o.total) fail("regression", `denominator changed for unchanged source ${path}${strict ? " (control-plane)" : ""} ${metric}: total ${o.total} -> ${n.total}`, path, metric);
        else if (n.covered < o.covered) fail("regression", `threshold regression ${consumer} ${path}${strict ? " (control-plane)" : ""} ${metric}: covered ${o.covered} -> ${n.covered} of ${n.total}`, path, metric);
        else if (n.covered > o.covered) improved(`${path} ${metric} improved ${o.covered} -> ${n.covered} of ${n.total}; update tightens the baseline row`, path, metric);
      } else if (strict) {
        if (uncovered(n) > uncovered(o)) fail("regression", `control-plane regression ${consumer} ${path} ${metric}: uncovered ${uncovered(o)} -> ${uncovered(n)} (covered ${o.covered}/${o.total} -> ${n.covered}/${n.total})`, path, metric);
        else if (uncovered(n) < uncovered(o)) improved(`control-plane ${path} ${metric} improved: uncovered ${uncovered(o)} -> ${uncovered(n)}; update tightens the baseline row`, path, metric);
      }
    }
    if (!unchanged) findings.push({ kind: "edited", failing: false, consumer, file: path, message: `${path} was edited since the baseline (${display(old.statements)} -> ${display(now.statements)} statements)` });
  }

  for (const metric of METRICS) {
    if (ratioBelow(receipt.totals[metric], base.totals[metric])) {
      fail("regression", `aggregate ${consumer} ${metric} fell from ${display(base.totals[metric])} to ${display(receipt.totals[metric])}`, undefined, metric);
    } else if (ratioBelow(base.totals[metric], receipt.totals[metric])) {
      improved(`aggregate ${consumer} ${metric} improved from ${display(base.totals[metric])} to ${display(receipt.totals[metric])}; update tightens the baseline row`, undefined, metric);
    }
  }
  return findings;
}

/**
 * What the executed test files lost against the baseline. Compared as a set, so swapping one test file
 * for another is a loss even though the count held; a file added is not. A row with no list (written
 * before it existed) is compared by count until its next update records the list.
 */
function testSetLoss(receipt: CoverageReceiptV1, base: BaselineConsumer): string | null {
  const consumer = receipt.consumer;
  if (!base.testFiles) {
    const n = receipt.tests.files.length;
    return n < base.testFileCount ? `test-file set shrank: ${consumer} ran ${n} test files, the baseline ${base.testFileCount}` : null;
  }
  const ran = new Set(receipt.tests.files);
  const missing = base.testFiles.filter((f) => !ran.has(f));
  if (missing.length === 0) return null;
  const shown = missing.slice(0, 10).join(", ");
  return `test-file set lost ${missing.length} test file(s) the baseline ran: ${shown}${missing.length > 10 ? `, and ${missing.length - 10} more` : ""} (${consumer} ran ${receipt.tests.files.length} test files, the baseline ${base.testFiles.length})`;
}

interface Loss {
  file?: string;
  metric?: Metric;
  message: string;
}

/**
 * Everything a measurement lost against a baseline row, independent of the check rules: every per-file
 * and aggregate covered count that fell or uncovered count that rose (edited sources included), every
 * still-tracked row that left the measured set, and a baseline test file the receipt did not run. `check` reports an edited
 * file rather than failing it, so this is what keeps `update` from writing such a loss into the
 * baseline unseen.
 */
function losses(receipt: CoverageReceiptV1, base: BaselineConsumer, controlPlane: Record<string, string>, isTracked: (path: string) => boolean): Loss[] {
  const consumer = receipt.consumer;
  const out: Loss[] = [];
  const lost = (o: Count, n: Count) => n.covered < o.covered || uncovered(n) > uncovered(o);
  const counts = (o: Count, n: Count) => `covered ${o.covered}/${o.total} -> ${n.covered}/${n.total}, uncovered ${uncovered(o)} -> ${uncovered(n)}`;
  const testLoss = testSetLoss(receipt, base);
  if (testLoss) out.push({ message: testLoss });
  for (const [path, old] of Object.entries(base.files)) {
    const now = receipt.files[path];
    if (!now) {
      if (isTracked(path)) out.push({ file: path, message: `removed row ${consumer} ${path}${path in controlPlane ? " (control-plane)" : ""}: still tracked, no longer measured (statements ${display(old.statements)})` });
      continue;
    }
    // A control-plane or unchanged-source loss is the stricter kind, so its label must never read as an edited file's.
    const marker = ` (${[...(path in controlPlane ? ["control-plane"] : []), old.blob === "" || old.blob !== now.blob ? "edited source" : "unchanged source"].join(", ")})`;
    for (const metric of METRICS) {
      if (lost(old[metric], now[metric])) out.push({ file: path, metric, message: `decrease ${consumer} ${path} ${metric}${marker}: ${counts(old[metric], now[metric])}` });
    }
  }
  // The same rule `check` applies to a file the baseline has no row for. It is repeated here because
  // `check` returns at an identity change before any row is compared, and an offsetting gain elsewhere
  // would otherwise let `update` write a never-executed file into the baseline unnamed.
  for (const [path, now] of Object.entries(receipt.files)) {
    if (!(path in base.files) && isNewUncovered(now)) out.push({ file: path, message: newUncoveredMessage(consumer, path, now, path in controlPlane) });
  }
  for (const metric of METRICS) {
    if (lost(base.totals[metric], receipt.totals[metric])) out.push({ metric, message: `decrease ${consumer} aggregate ${metric}: ${counts(base.totals[metric], receipt.totals[metric])}` });
  }
  return out;
}

type UpdatePlan = { findings: Finding[]; refused: string[] } | { findings: Finding[]; accepted: string[]; baseline: CoverageBaseline };

/**
 * Decide a baseline update. Every blocking finding and every loss is listed, and a non-empty list is
 * refused unless a reason is given; with one, each item is recorded in `lastUpdate.acceptedRegressions`
 * so the blessing is visible in the diff that made it. An improvement needs no reason: it is written
 * into the row and listed in `lastUpdate.tightened`, so the history of what tightened is kept apart from
 * what was accepted. A loss already named by a failing regression
 * finding for the same file and metric is listed once.
 */
export function planUpdate(receipt: CoverageReceiptV1, baseline: CoverageBaseline, isTracked: (path: string) => boolean, accept: string | undefined, generator: string): UpdatePlan {
  const consumer = receipt.consumer;
  const old = baseline.consumers[consumer];
  const findings = compareToBaseline(receipt, baseline, isTracked);
  // A first measurement has nothing to regress from, so its missing-row identity finding blocks nothing.
  const blocking = findings.filter((f) => f.failing && f.kind !== "stale" && !(f.kind === "identity" && !old));
  const named = (l: Loss) => findings.some((f) => f.failing && f.kind === "regression" && f.file === l.file && f.metric === l.metric);
  const items = [...blocking.map((f) => f.message), ...(old ? losses(receipt, old, baseline.controlPlane, isTracked).filter((l) => !named(l)).map((l) => l.message) : [])];
  if (items.length > 0 && !accept) return { findings, refused: items };
  const tightened = findings.filter((f) => f.kind === "improved").map((f) => f.message);
  return {
    findings,
    accepted: items,
    baseline: {
      ...baseline,
      generator,
      consumers: { ...baseline.consumers, [consumer]: baselineRow(receipt) },
      lastUpdate: { head: receipt.head, acceptedRegressions: items, reason: accept ?? (old ? "no regressions" : `first ${consumer} measurement`), ...(tightened.length > 0 ? { tightened } : {}) },
    },
  };
}

/** The baseline row a receipt would become. */
function baselineRow(receipt: CoverageReceiptV1): BaselineConsumer {
  return {
    head: receipt.head,
    platform: receipt.platform,
    tools: receipt.tools,
    configDigest: receipt.configDigest,
    censusDigest: receipt.censusDigest,
    testFileCount: receipt.tests.files.length,
    testFiles: receipt.tests.files,
    totals: receipt.totals,
    files: receipt.files,
  };
}

/**
 * Serialise with one line per file row, so a baseline diff reads as one changed line per changed
 * file instead of a wall of re-indented counters.
 */
export function baselineJson(baseline: CoverageBaseline): string {
  const row = (f: ReceiptFile) => JSON.stringify({ blob: f.blob, statements: f.statements, branches: f.branches, functions: f.functions, lines: f.lines });
  const consumers = Object.entries(baseline.consumers).sort(([a], [b]) => a.localeCompare(b)).map(([name, c]) => {
    const files = Object.entries(c.files).sort(([a], [b]) => a.localeCompare(b)).map(([p, f]) => `        ${JSON.stringify(p)}: ${row(f)}`).join(",\n");
    const headText = JSON.stringify({ ...c, files: undefined }, null, 2).slice(2, -2).split("\n").map((l) => `    ${l}`).join("\n");
    return `    ${JSON.stringify(name)}: {\n${headText},\n      "files": {\n${files}\n      }\n    }`;
  });
  const top = { version: baseline.version, generator: baseline.generator, controlPlane: baseline.controlPlane, ...(baseline.lastUpdate ? { lastUpdate: baseline.lastUpdate } : {}) };
  const topText = JSON.stringify(top, null, 2).slice(0, -2);
  return `${topText},\n  "consumers": {\n${consumers.join(",\n")}\n  }\n}\n`;
}

export type SeedKind = "regression" | "denominator-deletion";

/**
 * The CI negative controls: perturb a real receipt the smallest way the gate must notice, on a row
 * whose source is unchanged since the baseline (an edited row is held only by the aggregate floor,
 * and one statement would not move that). Null when no such row exists, so the control can refuse
 * instead of passing vacuously.
 */
export function seedReceipt(receipt: CoverageReceiptV1, baseline: CoverageBaseline, kind: SeedKind): { receipt: CoverageReceiptV1; file: string } | null {
  const base = baseline.consumers[receipt.consumer];
  const target = Object.keys(receipt.files).find((path) => {
    const now = receipt.files[path]!;
    const old = base?.files[path];
    return old !== undefined && old.blob !== "" && old.blob === now.blob && (kind === "regression" ? now.statements.covered > 0 : now.statements.total > 0);
  });
  if (!target) return null;
  const seeded = structuredClone(receipt);
  const row = seeded.files[target]!;
  if (kind === "regression") {
    row.statements.covered--;
    seeded.totals.statements.covered--;
  } else {
    for (const metric of METRICS) {
      seeded.totals[metric].covered -= row[metric].covered;
      seeded.totals[metric].total -= row[metric].total;
    }
    delete seeded.files[target];
  }
  return { receipt: seeded, file: target };
}

/** A baseline whose control-plane list names a file no consumer row holds is itself stale. */
export function baselineProblems(baseline: CoverageBaseline): string[] {
  const rows = new Set(Object.values(baseline.consumers).flatMap((c) => Object.keys(c.files)));
  return [
    ...Object.entries(baseline.controlPlane).flatMap(([path, reason]) => [
      ...(rows.has(path) ? [] : [`control-plane entry ${path} has no measured row in any consumer`]),
      ...(reason.trim() === "" ? [`control-plane entry ${path} carries no reason`] : []),
    ]),
    ...Object.entries(baseline.consumers).flatMap(([name, c]) => (c.testFiles && c.testFiles.length !== c.testFileCount ? [`baseline row ${name} lists ${c.testFiles.length} test files but records testFileCount ${c.testFileCount}`] : [])),
  ];
}

export function parseBaseline(text: string): CoverageBaseline {
  const value = JSON.parse(text) as Partial<CoverageBaseline>;
  if (value.version !== 1 || typeof value.consumers !== "object" || value.consumers === null || typeof value.controlPlane !== "object") throw new Error("not a version-1 coverage baseline");
  return value as CoverageBaseline;
}

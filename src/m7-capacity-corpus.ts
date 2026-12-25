// M7 capacity corpus scorer (GitLab #1118): the paired population behind the M7/dynamic cell.
//
// The producer is `m7:capacity-budget-verdicts` (src/capacity-findings.ts#capacityEvidenceFindings),
// which turns the verdict table of a capacity run into findings. A capacity run needs a live target
// under load, so the population here is RECORDED: six `capacity-scan --out` evidence directories
// captured from the product's own collectors against the disposable loopback fixture
// (src/cli/capacity-fixture-test-support.ts), each with one planted capacity defect or none
// (src/scan/__fixtures__/m7-capacity/PROVENANCE.md says how, and how to record them again).
//
// What is scored is this revision's code, not the verdicts the recording wrote down. For every
// capture the scorer
//   1. reads the directory through readCapacityEvidenceDirectory, which binds each raw file to the
//      digest evidence.json records for it;
//   2. rebuilds the raw evidence from those raw files and the capture's contract, and runs
//      normalizeCapacityEvidence over it again, so the verdict rule (a measurement against the
//      contract's own number, in the metric's direction) is the one in the tree today;
//   3. hands those verdicts to capacityEvidenceFindings and scores the findings it returns.
// A verdict that no longer comes out as recorded is reported as drift, by row.
//
// A positive is a (capture, subject, metric) the fixture was told to push past the contract's budget;
// it passes when an over-budget finding for exactly that measurement is delivered. Its benign twin is
// the same metric under the same budget on a healthy run (or, for the failing route, on a healthy
// route of the same run); it passes when no such finding exists AND the scope row lists the
// measurement as within budget. A twin that was not judged at all proves nothing and fails. Any
// over-budget finding no row labels is a problem, so noise has nowhere to sit unseen.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeCapacityEvidence, type CapacityRawEvidence, type CapacityVerdictRow } from "./capacity-artifact.js";
import { capacityContractTrace, parseCapacityContract } from "./capacity-contract.js";
import { capacityEvidenceFindings, readCapacityEvidenceDirectory } from "./capacity-findings.js";
import { summarizeCapacitySamples } from "./capacity-metrics.js";
import type { Finding } from "./findings.js";

const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));
export const M7_CAPACITY_CAPTURES = "src/scan/__fixtures__/m7-capacity";
const OVER_BUDGET_TAXONOMY = "M7 — Capacity budget exceeded";
const SCOPE_ROW_ID = "M7CAP-SCOPE-00";

interface CapacityCorpusRow {
  readonly id: string;
  readonly kind: "positive" | "negative";
  /** The capture directory under M7_CAPACITY_CAPTURES. */
  readonly capture: string;
  /** The verdict row's own subject and metric (src/capacity-artifact.ts). */
  readonly subject: string;
  readonly metric: string;
  /** A negative names the positive it is the benign twin of. */
  readonly twinOf?: string;
  readonly note: string;
}

const ORDERS = "GET /orders (measure)";
const FAST = "GET /fast (measure)";
const POOL = "connection pool (measure)";

/** The answer key. Each capture's fixture options are in its own fixture-options.json. */
export const M7_CAPACITY_CORPUS: readonly CapacityCorpusRow[] = Object.freeze([
  { id: "M7CAP-P-N-PLUS-ONE", kind: "positive", capture: "n-plus-one", subject: ORDERS, metric: "queries.maxPerRequest", note: "the handler issues 12 queries per request against a budget of 3" },
  { id: "M7CAP-N-QUERY-COUNT", kind: "negative", capture: "healthy", subject: ORDERS, metric: "queries.maxPerRequest", twinOf: "M7CAP-P-N-PLUS-ONE", note: "the same golden path issuing 2 queries per request" },
  { id: "M7CAP-P-SLOW-ROUTE-P95", kind: "positive", capture: "slow-route", subject: FAST, metric: "latency.p95Ms", note: "the route answers after 250 ms against a p95 ceiling of 100 ms" },
  { id: "M7CAP-N-ROUTE-P95", kind: "negative", capture: "healthy", subject: FAST, metric: "latency.p95Ms", twinOf: "M7CAP-P-SLOW-ROUTE-P95", note: "the same route answering after 2 ms" },
  { id: "M7CAP-P-SLOW-ROUTE-THROUGHPUT", kind: "positive", capture: "slow-route", subject: FAST, metric: "throughputPerSecond", note: "the slow route completes fewer requests per second than the floor of 5 (the one metric whose budget is a floor)" },
  { id: "M7CAP-N-ROUTE-THROUGHPUT", kind: "negative", capture: "healthy", subject: FAST, metric: "throughputPerSecond", twinOf: "M7CAP-P-SLOW-ROUTE-THROUGHPUT", note: "the same route above the floor" },
  { id: "M7CAP-P-STARVED-ROUTE-THROUGHPUT", kind: "positive", capture: "slow-route", subject: ORDERS, metric: "throughputPerSecond", note: "requests are serial, so the slow route holds the lane and the other route falls below its floor too" },
  { id: "M7CAP-N-ORDERS-THROUGHPUT", kind: "negative", capture: "healthy", subject: ORDERS, metric: "throughputPerSecond", twinOf: "M7CAP-P-STARVED-ROUTE-THROUGHPUT", note: "the same route above the floor when nothing holds the lane" },
  { id: "M7CAP-P-FAILING-ROUTE", kind: "positive", capture: "failing-route", subject: "GET /error (measure)", metric: "errorRate", note: "every request to the route answers 503 against an error-rate ceiling of 0" },
  { id: "M7CAP-N-ERROR-RATE", kind: "negative", capture: "failing-route", subject: FAST, metric: "errorRate", twinOf: "M7CAP-P-FAILING-ROUTE", note: "a route of the same run, under the same ceiling, that answers 204" },
  { id: "M7CAP-P-POOL-SATURATED", kind: "positive", capture: "pool-exhausted", subject: POOL, metric: "pool.saturation", note: "three concurrent requests share a pool of one connection against a saturation ceiling of 0.5" },
  { id: "M7CAP-N-POOL-SATURATION", kind: "negative", capture: "pool-healthy", subject: POOL, metric: "pool.saturation", twinOf: "M7CAP-P-POOL-SATURATED", note: "the same load on a pool of ten" },
  { id: "M7CAP-P-POOL-WAITING", kind: "positive", capture: "pool-exhausted", subject: POOL, metric: "pool.waiting", note: "requests queue for the one connection against a waiting ceiling of 0" },
  { id: "M7CAP-N-POOL-WAITING", kind: "negative", capture: "pool-healthy", subject: POOL, metric: "pool.waiting", twinOf: "M7CAP-P-POOL-WAITING", note: "the same load on a pool of ten, nobody waiting" },
]);

interface CapacityScoredRow {
  readonly id: string;
  readonly kind: "positive" | "negative";
  readonly pass: boolean;
  readonly detail: string;
  /** The finding that satisfied a positive row. */
  readonly finding?: Finding;
}

interface M7CapacityCorpusScore {
  readonly rows: readonly CapacityScoredRow[];
  /** Everything that makes the population unfit to carry a rate, beyond a failing row. */
  readonly problems: readonly string[];
  readonly captures: readonly string[];
  /** Metrics the captures judged against a budget that no row labels: measured, not scored. */
  readonly unlabelledMetrics: readonly string[];
  /** Metrics no capture judged at all (no budget stated, or nothing observed): no population. */
  readonly unjudgedMetrics: readonly string[];
}

interface ReplayedCapture {
  readonly origin: string;
  readonly verdicts: readonly CapacityVerdictRow[];
  readonly findings: readonly Finding[];
  readonly problems: readonly string[];
}

const rowKey = (row: { readonly subject: string; readonly metric: string }): string => `${row.subject} ${row.metric}`;
const sameJson = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/** One capture, re-derived with this revision's verdict rule and converter. Throws when the directory is not readable evidence. */
function replayCapture(dir: string, name: string): ReplayedCapture {
  const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(dir);
  const json = (file: string): unknown => JSON.parse(readFileSync(join(dir, file), "utf8")) as unknown;
  const contract = parseCapacityContract(json("contract.json"));
  const { receipt } = json("samples.json") as { receipt: CapacityRawEvidence["receipt"] };
  const resources = json("resources.json") as Pick<CapacityRawEvidence, "runner" | "targetResources">;
  const recorded = json("evidence.json") as { phaseWindows: CapacityRawEvidence["phaseWindows"] };
  const problems: string[] = [];
  // contract.json is the input the run was started with; the receipt holds the trace the run wrote of it.
  if (!sameJson(capacityContractTrace(contract), receipt.parse)) problems.push(`capture ${name}: contract.json is not the contract its own receipt records, so its budgets are not the run's`);

  const raw: CapacityRawEvidence = {
    receipt,
    samples: summarizeCapacitySamples(contract, receipt.scheduler),
    phaseWindows: recorded.phaseWindows,
    runner: resources.runner,
    targetResources: resources.targetResources,
    pool: (json("pool.json") as Pick<CapacityRawEvidence, "pool">).pool,
    queries: (json("queries.json") as Pick<CapacityRawEvidence, "queries">).queries,
    plans: (json("plans.json") as Pick<CapacityRawEvidence, "plans">).plans,
  };
  const replayed = normalizeCapacityEvidence(contract, raw, new Date(document.generatedAt));

  const before = new Map(document.verdicts.map((row) => [rowKey(row), row]));
  const drifted = replayed.verdicts.filter((row) => !sameJson(before.get(rowKey(row)), row)).map(rowKey);
  const lost = document.verdicts.filter((row) => !replayed.verdicts.some((now) => rowKey(now) === rowKey(row))).map(rowKey);
  if (drifted.length + lost.length > 0) {
    problems.push(`capture ${name}: ${drifted.length + lost.length} verdict row(s) no longer come out as recorded (${[...drifted, ...lost].slice(0, 4).join("; ")}) — the verdict rule changed under the recording; confirm the change is intended, then record the captures again`);
  }

  const { findings } = capacityEvidenceFindings({ ...document, verdicts: replayed.verdicts, counts: replayed.counts, notAssessed: replayed.notAssessed }, evidenceSha256, secrets);
  return { origin: document.target.origin, verdicts: replayed.verdicts, findings, problems };
}

/** The over-budget finding for one measurement: its location names the subject and its evidence the place the contract states the budget. */
function overBudgetFinding(capture: ReplayedCapture, verdict: CapacityVerdictRow): Finding | undefined {
  if (verdict.budgetSource === null) return undefined;
  return capture.findings.find((f) => f.taxonomy === OVER_BUDGET_TAXONOMY && f.location === `${verdict.subject} at ${capture.origin}` && f.evidence.includes(`(${verdict.budgetSource})`));
}

export function scoreM7CapacityCorpus(options: { readonly capturesDir?: string; readonly corpus?: readonly CapacityCorpusRow[] } = {}): M7CapacityCorpusScore {
  const capturesDir = options.capturesDir ?? join(REPO_ROOT, M7_CAPACITY_CAPTURES);
  const corpus = options.corpus ?? M7_CAPACITY_CORPUS;
  const names = [...new Set(corpus.map((row) => row.capture))].sort();
  const problems: string[] = [];
  const replays = new Map<string, ReplayedCapture>();
  for (const name of names) {
    try {
      const replay = replayCapture(join(capturesDir, name), name);
      replays.set(name, replay);
      problems.push(...replay.problems);
    } catch (error) {
      // The error's own message can hold the absolute path of the checkout, and this text is printed and stored: name the code and the tracked path only.
      const code = (error as NodeJS.ErrnoException | undefined)?.code ?? (error instanceof Error ? error.name : "unknown error");
      problems.push(`capture ${name}: not readable as capacity evidence at this revision (${code} reading ${M7_CAPACITY_CAPTURES}/${name}) — its rows are scored as failing, never dropped`);
    }
  }

  const verdictOf = (row: CapacityCorpusRow): CapacityVerdictRow | undefined => replays.get(row.capture)?.verdicts.find((verdict) => rowKey(verdict) === rowKey(row));
  const claimed = new Set<Finding>();
  const rows = corpus.map((row): CapacityScoredRow => {
    const capture = replays.get(row.capture);
    const verdict = verdictOf(row);
    const at = `${row.capture}: ${row.subject} ${row.metric}`;
    if (!capture || !verdict) return { id: row.id, kind: row.kind, pass: false, detail: `${at} — no verdict row for this measurement in the capture` };
    const finding = overBudgetFinding(capture, verdict);
    const judged = `observed ${String(verdict.observed)} against ${String(verdict.budget)}`;
    if (row.kind === "positive") {
      if (finding) claimed.add(finding);
      return { id: row.id, kind: row.kind, pass: finding !== undefined, ...(finding ? { finding } : {}), detail: finding ? `${at} — ${finding.id} delivered (${judged})` : `${at} — no over-budget finding delivered (verdict ${verdict.verdict}, ${judged})` };
    }
    if (finding) {
      claimed.add(finding);
      return { id: row.id, kind: row.kind, pass: false, detail: `${at} — ${finding.id} raised on the benign twin (${judged})` };
    }
    const scope = capture.findings.find((f) => f.id === SCOPE_ROW_ID);
    const within = scope?.absorbed?.some((entry) => entry.disposition === "within-budget" && entry.ruleId === row.metric && entry.location === row.subject) ?? false;
    return { id: row.id, kind: row.kind, pass: within, detail: within ? `${at} — listed within budget on ${SCOPE_ROW_ID} (${judged})` : `${at} — not judged (verdict ${verdict.verdict}): a twin with no verdict is silent for a reason other than health` };
  });

  // Pairing: a twin discriminates only when it is the positive's own metric under the positive's own budget.
  const byId = new Map(corpus.map((row) => [row.id, row]));
  for (const row of corpus) {
    if (row.kind === "positive") {
      if (!corpus.some((other) => other.twinOf === row.id)) problems.push(`${row.id}: no benign twin — a positive with no twin contributes to recall only`);
      continue;
    }
    const positive = row.twinOf === undefined ? undefined : byId.get(row.twinOf);
    if (!positive || positive.kind !== "positive") {
      problems.push(`${row.id}: names no positive it is the twin of`);
      continue;
    }
    const mine = verdictOf(row);
    const theirs = verdictOf(positive);
    if (row.metric !== positive.metric || !mine || !theirs || mine.budget === null || mine.budget !== theirs.budget) {
      problems.push(`${row.id}: is not a discriminating twin of ${positive.id} — the two must be the same metric judged against the same stated budget (${row.metric} against ${String(mine?.budget ?? null)}; ${positive.metric} against ${String(theirs?.budget ?? null)})`);
    }
  }

  for (const [name, capture] of replays) {
    const unlabelled = capture.findings.filter((f) => f.taxonomy === OVER_BUDGET_TAXONOMY && !claimed.has(f));
    if (unlabelled.length > 0) problems.push(`capture ${name}: ${unlabelled.length} over-budget finding(s) no row labels (${unlabelled.map((f) => f.title).join("; ")}) — label each as a positive or explain it; an unlabelled finding is unscored noise`);
  }

  const labelled = new Set(corpus.map((row) => row.metric));
  const judgedMetrics = new Set([...replays.values()].flatMap((capture) => capture.verdicts.filter((verdict) => verdict.verdict !== "not-assessed").map((verdict) => verdict.metric)));
  const seenMetrics = new Set([...replays.values()].flatMap((capture) => capture.verdicts.map((verdict) => verdict.metric)));
  return {
    rows,
    problems,
    captures: names,
    unlabelledMetrics: [...judgedMetrics].filter((metric) => !labelled.has(metric)).sort(),
    unjudgedMetrics: [...seenMetrics].filter((metric) => !judgedMetrics.has(metric)).sort(),
  };
}

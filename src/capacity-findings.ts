// M7 capacity tier (GitLab #1151): from the evidence family `capacity-scan --out` writes to the
// findings and disclosures the M7 row of an audit delivers.
//
// Three rules.
//
// The verdicts are read, never recomputed. `evidence.json` already holds one row per metric with the
// contract's own budget beside it (capacity-artifact.ts). This file checks that the document is the
// version it understands and that the raw files beside it are the ones it names, then gives every
// row and every not-assessed record exactly one place in the report.
//
// Nothing is dropped between the artifact and the report. Every finding made here carries the same
// intake receipt (`Finding.intake`): the batch is the digest of `evidence.json` and `received` is the
// number of verdict rows plus not-assessed records in it. A row that is not a finding of its own is
// declared on the row that carries it (`Finding.absorbed`). The conservation ledger recounts the
// batch at assembly, so a row lost anywhere on the way fails the audit by name.
//
// A document this reader does not understand is refused whole. It is never read in part: a version
// other than the one this tree writes, a missing version, an unknown field, a count that disagrees
// with its rows, or a raw file that does not match its recorded digest each yield the M7CAP-00
// disclosure with the reason, and no verdict.
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { CAPACITY_EVIDENCE_SCHEMA, capacityBudgetDirection, type CapacityNotAssessedRecord, type CapacityVerdict, type CapacityVerdictRow } from "./capacity-artifact.js";
import { CapacityAdmissionError, CapacityContractError, admitCapacityContract, parseCapacityContract, type CapacityPhase } from "./capacity-contract.js";
import { MAX_PASS_AGE_MS, MAX_PASS_FUTURE_SKEW_MS, buildPassArtifact, passLabel, type PassArtifact, type RecordedPass, shownTimestamp } from "./audit-pass-artifact.js";
import type { AbsorbedResult, Finding } from "./findings.js";
import { credentialSecretsFromUrl, redactConfiguredSecrets, redactSecrets, routeCredentialSecrets } from "./secret-redact.js";
import { stripTerminalControls } from "./terminal-text.js";

/** The name the M7 runner looks for in the M7 pass slot. */
export const CAPACITY_PASS = "capacity";
export const CAPACITY_UNAVAILABLE_ID = "M7CAP-00";
const CAPACITY_SCOPE_ID = "M7CAP-SCOPE-00";
const CONVERTER = "capacityEvidenceFindings (src/capacity-findings.ts)";
const INTAKE_PRODUCER = "capacity-evidence";

/** The raw files `writeCapacityArtifacts` names in `evidence.json`. A fixed list, so a name read from the document never becomes a path. */
const RAW_ARTIFACTS = ["samples.json", "resources.json", "pool.json", "queries.json", "plans.json"] as const;
const TOP_LEVEL_FIELDS = [
  "schema", "generatedAt", "contract", "admission", "scheduler", "conservation", "phaseWindows", "routes", "runner",
  "targetResources", "pool", "queries", "plans", "verdicts", "counts", "notAssessed", "artifacts",
] as const;
const VERDICTS: readonly CapacityVerdict[] = ["within-budget", "over-budget", "not-assessed"];
/** Far above any real artifact (a 10,000-request run is a few MiB); a larger file is refused before it is parsed. */
const MAX_ARTIFACT_BYTES = 256 * 1024 * 1024;

/** The evidence was read and refused. `message` is one client-legible sentence saying why. */
export class CapacityEvidenceRejected extends Error {
  override readonly name = "CapacityEvidenceRejected";
}

/** What this reader takes from `evidence.json`. The rest of the document is checked for presence and left as written. */
interface CapacityEvidenceDocument {
  readonly schema: typeof CAPACITY_EVIDENCE_SCHEMA;
  readonly generatedAt: string;
  readonly target: { readonly origin: string; readonly environment: string };
  readonly contractVersion: number;
  readonly attempted: number;
  readonly stopReason: string;
  readonly verdicts: readonly CapacityVerdictRow[];
  readonly counts: { readonly withinBudget: number; readonly overBudget: number; readonly notAssessed: number };
  readonly notAssessed: readonly CapacityNotAssessedRecord[];
  readonly artifacts: readonly { readonly name: string; readonly bytes: number; readonly sha256: string }[];
}

type JsonRecord = Record<string, unknown>;

function reject(detail: string): never {
  throw new CapacityEvidenceRejected(detail);
}

const isRecord = (value: unknown): value is JsonRecord => value !== null && typeof value === "object" && !Array.isArray(value);

function exactRecord(value: unknown, at: string, fields: readonly string[], optional: readonly string[] = []): JsonRecord {
  if (!isRecord(value)) return reject(`${at} is not an object`);
  const unknown = Object.keys(value).filter((key) => !fields.includes(key) && !optional.includes(key));
  if (unknown.length > 0) return reject(`${at} carries field(s) this reader does not know: ${unknown.join(", ")}`);
  const missing = fields.filter((field) => !(field in value));
  if (missing.length > 0) return reject(`${at} is missing field(s): ${missing.join(", ")}`);
  return value;
}

function text(value: unknown, at: string): string {
  return typeof value === "string" && value.trim() !== "" ? value : reject(`${at} is not a non-empty string`);
}

function count(value: unknown, at: string): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : reject(`${at} is not a count`);
}

const finiteOrNull = (value: unknown, at: string): number | null =>
  value === null ? null : typeof value === "number" && Number.isFinite(value) ? value : reject(`${at} is neither null nor a finite number`);

function parseVerdictRow(value: unknown, index: number): CapacityVerdictRow {
  const at = `verdicts[${index}]`;
  const row = exactRecord(value, at, ["subject", "metric", "observed", "budget", "budgetSource", "verdict", "reason"]);
  const verdict = VERDICTS.find((candidate) => candidate === row.verdict) ?? reject(`${at}.verdict is not one of ${VERDICTS.join(", ")}`);
  const observed = finiteOrNull(row.observed, `${at}.observed`);
  const budget = finiteOrNull(row.budget, `${at}.budget`);
  const budgetSource = row.budgetSource === null ? null : text(row.budgetSource, `${at}.budgetSource`);
  const reason = row.reason === null ? null : text(row.reason, `${at}.reason`);
  // A verdict against a budget needs both numbers and where the contract states the budget; a row
  // without a verdict needs its reason. Anything else is a row this reader would have to guess at.
  if (verdict !== "not-assessed" && (observed === null || budget === null || budgetSource === null)) {
    return reject(`${at} is ${verdict} without an observed value, a budget and the place the contract states it`);
  }
  if (verdict === "not-assessed" && reason === null) return reject(`${at} is not assessed and gives no reason`);
  if (verdict === "within-budget" && reason !== null) return reject(`${at} is within budget and carries a limit on its evidence`);
  return { subject: text(row.subject, `${at}.subject`), metric: text(row.metric, `${at}.metric`), observed, budget, budgetSource, verdict, reason };
}

function parseNotAssessedRecord(value: unknown, index: number): CapacityNotAssessedRecord {
  const at = `notAssessed[${index}]`;
  const record = exactRecord(value, at, ["subject", "status", "reason", "provenance", "falsifier"], ["cause"]);
  if (record.status !== "not-assessed") return reject(`${at}.status is not "not-assessed"`);
  if (record.cause !== undefined && record.cause !== "contract-left-out" && record.cause !== "not-observed") return reject(`${at}.cause is neither "contract-left-out" nor "not-observed"`);
  return {
    ...(record.cause === undefined ? {} : { cause: record.cause }),
    subject: text(record.subject, `${at}.subject`),
    status: "not-assessed",
    reason: text(record.reason, `${at}.reason`),
    provenance: text(record.provenance, `${at}.provenance`),
    falsifier: text(record.falsifier, `${at}.falsifier`),
  };
}

/** Accepts exactly the document `writeCapacityArtifacts` writes at the current schema version, and refuses everything else with the reason. */
export function parseCapacityEvidence(value: unknown): CapacityEvidenceDocument {
  if (!isRecord(value)) return reject("evidence.json is not a JSON object");
  // The version is read before anything else: a document of another version is not held to this version's shape.
  if (!("schema" in value)) return reject(`evidence.json states no schema version; this reader accepts ${CAPACITY_EVIDENCE_SCHEMA}`);
  if (value.schema !== CAPACITY_EVIDENCE_SCHEMA) {
    return reject(`evidence.json is schema version ${JSON.stringify(value.schema)}; this reader accepts ${CAPACITY_EVIDENCE_SCHEMA} only`);
  }
  const root = exactRecord(value, "evidence.json", TOP_LEVEL_FIELDS);
  const generatedAt = text(root.generatedAt, "generatedAt");
  if (Number.isNaN(Date.parse(generatedAt))) return reject("generatedAt is not a timestamp");

  if (!isRecord(root.contract) || !isRecord(root.contract.target)) return reject("contract.target is not an object");
  if (!isRecord(root.scheduler)) return reject("scheduler is not an object");
  for (const field of ["admission", "conservation"] as const) if (!isRecord(root[field])) return reject(`${field} is not an object`);
  for (const field of ["phaseWindows", "routes", "runner"] as const) if (!Array.isArray(root[field])) return reject(`${field} is not an array`);
  // Each of these is the collector's rows, or the record of why it has none.
  for (const field of ["targetResources", "pool", "queries", "plans"] as const) {
    if (!Array.isArray(root[field]) && !isRecord(root[field])) return reject(`${field} is neither rows nor a not-assessed record`);
  }

  if (!Array.isArray(root.verdicts)) return reject("verdicts is not an array");
  const verdicts = root.verdicts.map(parseVerdictRow);
  // Zero rows is not a clean run: the producer writes at least the rows of one route.
  if (verdicts.length === 0) return reject("the verdict table is empty, so nothing was examined");
  const counts = exactRecord(root.counts, "counts", ["withinBudget", "overBudget", "notAssessed"]);
  const recount = (verdict: CapacityVerdict): number => verdicts.filter((row) => row.verdict === verdict).length;
  for (const [field, verdict] of [["withinBudget", "within-budget"], ["overBudget", "over-budget"], ["notAssessed", "not-assessed"]] as const) {
    if (count(counts[field], `counts.${field}`) !== recount(verdict)) {
      return reject(`counts.${field} is ${String(counts[field])} and the verdict table holds ${recount(verdict)} ${verdict} row(s)`);
    }
  }

  if (!Array.isArray(root.notAssessed)) return reject("notAssessed is not an array");
  if (!Array.isArray(root.artifacts)) return reject("artifacts is not an array");
  const artifacts = root.artifacts.map((entry, index) => {
    const artifact = exactRecord(entry, `artifacts[${index}]`, ["name", "bytes", "sha256"]);
    const sha256 = text(artifact.sha256, `artifacts[${index}].sha256`);
    if (!/^[0-9a-f]{64}$/.test(sha256)) return reject(`artifacts[${index}].sha256 is not a SHA-256 digest`);
    return { name: text(artifact.name, `artifacts[${index}].name`), bytes: count(artifact.bytes, `artifacts[${index}].bytes`), sha256 };
  });
  const names = artifacts.map((artifact) => artifact.name).sort();
  if (JSON.stringify(names) !== JSON.stringify([...RAW_ARTIFACTS].sort())) {
    return reject(`artifacts names ${names.join(", ") || "nothing"}; the raw files of this schema version are ${RAW_ARTIFACTS.join(", ")}`);
  }

  return {
    schema: CAPACITY_EVIDENCE_SCHEMA,
    // GitLab#3551: every text built from this document carries the parsed time, never the stored string.
    generatedAt: shownTimestamp(generatedAt),
    target: { origin: text(root.contract.target.origin, "contract.target.origin"), environment: text(root.contract.target.environment, "contract.target.environment") },
    contractVersion: count(root.contract.version, "contract.version"),
    attempted: count(root.scheduler.attempted, "scheduler.attempted"),
    stopReason: text(root.scheduler.stopReason, "scheduler.stopReason"),
    verdicts,
    counts: { withinBudget: recount("within-budget"), overBudget: recount("over-budget"), notAssessed: recount("not-assessed") },
    notAssessed: root.notAssessed.map(parseNotAssessedRecord),
    artifacts,
  };
}

// Bounded before it is read: a raw file linked to a device (/dev/zero) or a FIFO is refused rather
// than read until memory runs out or a writer appears. O_NONBLOCK keeps the open of a FIFO from waiting.
function readBounded(path: string, name: string): Buffer {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    return reject(`${name} could not be read from the evidence directory (${typeof code === "string" ? code : "read failed"})`);
  }
  try {
    if (!fstatSync(fd).isFile()) return reject(`${name} is not a regular file`);
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.alloc(Math.min(1024 * 1024, MAX_ARTIFACT_BYTES + 1 - total));
      const read = readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      chunks.push(chunk.subarray(0, read));
      total += read;
      if (total > MAX_ARTIFACT_BYTES) return reject(`${name} is more than ${MAX_ARTIFACT_BYTES} bytes, the limit of this reader`);
    }
    return Buffer.concat(chunks, total);
  } catch (error) {
    if (error instanceof CapacityEvidenceRejected) throw error;
    const code = (error as { code?: unknown } | null)?.code;
    return reject(`${name} could not be read from the evidence directory (${typeof code === "string" ? code : "read failed"})`);
  } finally {
    closeSync(fd);
  }
}

/**
 * Reads the directory `capacity-scan --out` wrote: `evidence.json` at the accepted version, and each
 * raw file it names, byte for byte the one whose digest it records. A raw file that was replaced or
 * cut short after the run is a different run's evidence beside this one's verdicts, so it is refused.
 */
export function readCapacityEvidenceDirectory(dir: string): { readonly document: CapacityEvidenceDocument; readonly evidenceSha256: string; readonly secrets: readonly string[] } {
  const bytes = readBounded(join(dir, "evidence.json"), "evidence.json");
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8")) as unknown;
  } catch {
    return reject("evidence.json is not valid JSON, as a file cut short by a run that did not finish is not");
  }
  let document: CapacityEvidenceDocument;
  try {
    document = parseCapacityEvidence(parsed);
  } catch (error) {
    // A refusal can quote a value from the document; it becomes the M7CAP-00 reason a client reads.
    if (error instanceof CapacityEvidenceRejected) throw new CapacityEvidenceRejected(redactSecrets(error.message, urlSecrets(parsed)));
    throw error;
  }
  for (const artifact of document.artifacts) {
    const raw = readBounded(join(dir, artifact.name), artifact.name);
    if (raw.length !== artifact.bytes || createHash("sha256").update(raw).digest("hex") !== artifact.sha256) {
      return reject(`${artifact.name} is not the file evidence.json records (its size or SHA-256 digest differs), so the verdicts are not bound to the raw evidence beside them`);
    }
  }
  // GitLab#3551 (333-S1-1): the values to hide are read from the file as written. The document drops or rewrites text
  // (the time, a route's own fields), and a credential written there can stand bare in a text that is delivered.
  return { document, evidenceSha256: createHash("sha256").update(bytes).digest("hex"), secrets: urlSecrets(parsed) };
}

interface MetricText {
  readonly label: string;
  readonly unit: string;
  readonly impact: string;
  readonly fix: string;
}

const ROUTE_FIX = "Profile this route at the contracted load. Where this run assessed them, the query-count and query-plan rows show whether the time is spent in the database; samples.json holds every attempt.";
const latency = (percentile: string): MetricText => ({
  label: `${percentile} response time`,
  unit: " ms",
  impact: "Requests to this route took longer than the engagement contract allows at the contracted load.",
  fix: ROUTE_FIX,
});

// Wording per metric the current schema version writes. A metric not listed here is still delivered,
// under its own name and with the general wording below, so a metric added to the table reaches the
// report before anyone writes prose for it.
const METRIC_TEXT: Readonly<Record<string, MetricText>> = {
  "latency.p50Ms": latency("p50"),
  "latency.p95Ms": latency("p95"),
  "latency.p99Ms": latency("p99"),
  throughputPerSecond: { label: "throughput", unit: " requests/s", impact: "The route completed fewer requests per second than the engagement contract requires at the contracted concurrency.", fix: ROUTE_FIX },
  errorRate: { label: "error rate", unit: "", impact: "A larger share of requests failed under the contracted load than the engagement contract allows.", fix: "Read the failing attempts in samples.json (status or error per attempt) and correct their cause before load is raised." },
  timeouts: { label: "timed-out requests", unit: "", impact: "More requests ran past the contract's request timeout than the engagement contract allows.", fix: ROUTE_FIX },
  aborted: { label: "aborted requests", unit: "", impact: "More requests were aborted by the run's safety limits than the engagement contract allows.", fix: "Read the scheduler's stop reason and threshold in evidence.json: an abort means a safety limit of the contract was reached before the run finished." },
  "targetResources.maxRssBytes": { label: "peak resident memory", unit: " bytes", impact: "The application's memory under the contracted load went above the ceiling the engagement contract states.", fix: "Compare the memory readings across the run in resources.json: growth that does not level off points at retained objects, a level plateau at sizing." },
  "targetResources.cpuUtilization": { label: "peak CPU use", unit: " cores", impact: "The application's CPU use under the contracted load went above the ceiling the engagement contract states.", fix: "Profile the application under the contracted load; resources.json holds the readings the peak was taken from." },
  "pool.saturation": { label: "peak connection-pool saturation", unit: "", impact: "The connection pool was fuller under the contracted load than the engagement contract allows, which leaves less room before requests queue for a connection.", fix: "Shorten the time each request holds a connection (the query-count and query-plan rows of this run, where assessed), or size the pool for the contracted load." },
  "pool.waiting": { label: "peak requests waiting for a connection", unit: "", impact: "Requests queued for a database connection under the contracted load, beyond what the engagement contract allows.", fix: "Shorten the time each request holds a connection (the query-count and query-plan rows of this run, where assessed), or size the pool for the contracted load." },
  "queries.maxPerRequest": { label: "database queries per request", unit: "", impact: "One request to this approved path issued more database queries than the engagement contract allows. A count that grows with the rows returned is the N+1 pattern.", fix: "Batch or join the per-row queries on this path; queries.json holds the queries attributed to each request." },
  "plan.totalCost": { label: "planner total cost", unit: "", impact: "PostgreSQL's planned cost for this allowlisted query is above the ceiling the engagement contract states.", fix: "Read the plan shape in plans.json for a sequential scan or a sort an index would remove." },
  "plan.executionMs": { label: "executed plan time", unit: " ms", impact: "This allowlisted query, executed under EXPLAIN ANALYZE, took longer than the engagement contract allows.", fix: "Read the plan shape in plans.json for a sequential scan or a sort an index would remove." },
};

const metricText = (metric: string): MetricText => (Object.hasOwn(METRIC_TEXT, metric) ? METRIC_TEXT[metric] : undefined) ?? {
  label: metric,
  unit: "",
  impact: "This measurement is outside the budget the engagement contract states for it.",
  fix: "Read the raw evidence for this metric in the capacity evidence directory.",
};

/** Display only: the stored value is unchanged in evidence.json. */
const shown = (value: number): string => (Number.isInteger(value) ? String(value) : String(Number(value.toPrecision(6))));
const clean = (value: string): string => stripTerminalControls(value).replace(/\s+/g, " ").trim();
const padded = (index: number): string => String(index + 1).padStart(2, "0");

// 294-S1-1: a route is in every verdict subject, and it can carry a credential (`/orders?access_token=...`). Each
// credential a URL or route in the input carries is collected by value, the way lighthouse-scan collects a route's
// (GitLab #1470/#1571, #2127), and redactSecrets removes those values and its own credential patterns from every text
// this file puts in a finding. GitLab #2127: the path and query after any authority are read by routeCredentialSecrets,
// which hides a token in the path (`/reset/<token>`, `/u:<password>@x/`) and keeps an ordinary query (`?page=2`)
// readable. An absolute URL whose authority can hold a credential (an @, or a colon that is not a port) is also read
// whole by credentialSecretsFromUrl, which follows a password past the authority.
/** The word without its trailing run of punctuation from that run's first closing bracket on; read from the end, so linear. */
function withoutClosingTail(word: string): string {
  let cut = word.length;
  for (let at = word.length - 1; at >= 0 && ")]}>.,;:!?'\"".includes(word[at]!); at--) if (")]}>".includes(word[at]!)) cut = at;
  return word.slice(0, cut);
}

// 337-R1-1: redactSecrets hides a value wherever it stands, so a short bare word ("(ticket #2)" is read as a fragment) would
// cut that digit out of every measurement. 337-S1-1: it is still hidden in the address that carried it, so a short value
// with no pair, path or userinfo mark is matched after each mark that can precede it there. 8 is secret-redact.ts's
// MIN_BARE_SECRET.
const matchable = (secret: string): string[] => (secret.length >= 8 || /[=/@]/.test(secret) ? [secret] : ["?", "&", "#", "="].map((mark) => `${mark}${secret}`));

function urlSecrets(value: unknown): string[] {
  const found = new Set<string>();
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const next = pending.pop();
    if (typeof next === "string") {
      // GitLab#3616: a closing bracket set against an address is read both ways, as part of its last value and not.
      for (const token of next.split(/\s+/).flatMap((word) => [...new Set([word, withoutClosingTail(word)])])) {
        const authority = /^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#]*)|^[^/?#]*/i.exec(token)!;
        if (authority[0].length === token.length && !token.includes("@")) continue;
        if (/@|:(?!\d+$)/.test(authority[1] ?? "")) for (const secret of credentialSecretsFromUrl(token)) found.add(secret);
        for (const secret of routeCredentialSecrets(token.slice(authority[0].length))) found.add(secret);
      }
    } else if (Array.isArray(next)) {
      for (const entry of next) pending.push(entry);
    } else if (isRecord(next)) {
      for (const entry of Object.values(next)) pending.push(entry);
    }
  }
  return [...found].flatMap(matchable);
}

// GitLab#2192: the credential-word rule reads across the join of two texts, so on a composed text a route ending in a
// credential word (`/resetPassword`) hid Harvey's own next word: `GET /resetPassword [REDACTED]: ...`. A text for a
// finding is therefore composed as pieces that say who wrote them, and what a rule hides is applied to the document's
// pieces only. Every piece is the document's unless it is marked as Harvey's, so a value nobody classified is redacted.
interface Piece {
  readonly text: string;
  readonly harvey: boolean;
}
type Text = readonly Piece[];

const harvey = (text: string): Text => [{ text, harvey: true }];
const fromDocument = (text: string): Text => [{ text, harvey: false }];
/** The literal parts of the template are Harvey's wording; an interpolated string or number is the document's. */
const compose = (wording: TemplateStringsArray, ...values: readonly (string | number | Text)[]): Text =>
  wording.flatMap((part, index) => {
    const value = values[index];
    return [...harvey(part), ...(value === undefined ? [] : typeof value === "object" ? value : fromDocument(String(value)))];
  });
const joinTexts = (texts: readonly Text[], separator: string): Text => texts.flatMap((text, index) => (index === 0 ? text : [...harvey(separator), ...text]));

// Fixed wordings Harvey's own code writes into strings this file is handed: the phase that ends a verdict's subject
// (capacity-artifact.ts) or the refusal of a duplicated budget (capacity-contract.ts), the bracket that ends the subject of
// a hot query whose plan was not executed (capacity-artifact.ts), and the tag that opens a provenance.
const PHASES: Readonly<Record<CapacityPhase, true>> = { warmup: true, measure: true };
const endingInOneOf = (text: string, endings: readonly string[]): Text => {
  const ending = endings.find((candidate) => text.endsWith(candidate)) ?? "";
  return [...fromDocument(text.slice(0, text.length - ending.length)), ...harvey(ending)];
};
const SUBJECT_ENDINGS = [...Object.keys(PHASES), "EXPLAIN ANALYZE"].map((ending) => ` (${ending})`);
const subjectText = (subject: string): Text => endingInOneOf(clean(subject), SUBJECT_ENDINGS);
const provenanceText = (provenance: string): Text => {
  const text = sentence(clean(provenance));
  const tag = /^(?:MEASURED|TRIED|ASSUMED): /.exec(text)?.[0] ?? "";
  return [...harvey(tag), ...fromDocument(text.slice(tag.length))];
};

/**
 * Marks the characters of `text` that `redacted` shows wherever its shown runs can lie: a run that fits in more than one
 * place counts as shown only where every placement agrees. Undefined when `redacted` is not `text` with stretches replaced.
 * redactSecrets writes the `#` of an http URL as `?`, so the two are read alike.
 */
function shownCharacters(text: string, redacted: string): Uint8Array | undefined {
  const shown = new Uint8Array(text.length);
  if (redacted === text) return shown.fill(1);
  const whole = text.replaceAll("#", "?");
  const runs = redacted.replaceAll("#", "?").split("[REDACTED]");
  const last = runs.length - 1;
  if (last === 0 || !whole.startsWith(runs[0]!) || !whole.endsWith(runs[last]!)) return undefined;
  const earliest = [0];
  let from = runs[0]!.length;
  for (const run of runs.slice(1, last)) {
    const at = findRun(whole, run, from, 1);
    if (at < 0) return undefined;
    earliest.push(at);
    from = at + run.length;
  }
  let to = whole.length - runs[last]!.length;
  if (to < from) return undefined;
  shown.fill(1, to);
  shown.fill(1, 0, runs[0]!.length);
  for (let index = last - 1; index > 0; index--) {
    const run = runs[index]!;
    const at = findRun(whole, run, to, -1);
    shown.fill(1, at, earliest[index]! + run.length);
    to = at;
  }
  return shown;
}

/**
 * Where `run` starts, reading `text` from the boundary `from` forward (1) or back (-1) to its first occurrence, or -1.
 * Knuth-Morris-Pratt, so each placement above reads the text once: indexOf and lastIndexOf compare a long repetitive run
 * again from each start, which is quadratic when a hidden stretch repeats it (review 335-S1-1).
 */
function findRun(text: string, run: string, from: number, step: 1 | -1): number {
  if (run.length === 0) return from;
  const first = step === 1 ? 0 : run.length - 1;
  const border = new Int32Array(run.length);
  for (let index = 1, matched = 0; index < run.length; index++) {
    const unit = run.charCodeAt(first + step * index);
    while (matched > 0 && unit !== run.charCodeAt(first + step * matched)) matched = border[matched - 1]!;
    if (unit === run.charCodeAt(first + step * matched)) matched++;
    border[index] = matched;
  }
  for (let at = step === 1 ? from : from - 1, matched = 0; at >= 0 && at < text.length; at += step) {
    const unit = text.charCodeAt(at);
    while (matched > 0 && unit !== run.charCodeAt(first + step * matched)) matched = border[matched - 1]!;
    if (unit === run.charCodeAt(first + step * matched)) matched++;
    if (matched === run.length) return step === 1 ? at + 1 - run.length : at;
  }
  return -1;
}

/** The shortest value redactSecrets hides wherever it recurs in a text. */
const MIN_REPEATED_VALUE = 8;

/**
 * `text` as a finding prints it. A character from the document prints only when redactSecrets shows it both in the
 * composed text and in its piece read alone, so nothing it hid in the composed text is released. Harvey's wording prints,
 * except where it spells out a credential value the document carries and redactSecrets hid it.
 */
function redactText(text: Text, secrets: readonly string[]): string {
  const whole = text.map((piece) => piece.text).join("");
  const composed = redactSecrets(whole, secrets);
  const shown = shownCharacters(whole, composed);
  if (shown === undefined) return composed;

  let differs = false;
  const read = new Map<string, Uint8Array>();
  const values = new Set(secrets);
  const print = Uint8Array.from(shown);
  let at = 0;
  for (const piece of text) {
    if (piece.harvey) {
      if (shown.subarray(at, at + piece.text.length).includes(0)) differs = true;
    } else {
      let alone = read.get(piece.text);
      if (alone === undefined) read.set(piece.text, (alone = shownCharacters(piece.text, redactSecrets(piece.text, secrets)) ?? new Uint8Array(piece.text.length)));
      for (let index = 0; index < piece.text.length; index++) {
        if (shown[at + index] && !alone[index]) {
          print[at + index] = 0;
          differs = true;
        }
      }
      for (const [hidden, printed] of runsOf(piece.text, print.subarray(at, at + piece.text.length))) {
        if (printed) continue;
        for (const value of [hidden, ...hidden.split(/[\s"'`,;:=&?#]+/)]) if (value.length >= MIN_REPEATED_VALUE) values.add(value);
      }
    }
    at += piece.text.length;
  }
  if (!differs) return composed;

  const withoutValues = shownCharacters(whole, redactConfiguredSecrets(whole, [...values]));
  at = 0;
  for (const piece of text) {
    if (piece.harvey) for (let index = at; index < at + piece.text.length; index++) if (withoutValues?.[index]) print[index] = 1;
    at += piece.text.length;
  }
  return runsOf(whole, print).map(([run, printed]) => (printed ? run : "[REDACTED]")).join("");
}

/** `text` cut where `marks` changes, each run with its mark. */
function runsOf(text: string, marks: Uint8Array): [run: string, mark: number][] {
  const runs: [string, number][] = [];
  for (let from = 0, to = 0; from < text.length; from = to) {
    while (to < text.length && marks[to] === marks[from]) to++;
    runs.push([text.slice(from, to), marks[from]!]);
  }
  return runs;
}
const sentence = (value: string): string => (/[.!?]$/.test(value) ? value : `${value}.`);

// A metric with no wording of its own is printed under the name the document gives it.
const labelText = (metric: string): Text => (Object.hasOwn(METRIC_TEXT, metric) ? harvey : fromDocument)(metricText(metric).label);
const rowName = (row: CapacityVerdictRow): Text => compose`${subjectText(row.subject)}: ${labelText(row.metric)}`;
const measured = (row: CapacityVerdictRow): Text => {
  const unit = harvey(metricText(row.metric).unit);
  return compose`observed ${shown(row.observed!)}${unit} against the contract's ${shown(row.budget!)}${unit} (${row.budgetSource!})`;
};

/**
 * The value of an over-budget finding, by how far the measurement is past the contract's number
 * (operator ruling 2026-11-21): up to 25% over is 3, more than 25% and up to 100% over is 4, more than
 * 100% over is 5. "Over" runs the way the budget does (capacityBudgetDirection): for a ceiling it is
 * observed / budget - 1, for a floor (throughput) budget / observed - 1, so doubling a ceiling and
 * halving a floor sit on the same edge. Past a zero ceiling, or at zero throughput against a floor,
 * the ratio is unbounded and the value is 5. The two numbers are compared as the decimals evidence.json
 * writes, in integers, so an edge stated exactly in the contract lands in the lower band: in binary
 * floating point 0.36 * 1.25 is 0.44999999999999996, which put 0.45 against 0.36 in band 4 (294-R1-3).
 */
export function overBudgetValue(metric: string, observed: number, budget: number): 3 | 4 | 5 {
  const o = exactDecimal(observed);
  const b = exactDecimal(budget);
  // observed / budget against num / den, both sides scaled to integers by the other's decimal places.
  const within = (num: bigint, den: bigint): boolean => {
    const left = o.digits * 10n ** b.scale;
    const right = b.digits * 10n ** o.scale;
    return capacityBudgetDirection(metric) === "at-most" ? left * den <= right * num : left * num >= right * den;
  };
  return within(5n, 4n) ? 3 : within(2n, 1n) ? 4 : 5;
}

/** A finite number as `digits / 10^scale`, from its shortest round-trip decimal (the literal JSON wrote, to 15 significant digits). */
function exactDecimal(value: number): { readonly digits: bigint; readonly scale: bigint } {
  const [mantissa = "0", exponent = "0"] = String(value).split("e");
  const [whole = "0", fraction = ""] = mantissa.split(".");
  const scale = fraction.length - Number(exponent);
  const digits = BigInt(`${whole}${fraction}`);
  return scale >= 0 ? { digits, scale: BigInt(scale) } : { digits: digits * 10n ** BigInt(-scale), scale: 0n };
}

type Member =
  | { readonly kind: "row"; readonly row: CapacityVerdictRow }
  | { readonly kind: "record"; readonly record: CapacityNotAssessedRecord };

const memberReason = (member: Member): string => (member.kind === "row" ? member.row.reason! : member.record.reason);
const absorbedMember = (member: Member, id: string, print: (text: Text) => string): AbsorbedResult => member.kind === "row"
  ? { ruleId: print(fromDocument(member.row.metric)), location: print(subjectText(member.row.subject)), disposition: "deduped", reason: print(harvey(`Not assessed, for the reason ${id} states; counted and listed there.`)), by: CONVERTER }
  : { ruleId: "not-assessed-record", location: print(subjectText(member.record.subject)), disposition: "deduped", reason: print(harvey(`The collector's record of why it observed nothing; its provenance and what would change it are in ${id}.`)), by: CONVERTER };

/** How many of each thing the document held and where each went. Printed by the CLI and summarized on the M7 row. */
interface CapacityConversionCounts {
  readonly received: number;
  readonly verdictRows: number;
  readonly notAssessedRecords: number;
  readonly overBudget: number;
  readonly withinBudget: number;
  readonly notAssessedRows: number;
  readonly disclosures: number;
}

/**
 * Every verdict row and not-assessed record of an accepted document, each in exactly one place:
 *   an over-budget row is a finding of its own (M7CAP-nn);
 *   not-assessed rows and records that give the same reason share one disclosure (M7CAP-NA-nn),
 *     which lists each of them with what was observed, the provenance and what would change it;
 *   a within-budget row is listed on the scope row (M7CAP-SCOPE-00) and declared there with the
 *     `within-budget` disposition, which the report's raw occurrence accounting names as such.
 */
export function capacityEvidenceFindings(document: CapacityEvidenceDocument, evidenceSha256: string, sourceSecrets: readonly string[]): { readonly findings: Finding[]; readonly counts: CapacityConversionCounts } {
  const received = document.verdicts.length + document.notAssessed.length;
  const intake = (fromResult: boolean): Finding["intake"] => ({ producer: INTAKE_PRODUCER, batch: evidenceSha256, received, fromResult });
  const secrets = [...new Set([...sourceSecrets, ...urlSecrets(document)])];
  const print = (text: Text): string => redactText(text, secrets);
  const origin = clean(document.target.origin);
  const source = compose`Capacity evidence ${evidenceSha256.slice(0, 12)}, measured ${document.generatedAt} against ${origin}.`;
  const base = { status: "Open", category: "Performance", location: print(fromDocument(origin)) } as const;

  const over = document.verdicts.filter((row) => row.verdict === "over-budget");
  const within = document.verdicts.filter((row) => row.verdict === "within-budget");
  const unassessed = document.verdicts.filter((row) => row.verdict === "not-assessed");

  const overFindings = over.map((row, index): Finding => {
    const { impact, fix } = metricText(row.metric);
    return {
      ...base,
      id: `M7CAP-${padded(index)}`,
      title: print(compose`${rowName(row)} over the contract's budget`),
      severity: "Perf",
      confidence: "Confirmed",
      taxonomy: "M7 — Capacity budget exceeded",
      location: print(compose`${subjectText(row.subject)} at ${origin}`),
      evidence: print(compose`Over the budget the engagement contract states: ${measured(row)}.${row.reason === null ? "" : compose` ${sentence(clean(row.reason))}`} ${source}`),
      impact: print(harvey(impact)),
      fix: print(harvey(fix)),
      // Value scales with the overage (overBudgetValue). The measurement shows where the budget is
      // exceeded and not the cause, so ease and safety sit at the midpoint, by rule.
      value: overBudgetValue(row.metric, row.observed!, row.budget!),
      ease: 3,
      safety: 3,
      intake: intake(true),
    };
  });

  const groups = new Map<string, Member[]>();
  const members: Member[] = [...unassessed.map((row): Member => ({ kind: "row", row })), ...document.notAssessed.map((record): Member => ({ kind: "record", record }))];
  for (const member of members) groups.set(memberReason(member), [...(groups.get(memberReason(member)) ?? []), member]);
  const disclosures = [...groups].map(([reason, group], index): Finding => {
    const id = `M7CAP-NA-${padded(index)}`;
    const rows = group.flatMap((member) => (member.kind === "row" ? [member.row] : []));
    const records = group.flatMap((member) => (member.kind === "record" ? [member.record] : []));
    const listed = rows.map((row) => {
      const unit = harvey(metricText(row.metric).unit);
      const seen = row.observed === null ? harvey("nothing observed") : compose`observed ${shown(row.observed)}${unit}`;
      const stated = row.budget === null ? harvey("no budget stated") : compose`budget ${shown(row.budget)}${unit}`;
      return compose`${rowName(row)} (${seen}; ${stated})`;
    });
    const provenance = records.map((record) => compose`${subjectText(record.subject)}: ${provenanceText(record.provenance)} What would change this: ${sentence(clean(record.falsifier))}`);
    // Each member is classed by what it measured (GitLab #3037): a row with no stated budget and a record the collector wrote
    // for a contract term left null are scope the contract left out; a row that has a budget and no verdict, and a record of
    // an observer, trace or plan that did not deliver, are measurements that did not happen. One such member makes the
    // group core. A record written before the cause was recorded gives the group no declared class.
    const classes = [...rows.map((row) => (row.budget === null ? "optional-scope" : "core-not-run")), ...records.map((record) => (record.cause === "contract-left-out" ? "optional-scope" : record.cause === "not-observed" ? "core-not-run" : undefined))];
    const groupClass: Finding["coverageClass"] = classes.includes("core-not-run") ? "core-not-run" : classes.every((c) => c === "optional-scope") ? "optional-scope" : undefined;
    return {
      ...base,
      id,
      ...(groupClass ? { coverageClass: groupClass } : {}),
      title: print(rows.length > 0 ? compose`${rows.length} capacity measurement(s) carry no verdict` : compose`Capacity collector observed nothing: ${subjectText(records[0]!.subject)}`),
      severity: "Info",
      confidence: "N/A",
      taxonomy: "M7 — Capacity not assessed",
      evidence: print(joinTexts([
        compose`Not assessed, which is not a result within budget: ${sentence(clean(reason))}`,
        ...(listed.length > 0 ? [compose`Measurements (${listed.length}): ${joinTexts(listed, "; ")}.`] : []),
        ...provenance,
        source,
      ], " ")),
      impact: print(harvey("These capacity measurements were not compared with a budget on this engagement. An observed value listed above is a measurement without a verdict.")),
      fix: print(records.length > 0
        ? joinTexts(records.map((record) => fromDocument(sentence(clean(record.falsifier)))), " ")
        : harvey("State a budget for these metrics in the engagement contract, or make the evidence they need available, then run capacity-scan again.")),
      value: 2,
      ease: 3,
      safety: 5,
      intake: intake(true),
      ...(group.length > 1 ? { absorbed: group.slice(1).map((member) => absorbedMember(member, id, print)) } : {}),
    };
  });

  const scope: Finding = {
    ...base,
    id: CAPACITY_SCOPE_ID,
    // States what the run covered; nothing was left out by it.
    coverageClass: "method-limit",
    title: print(compose`Capacity run: ${document.verdicts.length} measurement(s) compared with the engagement contract`),
    severity: "Info",
    confidence: "N/A",
    taxonomy: "M7 — Capacity evidence scope",
    evidence: print(joinTexts([
      compose`This row records what the capacity run covered; it is not a finding. ${document.attempted} request(s) were sent under a version ${document.contractVersion} engagement contract (${clean(document.target.environment)} environment; the run ended on ${clean(document.stopReason)}).`,
      harvey("A measurement is compared only with a number the contract states; there is no built-in threshold."),
      compose`Over budget: ${over.length}${overFindings.length > 0 ? compose` (${overFindings.map((finding) => finding.id).join(", ")})` : ""}.`,
      compose`Within budget: ${within.length}${within.length > 0 ? compose` — ${joinTexts(within.map((row) => compose`${rowName(row)}, ${measured(row)}`), "; ")}` : ""}.`,
      // GitLab#3165: those measurements are reported, with their own class, by the rows named here; this row only counts them.
      compose`Without a verdict, each reported in its own row: ${unassessed.length} measurement(s) and ${document.notAssessed.length} collector record(s)${disclosures.length > 0 ? compose` (${disclosures.map((finding) => finding.id).join(", ")})` : ""}.`,
      source,
    ], " ")),
    impact: print(harvey("Sets the reach of the capacity verdicts in this report: they hold for the routes, the load and the budgets of this one contract, measured once.")),
    fix: print(harvey("No action for this row. To widen what is judged, state more budgets or evidence terms in the engagement contract and run capacity-scan again.")),
    value: 1,
    ease: 3,
    safety: 5,
    intake: intake(false),
    ...(within.length > 0
      ? { absorbed: within.map((row): AbsorbedResult => ({ ruleId: print(fromDocument(row.metric)), location: print(subjectText(row.subject)), disposition: "within-budget", reason: print(compose`Within the contract's budget: ${measured(row)}. Listed on ${harvey(CAPACITY_SCOPE_ID)}, not raised as a finding.`), by: CONVERTER })) }
      : {}),
  };

  const findings = [...overFindings, ...disclosures, scope];
  // The same recount the conservation ledger makes at assembly, made here so a converter that loses a row fails where it lost it.
  const carried = findings.reduce((sum, finding) => sum + (finding.intake?.fromResult ? 1 : 0) + (finding.absorbed?.length ?? 0), 0);
  if (carried !== received) throw new Error(`capacity conversion accounts for ${carried} of ${received} verdict rows and not-assessed records`);
  return {
    findings,
    counts: { received, verdictRows: document.verdicts.length, notAssessedRecords: document.notAssessed.length, overBudget: over.length, withinBudget: within.length, notAssessedRows: unassessed.length, disclosures: disclosures.length },
  };
}

/**
 * The disclosure for a capacity tier that was asked for and produced no accepted evidence: a gap with
 * its reason, never a clean result. `secrets` are the credentials of the input the reason quotes.
 */
export function capacityUnavailableFinding(reason: string, provenance: string, falsifier: string, secrets: readonly string[] = []): Finding {
  const print = (text: Text): string => redactText(text, secrets);
  return {
    id: CAPACITY_UNAVAILABLE_ID,
    // The tier was asked for and produced no accepted evidence: a step that did not run (GitLab #3037).
    coverageClass: "core-not-run",
    status: "Open",
    category: "Performance",
    title: print(harvey("Capacity budgets not measured")),
    severity: "Info",
    confidence: "N/A",
    taxonomy: "M7 — Capacity not measured",
    location: print(harvey("capacity tier")),
    evidence: print(compose`The capacity tier was requested and produced no accepted evidence: ${endingInOneOf(sentence(clean(reason)), Object.keys(PHASES).map((phase) => ` ${phase}.`))} ${provenanceText(provenance)} What would change this: ${sentence(clean(falsifier))}`),
    impact: print(harvey("No response time, throughput, connection-pool, query-count or query-plan figure was compared with a budget on this engagement. That is a gap in what was measured, not a result within budget. The other M7 tiers are reported on their own.")),
    fix: print(fromDocument(sentence(clean(falsifier)))),
    value: 2,
    ease: 3,
    safety: 5,
  };
}

interface CapacityPass {
  readonly artifact: PassArtifact;
  /** False when the pass holds only the M7CAP-00 disclosure. */
  readonly measured: boolean;
  readonly counts: CapacityConversionCounts | null;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Evidence measured longer ago than a recorded pass may be old, or later than the recording, is refused rather than recorded. */
function refuseOutOfWindow(measuredAt: string, now: Date): void {
  const age = now.getTime() - Date.parse(measuredAt);
  if (age > MAX_PASS_AGE_MS) {
    reject(`evidence.json was measured ${measuredAt}, ${Math.floor(age / DAY_MS)} days before it was recorded, past the ${MAX_PASS_AGE_MS / DAY_MS}-day freshness window a recorded pass is held to`);
  }
  if (-age > MAX_PASS_FUTURE_SKEW_MS) {
    reject(`evidence.json is dated ${measuredAt}, later than the time it was recorded (${now.toISOString()}) by more than the ${MAX_PASS_FUTURE_SKEW_MS / 60_000}-minute clock tolerance`);
  }
}

/**
 * The M7 `capacity` pass for an evidence directory. The pass is dated when it is recorded, as every
 * other pass writer dates its pass (294-R1-1): writePassArtifact makes the newest pass the top of the
 * M7 slot and findFreshPass judges the slot by that pass, so a pass dated by an older measurement
 * made a fresh Lighthouse pass beside it read as stale and dropped it from the report. The
 * measurement time is kept in the summary the M7 row prints and in every finding's evidence, and
 * evidence already past the freshness window is refused here, as the M7CAP-00 disclosure with the
 * reason. Refused evidence is recorded that way too.
 */
export function capacityPassFromEvidence(dir: string, target: string, now: Date): CapacityPass {
  try {
    const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(dir);
    refuseOutOfWindow(document.generatedAt, now);
    const { findings, counts } = capacityEvidenceFindings(document, evidenceSha256, secrets);
    const summary = `evidence ${evidenceSha256.slice(0, 12)} measured ${document.generatedAt}: ${counts.verdictRows} measurement(s), ${counts.overBudget} over budget, ${counts.withinBudget} within budget, ${counts.notAssessedRows} not assessed`;
    return { artifact: buildPassArtifact({ module: "M7", target, pass: CAPACITY_PASS, generatedAt: now.toISOString(), summary, findings }), measured: true, counts };
  } catch (error) {
    if (!(error instanceof CapacityEvidenceRejected)) throw error;
    const finding = capacityUnavailableFinding(
      `the capacity evidence was read and refused: ${error.message}`,
      "MEASURED: the evidence directory was read by readCapacityEvidenceDirectory, which accepts one schema version and checks every raw file against its recorded digest.",
      "Run capacity-scan --out into an empty directory with the current tree and record that directory unchanged",
    );
    return { artifact: buildPassArtifact({ module: "M7", target, pass: CAPACITY_PASS, generatedAt: now.toISOString(), summary: "no accepted evidence", findings: [finding] }), measured: false, counts: null };
  }
}

/**
 * The M7 `capacity` pass for a contract capacity-scan refuses: the tier was asked for and is not
 * authorized, and the refusal is the reason on the report. Throws for a contract that is admitted,
 * because then the tier can run and a "refused" record would be false.
 */
export function capacityPassFromRefusedContract(contract: unknown, target: string, now: Date): CapacityPass {
  let refusal: string | null = null;
  try {
    admitCapacityContract(parseCapacityContract(contract));
  } catch (error) {
    if (!(error instanceof CapacityContractError) && !(error instanceof CapacityAdmissionError)) throw error;
    refusal = error.message;
  }
  if (refusal === null) throw new Error("the contract is admitted, so the capacity tier can run: use capacity-scan --out, then record its directory with --evidence");
  const finding = capacityUnavailableFinding(
    `the engagement contract does not authorize capacity traffic, so no request was sent: ${refusal}`,
    "MEASURED: parseCapacityContract and admitCapacityContract, the checks capacity-scan runs before it sends anything, refused this contract.",
    "Correct the engagement contract until capacity-scan admits it, run capacity-scan --out, and record that directory",
    // The parser's message quotes the route it refused (`duplicates route GET /orders?access_token=...`).
    urlSecrets(contract),
  );
  return { artifact: buildPassArtifact({ module: "M7", target, pass: CAPACITY_PASS, generatedAt: now.toISOString(), summary: "contract refused, no request sent", findings: [finding] }), measured: false, counts: null };
}

const CAPACITY_TIER_NOT_RUN =
  "Capacity tier not run: it is opt-in, sends load only under an engagement contract that authorizes it, and no capacity pass is recorded for this target, so no response-time, throughput, connection-pool, query-count or query-plan budget was measured this pass [MEASURED: the M7 pass slot holds no fresh capacity pass; falsifier: run capacity-scan --out under the engagement contract, record it with tools/harvey-tsx src/cli/capacity-pass.ts, and rerun]";

/**
 * How a WHOLLY ABSENT capacity pass reads. Operator ruling 2026-12-15 (GitLab #2989): a gap. "not-established"
 * makes it a reason and keeps M7 `partial`. An absent pass is treated as contracted and never recorded, so it
 * is never a method note on a `ran` row.
 */
const ABSENT_CAPACITY_PASS_READS_AS = "not-established";

/**
 * Where the capacity tier stands, from every capacity pass the M7 slot holds (GitLab #2983). A pass that was
 * recorded but rejected (stale or future-dated) is a tier that was requested and whose evidence was not
 * collected, so it is never "not requested". "measured": every recorded capacity pass is fresh, holds the scope
 * row and none the unavailable disclosure. Anything else is a tier that did not execute.
 */
export function capacityTierState(fresh: readonly RecordedPass[], rejected: readonly RecordedPass[] = []): "measured" | "not-established" {
  if (rejected.some((pass) => pass.pass === CAPACITY_PASS)) return "not-established";
  const capacity = fresh.filter((pass) => pass.pass === CAPACITY_PASS);
  if (capacity.length === 0) return ABSENT_CAPACITY_PASS_READS_AS;
  const holds = (pass: RecordedPass, id: string): boolean => (pass.findings ?? []).some((finding) => finding.id === id);
  return capacity.every((pass) => holds(pass, CAPACITY_SCOPE_ID) && !holds(pass, CAPACITY_UNAVAILABLE_ID)) ? "measured" : "not-established";
}

/**
 * What the M7 row says about the capacity tier, from the fresh passes its slot holds. With none the
 * row states that no capacity pass is recorded: an absent tier is stated, never left out.
 *
 * "Measured" is derived from the pass, not from its name (294-R1-2): only capacityEvidenceFindings
 * writes the M7CAP-SCOPE-00 row, and only from evidence it accepted. A pass named `capacity` with
 * neither that row nor the M7CAP-00 disclosure (record-pass takes any name) gets the neutral wording
 * the row gives any other recorded pass.
 */
export function capacityTierNote(passes: readonly RecordedPass[]): string {
  const capacity = passes.filter((pass) => pass.pass === CAPACITY_PASS);
  if (capacity.length === 0) return CAPACITY_TIER_NOT_RUN;
  const holds = (pass: RecordedPass, id: string): boolean => (pass.findings ?? []).some((finding) => finding.id === id);
  return capacity.map((pass) => {
    if (holds(pass, CAPACITY_UNAVAILABLE_ID)) return `The capacity tier was requested and NOT measured — recorded ${passLabel(pass)} holds the ${CAPACITY_UNAVAILABLE_ID} disclosure with the reason, merged into this deliverable`;
    if (holds(pass, CAPACITY_SCOPE_ID)) return `Capacity budgets WERE measured against the engagement contract — recorded ${passLabel(pass)} supplied ${(pass.findings ?? []).length} finding(s) and disclosure(s), merged into this deliverable`;
    return `Recorded ${passLabel(pass)} contributed findings for its named scope; it holds no capacity evidence capacity-pass accepted (no ${CAPACITY_SCOPE_ID} scope row), so it does not establish that capacity budgets were measured`;
  }).join(". ");
}

// M8 Journey Coverage — the graded artifact and the client confirmation it is graded against
// (GitLab #1160).
//
// Discovery (#1163) freezes identities and the runner (#1159) freezes run health. This schema is the
// third artifact: every inventory suite, project and test, every run task and every blocker closes on
// exactly one graded row, and the client's confirmed journeys are a separate population laid over the
// tests. Two boundaries it keeps:
//   - Criticality is the client's to state. A discovered test is an `unconfirmed` candidate until a
//     confirmation file bound to the exact inventory bytes maps it to a journey; nothing here infers
//     `critical`, and only a confirmed journey can be `absent`.
//   - This grades the client's EXISTING tests. It is not Functional Proof (src/functional-proof/**):
//     a `passing` row says the client's test passed, never that Harvey proved the application works.
import { createHash } from "node:crypto";
import { JOURNEY_HEALTH_STATES, type JourneyHealthEvidence, type JourneyHealthState, type JourneyRunReason, type JourneyRunRepetition, type JourneyRunShuffle, type JourneyTaskId } from "./journey-run-schema.js";
import type { JourneyAdapterId, JourneyInventoryV2, JourneyLocation, JourneyProjectId, JourneySuiteId, JourneyTestId } from "./journey-schema.js";

export const JOURNEY_GRADE_STATUSES = ["absent", "present-unrun", "passing", "failing", "flaky", "weakly-asserted", "not-assessed"] as const;
export type JourneyGradeStatus = (typeof JOURNEY_GRADE_STATUSES)[number];
/** A discovered test exists by definition, so it is never `absent`; only a confirmed journey can be. */
export type JourneyTestStatus = Exclude<JourneyGradeStatus, "absent">;

export const JOURNEY_QUALITY_DIMENSIONS = ["assertions", "selectors", "fixed-waits", "retries", "state-isolation", "seed-cleanup", "personas", "error-paths", "artifacts", "ci-invocation"] as const;
export type JourneyQualityDimension = (typeof JOURNEY_QUALITY_DIMENSIONS)[number];

/** Which producer owns each dimension's signal. The grader links to the owner's output; it defines no detector of its own. */
export const JOURNEY_QUALITY_OWNERSHIP: Readonly<Record<JourneyQualityDimension, { owner: string; source: string }>> = Object.freeze({
  assertions: { owner: "M8 test-intent detectors", source: "weak-assertion findings located inside the test's own body" },
  selectors: { owner: "unowned", source: "no producer reads a journey test's selectors" },
  "fixed-waits": { owner: "unowned", source: "no producer reads a journey test's fixed waits" },
  retries: { owner: "journey runner", source: "per-test result counts and the repetition or retry mechanism" },
  "state-isolation": { owner: "journey runner", source: "the seeded shuffled-order request and the order the run observed" },
  "seed-cleanup": { owner: "unowned", source: "no producer reads a journey test's setup and teardown hooks" },
  personas: { owner: "journey discovery", source: "roles and personas read from title paths and fixture names" },
  "error-paths": { owner: "unowned", source: "no producer reads whether a journey test covers a denial or error path" },
  artifacts: { owner: "journey runner", source: "retained framework artifacts and the machine report" },
  "ci-invocation": { owner: "journey discovery", source: "CI commands bound to the suite" },
});

/**
 * Every static M8 test-intent class the detectors can emit, and what the grader does with a finding
 * of it. `in-test-body` classes say one test's assertions are weak, and are located on the test call
 * or on an assertion inside it, so a finding binds to the discovered test whose call contains its
 * line. The rest are about a file or about product source; attributing one to a single journey test
 * would be the grader's inference, so they stay findings of their own and are named, not linked.
 * journey-grade.test.ts holds this table to the detectors' exported class registries.
 */
export const JOURNEY_TEST_INTENT_CLASSES: Readonly<Record<string, { link: "in-test-body" } | { link: "none"; why: string }>> = Object.freeze({
  "M8 — Assertion-free test": { link: "in-test-body" },
  "M8 — Tautological assertion": { link: "in-test-body" },
  "M8 — Snapshot-only test": { link: "in-test-body" },
  "M8 — Call-count-only test": { link: "in-test-body" },
  "M8 — Asserts response shape, not business values": { link: "in-test-body" },
  "M8 — Tenant-isolation test mocks the DB client": { link: "in-test-body" },
  "M8 — Production-independent assertion": { link: "in-test-body" },
  "M8 — Mock of the subject under test": { link: "none", why: "located at a module-level mock call, which belongs to the file and not to one test" },
  "M8 — Happy-path-only tests on security-critical code": { link: "none", why: "located at a product source file, not at a test" },
  "M8 — Unrestored vi.spyOn": { link: "none", why: "a test-isolation defect of the file, not a weakness in one test's assertions" },
  "M8 — In-source testing coverage-crediting": { link: "none", why: "located in product source that carries in-source tests, not in a journey test" },
  "M8 — vi.hoisted misuse": { link: "none", why: "a mock-setup defect of the file, not a weakness in one test's assertions" },
});

export const WEAK_ASSERTION_TAXONOMIES: readonly string[] = Object.entries(JOURNEY_TEST_INTENT_CLASSES).filter(([, entry]) => entry.link === "in-test-body").map(([taxonomy]) => taxonomy);

export type JourneyQualityCell =
  | { status: "examined"; observation: string; refs: string[] }
  | { status: "not-assessed"; reason: string; falsifier: string };

export interface JourneyGradedTestV1 {
  id: JourneyTestId;
  suiteId: JourneySuiteId;
  projectIds: JourneyProjectId[];
  titlePath: string[];
  location: JourneyLocation;
  criticality: "client-confirmed" | "unconfirmed";
  journeyIds: string[];
  status: JourneyTestStatus;
  /** The runner's own state, kept so a crash or a deadline is never read as a product failure. */
  runHealth: JourneyHealthState;
  /** The runner's reason, verbatim; a `weakly-asserted` row carries the grader's own. */
  reason: JourneyRunReason | null;
  evidence: JourneyHealthEvidence;
  diagnostics: string[];
  quality: Record<JourneyQualityDimension, JourneyQualityCell>;
  /**
   * Present exactly when the row is one parametrised source call (GitLab #1918): `titlePath` is then
   * the title as the source writes it, the status is the worst of the generated tests the run bound
   * to the call, and each of those is listed here with its own run state.
   */
  parametrised?: { form: "each" | "computed-title"; generatedCases: { titlePath: string[]; projectName: string; runHealth: JourneyHealthState }[] };
}

export interface JourneyGradedJourneyV1 {
  id: string;
  title: string;
  criticality: "client-confirmed";
  status: JourneyGradeStatus;
  reason: JourneyRunReason | null;
  testIds: JourneyTestId[];
  /** How many mapped tests sit in each status; the journey status is the worst of them. */
  testStatuses: Record<JourneyTestStatus, number>;
}

export interface JourneyGradedGroupV1 {
  id: JourneySuiteId | JourneyProjectId;
  suiteId: JourneySuiteId;
  title: string;
  adapterId: JourneyAdapterId;
  taskId: JourneyTaskId | null;
  status: JourneyTestStatus;
  runHealth: JourneyHealthState;
  reason: JourneyRunReason | null;
  evidence: JourneyHealthEvidence;
}

export interface JourneyBlockerV1 {
  id: string;
  source: "discovery" | "authorization" | "plan" | "admission" | "execution";
  /** What the blocker covers, in the producer's own terms: a workspace, a config path, a task id. */
  subject: string;
  reasonCode: string;
  /**
   * A sentence a reader can act on. The runner's reasons are sentences and are kept as written.
   * Discovery records a code and a scope, not a sentence, so its reason is composed from them here.
   */
  reason: string;
  /** Discovery's own scope, verbatim: a workspace directory ("." is the repository root), a config path or a glob. Only on a discovery row. */
  discoveryScope?: string;
  falsifier: string;
  population: number;
  /** False only where the blocker blocked nothing: a workspace with no suite, or a run prerequisite when no suite exists to run. */
  degradesTier: boolean;
}

export interface JourneyRepetitionV1 {
  taskId: JourneyTaskId;
  adapterId: JourneyAdapterId;
  suiteIds: JourneySuiteId[];
  executed: boolean;
  repetition: JourneyRunRepetition;
  shuffle: JourneyRunShuffle;
  orderObserved: number;
}

export interface JourneyReportOnlyV1 {
  id: string;
  taskId: JourneyTaskId;
  path: string;
  titlePath: string[];
  projectName: string;
  runHealth: JourneyHealthState;
}

export type JourneyConfirmationStateV1 =
  | { state: "bound"; sha256: string; confirmedBy: string; confirmedAt: string; source: string; journeys: number }
  | { state: "absent"; reason: string; falsifier: string }
  | { state: "invalid"; problems: string[]; falsifier: string };

export type JourneyTestIntentInputV1 =
  | { state: "consumed"; sha256: string; findings: number; linked: number }
  | { state: "absent"; reason: string; falsifier: string };

interface JourneyPopulationCount { input: number; graded: number }

export interface JourneyConversionLedgerV1 {
  suites: JourneyPopulationCount;
  projects: JourneyPopulationCount;
  tests: JourneyPopulationCount;
  repetitions: JourneyPopulationCount;
  blockers: JourneyPopulationCount;
  reportOnlyTests: JourneyPopulationCount;
  ok: boolean;
  problems: string[];
}

export interface JourneyTierV1 {
  /**
   * `no-suites`: discovery examined the workspaces and found nothing to run. `complete`: every test
   * reached a verdict. `discovery-blocked`: no test was discovered and discovery met something it
   * could not read, so "nothing found" is not established.
   */
  execution: "complete" | "partial" | "not-run" | "no-suites" | "discovery-blocked";
  examinedUnits: { subject: "workspaces" | "suites" | "projects" | "tests" | "tests-with-verdict" | "confirmed-journeys"; count: number }[];
  /** Why the tier is short of complete. Empty exactly when `execution` is `complete` or `no-suites`. */
  reasons: { reasonCode: string; reason: string; falsifier: string; population: number }[];
}

export interface JourneyGradeV1 {
  schemaVersion: 1;
  kind: "harvey-journey-grade";
  state: "graded";
  /** Which bytes were graded and when that run happened, so a grade of an earlier run reads as one. */
  inputs: { inventorySha256: string; runSha256: string; run: { startedAt: string; endedAt: string }; testIntent: JourneyTestIntentInputV1 };
  confirmation: JourneyConfirmationStateV1;
  /** Fixed, so no row can be read as an independent proof of the application journey. */
  subject: { assesses: "client-existing-tests"; independentProof: false };
  tier: JourneyTierV1;
  journeys: JourneyGradedJourneyV1[];
  tests: JourneyGradedTestV1[];
  suites: JourneyGradedGroupV1[];
  projects: JourneyGradedGroupV1[];
  blockers: JourneyBlockerV1[];
  repetitions: JourneyRepetitionV1[];
  reportOnlyTests: JourneyReportOnlyV1[];
  ledger: JourneyConversionLedgerV1;
}

/** The tier did not produce a grade. Carries the #1033 reason contract so the gap reaches the report. */
export interface JourneyCoverageNotAssessedV1 {
  schemaVersion: 1;
  kind: "harvey-journey-grade";
  state: "not-assessed";
  reasonCode: string;
  reason: string;
  provenance: "MEASURED" | "TRIED" | "ASSUMED";
  falsifier: string;
}

export type JourneyCoverageV1 = JourneyGradeV1 | JourneyCoverageNotAssessedV1;

/** Client-authored. Binds to the exact inventory bytes, so a mapping made for one discovery is refused against another. */
export interface JourneyConfirmationV1 {
  schemaVersion: 1;
  kind: "harvey-journey-confirmation";
  inventorySha256: string;
  confirmedBy: string;
  confirmedAt: string;
  source: string;
  journeys: { id: string; title: string; testIds: JourneyTestId[] }[];
}

export function journeyRowDigest(parts: readonly string[]): string {
  return createHash("sha256").update(JSON.stringify(parts)).digest("hex").slice(0, 24);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[], at: string, problems: string[]): void {
  for (const key of Object.keys(value)) if (!keys.includes(key)) problems.push(`${at}: unexpected field ${key}`);
  for (const key of keys) if (!(key in value)) problems.push(`${at}: missing field ${key}`);
}

export function parseJourneyConfirmationV1(value: unknown, inventory: JourneyInventoryV2, inventorySha256: string): { ok: true; confirmation: JourneyConfirmationV1 } | { ok: false; problems: string[] } {
  const problems: string[] = [];
  if (!isObject(value)) return { ok: false, problems: ["confirmation: expected object"] };
  exactKeys(value, ["schemaVersion", "kind", "inventorySha256", "confirmedBy", "confirmedAt", "source", "journeys"], "confirmation", problems);
  if (value.schemaVersion !== 1) problems.push("confirmation.schemaVersion: expected 1");
  if (value.kind !== "harvey-journey-confirmation") problems.push("confirmation.kind: expected harvey-journey-confirmation");
  if (value.inventorySha256 !== inventorySha256) problems.push("confirmation.inventorySha256: does not match the inventory this run executed");
  for (const key of ["confirmedBy", "source"]) if (!text(value[key])) problems.push(`confirmation.${key}: expected non-empty string`);
  if (!text(value.confirmedAt) || Number.isNaN(Date.parse(value.confirmedAt))) problems.push("confirmation.confirmedAt: expected ISO timestamp");
  if (!Array.isArray(value.journeys)) problems.push("confirmation.journeys: expected array");
  else {
    const known = new Set<string>(inventory.tests.map((row) => row.id));
    const seen = new Set<string>();
    value.journeys.forEach((row, index) => {
      const at = `confirmation.journeys[${index}]`;
      if (!isObject(row)) { problems.push(`${at}: expected object`); return; }
      exactKeys(row, ["id", "title", "testIds"], at, problems);
      if (!text(row.id) || !/^[a-z0-9][a-z0-9-]*$/.test(row.id)) problems.push(`${at}.id: expected a lowercase slug`);
      else if (seen.has(row.id)) problems.push(`${at}.id: duplicate journey ${row.id}`);
      else seen.add(row.id);
      if (!text(row.title)) problems.push(`${at}.title: expected non-empty string`);
      if (!Array.isArray(row.testIds) || !row.testIds.every((id) => typeof id === "string")) { problems.push(`${at}.testIds: expected string array`); return; }
      if (new Set(row.testIds).size !== row.testIds.length) problems.push(`${at}.testIds: duplicate test id`);
      for (const id of row.testIds) if (!known.has(id)) problems.push(`${at}.testIds: ${String(id)} is not a test in the bound inventory`);
    });
  }
  return problems.length > 0 ? { ok: false, problems } : { ok: true, confirmation: value as unknown as JourneyConfirmationV1 };
}

function checkReason(value: unknown, at: string, problems: string[]): void {
  if (value === null) return;
  if (!isObject(value)) { problems.push(`${at}: expected reason object or null`); return; }
  exactKeys(value, ["reasonCode", "reason", "falsifier"], at, problems);
  for (const key of ["reasonCode", "reason", "falsifier"]) if (!text(value[key])) problems.push(`${at}.${key}: expected non-empty string`);
}

const UNVERDICTED: readonly string[] = ["present-unrun", "not-assessed", "weakly-asserted", "absent"];

function checkCell(value: unknown, at: string, problems: string[]): void {
  if (!isObject(value)) { problems.push(`${at}: expected quality cell`); return; }
  if (value.status === "examined") {
    exactKeys(value, ["status", "observation", "refs"], at, problems);
    if (!text(value.observation)) problems.push(`${at}.observation: expected non-empty string`);
    if (!Array.isArray(value.refs) || !value.refs.every((ref) => typeof ref === "string")) problems.push(`${at}.refs: expected string array`);
  } else if (value.status === "not-assessed") {
    exactKeys(value, ["status", "reason", "falsifier"], at, problems);
    for (const key of ["reason", "falsifier"]) if (!text(value[key])) problems.push(`${at}.${key}: expected non-empty string`);
  } else problems.push(`${at}.status: expected examined or not-assessed`);
}

function checkParametrised(value: unknown, runHealth: unknown, at: string, problems: string[]): void {
  if (!isObject(value)) { problems.push(`${at}: expected object`); return; }
  exactKeys(value, ["form", "generatedCases"], at, problems);
  if (value.form !== "each" && value.form !== "computed-title") problems.push(`${at}.form: expected each or computed-title`);
  const cases = Array.isArray(value.generatedCases) ? value.generatedCases : [];
  if (!Array.isArray(value.generatedCases)) problems.push(`${at}.generatedCases: expected array`);
  for (const [index, entry] of cases.entries()) {
    if (!isObject(entry)) { problems.push(`${at}.generatedCases[${index}]: expected object`); continue; }
    exactKeys(entry, ["titlePath", "projectName", "runHealth"], `${at}.generatedCases[${index}]`, problems);
    if (!Array.isArray(entry.titlePath) || entry.titlePath.length === 0 || !entry.titlePath.every((title) => typeof title === "string")) problems.push(`${at}.generatedCases[${index}].titlePath: expected non-empty string array`);
    if (typeof entry.projectName !== "string") problems.push(`${at}.generatedCases[${index}].projectName: expected string`);
    if (!(JOURNEY_HEALTH_STATES as readonly string[]).includes(String(entry.runHealth))) problems.push(`${at}.generatedCases[${index}].runHealth: unsupported run state`);
  }
  // A verdict on the call is read from its generated tests, so one of them holds it.
  if ((runHealth === "passing" || runHealth === "failing" || runHealth === "flaky") && !cases.some((entry) => isObject(entry) && entry.runHealth === runHealth)) problems.push(`${at}.generatedCases: a ${String(runHealth)} parametrised test requires a generated test in that state`);
}

function uniqueIds(rows: unknown, at: string, problems: string[]): Record<string, unknown>[] {
  if (!Array.isArray(rows)) { problems.push(`${at}: expected array`); return []; }
  const objects = rows.filter(isObject);
  if (objects.length !== rows.length) problems.push(`${at}: every row must be an object`);
  const seen = new Set<string>();
  for (const [index, row] of objects.entries()) {
    if (!text(row.id)) problems.push(`${at}[${index}].id: expected non-empty string`);
    else if (seen.has(row.id)) problems.push(`${at}[${index}].id: duplicate ${row.id}`);
    else seen.add(row.id);
  }
  return objects;
}

/**
 * Structural validation of the delivered artifact, independent of the inputs it was converted from:
 * this is what admission and the renderer can check. Arithmetic that needs the inventory and the run
 * (the conversion ledger) is asserted by the converter and re-checked here only for self-consistency.
 */
export function validateJourneyCoverageV1(value: unknown): string[] {
  const problems: string[] = [];
  if (!isObject(value)) return ["journeyCoverage: expected object"];
  if (value.schemaVersion !== 1) problems.push("journeyCoverage.schemaVersion: expected 1");
  if (value.kind !== "harvey-journey-grade") problems.push("journeyCoverage.kind: expected harvey-journey-grade");
  if (value.state === "not-assessed") {
    exactKeys(value, ["schemaVersion", "kind", "state", "reasonCode", "reason", "provenance", "falsifier"], "journeyCoverage", problems);
    for (const key of ["reasonCode", "reason", "falsifier"]) if (!text(value[key])) problems.push(`journeyCoverage.${key}: expected non-empty string`);
    if (!["MEASURED", "TRIED", "ASSUMED"].includes(String(value.provenance))) problems.push("journeyCoverage.provenance: expected MEASURED, TRIED or ASSUMED");
    return problems;
  }
  if (value.state !== "graded") return [...problems, "journeyCoverage.state: expected graded or not-assessed"];
  exactKeys(value, ["schemaVersion", "kind", "state", "inputs", "confirmation", "subject", "tier", "journeys", "tests", "suites", "projects", "blockers", "repetitions", "reportOnlyTests", "ledger"], "journeyCoverage", problems);
  if (!isObject(value.subject) || value.subject.assesses !== "client-existing-tests" || value.subject.independentProof !== false) problems.push("journeyCoverage.subject: a journey grade assesses the client's existing tests and is never an independent proof");
  const inputs = isObject(value.inputs) ? value.inputs : {};
  for (const key of ["inventorySha256", "runSha256"]) if (typeof inputs[key] !== "string" || !/^[a-f0-9]{64}$/.test(inputs[key])) problems.push(`journeyCoverage.inputs.${key}: expected sha256`);
  const ranAt = isObject(inputs.run) ? inputs.run : {};
  for (const key of ["startedAt", "endedAt"]) if (!text(ranAt[key]) || Number.isNaN(Date.parse(ranAt[key]))) problems.push(`journeyCoverage.inputs.run.${key}: expected the run's own ISO timestamp`);
  if (!isObject(inputs.testIntent) || !["consumed", "absent"].includes(String(inputs.testIntent.state))) problems.push("journeyCoverage.inputs.testIntent.state: expected consumed or absent");
  const confirmation = isObject(value.confirmation) ? value.confirmation : {};
  if (!["bound", "absent", "invalid"].includes(String(confirmation.state))) problems.push("journeyCoverage.confirmation.state: expected bound, absent or invalid");

  const tests = uniqueIds(value.tests, "journeyCoverage.tests", problems);
  const journeys = uniqueIds(value.journeys, "journeyCoverage.journeys", problems);
  const testIds = new Set(tests.map((row) => String(row.id)));
  const journeyIds = new Set(journeys.map((row) => String(row.id)));
  if (confirmation.state !== "bound" && journeys.length > 0) problems.push("journeyCoverage.journeys: a journey row requires a bound client confirmation");
  if (confirmation.state === "bound" && confirmation.journeys !== journeys.length) problems.push("journeyCoverage.confirmation.journeys: does not equal the journey rows");

  tests.forEach((row, index) => {
    const at = `journeyCoverage.tests[${index}]`;
    exactKeys(row, ["id", "suiteId", "projectIds", "titlePath", "location", "criticality", "journeyIds", "status", "runHealth", "reason", "evidence", "diagnostics", "quality", ...("parametrised" in row ? ["parametrised"] : [])], at, problems);
    if ("parametrised" in row) checkParametrised(row.parametrised, row.runHealth, `${at}.parametrised`, problems);
    if (!(JOURNEY_GRADE_STATUSES as readonly string[]).includes(String(row.status)) || row.status === "absent") problems.push(`${at}.status: a discovered test is never absent`);
    if (!(JOURNEY_HEALTH_STATES as readonly string[]).includes(String(row.runHealth))) problems.push(`${at}.runHealth: unsupported run state`);
    const mapped = Array.isArray(row.journeyIds) ? row.journeyIds : [];
    for (const id of mapped) if (!journeyIds.has(String(id))) problems.push(`${at}.journeyIds: unknown journey ${String(id)}`);
    if (row.criticality !== (mapped.length > 0 ? "client-confirmed" : "unconfirmed")) problems.push(`${at}.criticality: only a test the client mapped to a journey is client-confirmed`);
    if ((row.runHealth === "crashed" || row.runHealth === "timed-out") && row.status !== "not-assessed") problems.push(`${at}.status: a crashed or timed-out run is not-assessed, never a verdict on the application`);
    if (row.status === "passing" && row.runHealth !== "passing") problems.push(`${at}.status: passing requires a passing run`);
    if (row.status === "weakly-asserted" && row.runHealth !== "passing") problems.push(`${at}.status: weakly-asserted qualifies a passing run only`);
    if ((row.status === "failing" || row.status === "flaky") && row.runHealth !== row.status) problems.push(`${at}.status: ${String(row.status)} requires the same run state`);
    checkReason(row.reason, `${at}.reason`, problems);
    if (UNVERDICTED.includes(String(row.status)) && row.reason === null) problems.push(`${at}.reason: ${String(row.status)} requires the original reason and falsifier`);
    const quality = isObject(row.quality) ? row.quality : {};
    exactKeys(quality, JOURNEY_QUALITY_DIMENSIONS, `${at}.quality`, problems);
    for (const dimension of JOURNEY_QUALITY_DIMENSIONS) if (dimension in quality) checkCell(quality[dimension], `${at}.quality.${dimension}`, problems);
  });

  journeys.forEach((row, index) => {
    const at = `journeyCoverage.journeys[${index}]`;
    exactKeys(row, ["id", "title", "criticality", "status", "reason", "testIds", "testStatuses"], at, problems);
    if (row.criticality !== "client-confirmed") problems.push(`${at}.criticality: expected client-confirmed`);
    if (!(JOURNEY_GRADE_STATUSES as readonly string[]).includes(String(row.status))) problems.push(`${at}.status: unsupported status`);
    const mapped = Array.isArray(row.testIds) ? row.testIds : [];
    for (const id of mapped) if (!testIds.has(String(id))) problems.push(`${at}.testIds: unknown test ${String(id)}`);
    if ((row.status === "absent") !== (mapped.length === 0)) problems.push(`${at}.status: absent means exactly that the client mapped no discovered test`);
    checkReason(row.reason, `${at}.reason`, problems);
    if (UNVERDICTED.includes(String(row.status)) && row.reason === null) problems.push(`${at}.reason: ${String(row.status)} requires a reason and falsifier`);
  });

  for (const key of ["suites", "projects"] as const) {
    uniqueIds(value[key], `journeyCoverage.${key}`, problems).forEach((row, index) => {
      const at = `journeyCoverage.${key}[${index}]`;
      exactKeys(row, ["id", "suiteId", "title", "adapterId", "taskId", "status", "runHealth", "reason", "evidence"], at, problems);
      if (!(JOURNEY_GRADE_STATUSES as readonly string[]).includes(String(row.status)) || row.status === "absent" || row.status === "weakly-asserted") problems.push(`${at}.status: unsupported group status`);
      checkReason(row.reason, `${at}.reason`, problems);
      if ((row.status === "present-unrun" || row.status === "not-assessed") && row.reason === null) problems.push(`${at}.reason: ${String(row.status)} requires the original reason and falsifier`);
    });
  }
  const blockers = uniqueIds(value.blockers, "journeyCoverage.blockers", problems);
  blockers.forEach((row, index) => {
    const at = `journeyCoverage.blockers[${index}]`;
    exactKeys(row, ["id", "source", "subject", "reasonCode", "reason", ...(row.source === "discovery" ? ["discoveryScope"] : []), "falsifier", "population", "degradesTier"], at, problems);
    for (const key of ["subject", "reasonCode", "reason", "falsifier", ...(row.source === "discovery" ? ["discoveryScope"] : [])]) if (!text(row[key])) problems.push(`${at}.${key}: expected non-empty string`);
    // A reason is read by a client. A path, a glob, a code or "." on its own tells them nothing.
    if (text(row.reason) && (!/\S\s+\S+\s+\S/.test(row.reason) || row.reason === row.discoveryScope)) problems.push(`${at}.reason: expected a sentence a reader can act on, not a bare path or code`);
    if (!Number.isInteger(row.population) || (row.population as number) < 1) problems.push(`${at}.population: expected positive integer`);
  });
  const repetitions = Array.isArray(value.repetitions) ? value.repetitions.filter(isObject) : [];
  if (!Array.isArray(value.repetitions)) problems.push("journeyCoverage.repetitions: expected array");
  if (new Set(repetitions.map((row) => row.taskId)).size !== repetitions.length) problems.push("journeyCoverage.repetitions: duplicate task");
  const reportOnly = uniqueIds(value.reportOnlyTests, "journeyCoverage.reportOnlyTests", problems);

  const ledger = isObject(value.ledger) ? value.ledger : {};
  const graded: Record<string, number> = {
    suites: Array.isArray(value.suites) ? value.suites.length : 0, projects: Array.isArray(value.projects) ? value.projects.length : 0,
    tests: tests.length, repetitions: repetitions.length, blockers: blockers.length, reportOnlyTests: reportOnly.length,
  };
  for (const [name, count] of Object.entries(graded)) {
    const entry = ledger[name];
    if (!isObject(entry) || entry.graded !== count) problems.push(`journeyCoverage.ledger.${name}.graded: expected ${count}`);
    else if (entry.input !== entry.graded) problems.push(`journeyCoverage.ledger.${name}: ${String(entry.input)} input row(s) became ${String(entry.graded)} graded row(s)`);
  }
  if (ledger.ok !== true) problems.push("journeyCoverage.ledger.ok: a grade whose populations do not conserve is refused");

  const tier = isObject(value.tier) ? value.tier : {};
  const reasons = Array.isArray(tier.reasons) ? tier.reasons : [];
  if (!["complete", "partial", "not-run", "no-suites", "discovery-blocked"].includes(String(tier.execution))) problems.push("journeyCoverage.tier.execution: unsupported state");
  const settled = tier.execution === "complete" || tier.execution === "no-suites";
  if (settled !== (reasons.length === 0)) problems.push("journeyCoverage.tier.reasons: a tier short of complete states why, and a complete one states nothing");
  const unverdicted = tests.filter((row) => row.status === "present-unrun" || row.status === "not-assessed").length;
  if (tier.execution === "complete" && (unverdicted > 0 || blockers.some((row) => row.degradesTier === true) || confirmation.state === "invalid")) problems.push("journeyCoverage.tier.execution: complete while a test, blocker or confirmation is unresolved");
  if ((tier.execution === "no-suites" || tier.execution === "discovery-blocked") && tests.length > 0) problems.push(`journeyCoverage.tier.execution: ${String(tier.execution)} while tests were discovered`);
  if (tier.execution === "discovery-blocked" && !blockers.some((row) => row.source === "discovery" && row.degradesTier === true)) problems.push("journeyCoverage.tier.execution: discovery-blocked without a discovery blocker");
  return problems;
}

export function journeyCoverageNotAssessed(reasonCode: string, reason: string, provenance: JourneyCoverageNotAssessedV1["provenance"], falsifier: string): JourneyCoverageNotAssessedV1 {
  return { schemaVersion: 1, kind: "harvey-journey-grade", state: "not-assessed", reasonCode, reason, provenance, falsifier };
}

export function parseJourneyCoverageV1(value: unknown): JourneyCoverageV1 {
  const problems = validateJourneyCoverageV1(value);
  if (problems.length > 0) throw new Error(`JourneyCoverageV1 is invalid:\n${problems.join("\n")}`);
  return value as JourneyCoverageV1;
}

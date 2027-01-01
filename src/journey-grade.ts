// M8 Journey Coverage — the converter from discovery and run artifacts to the graded artifact
// (GitLab #1160).
//
// It reads the exact bytes the runner wrote and validates them with their owning validators before
// reading a single row: a drifted schema, a duplicated or lost identity, or an unsupported adapter is
// refused here rather than recounted into a smaller population. Nothing is re-discovered and nothing
// is re-run. Every status it writes is a function of the run's own state and the client's mapping.
import ts from "typescript";
import type { Finding } from "./findings.js";
import {
  JOURNEY_QUALITY_OWNERSHIP,
  WEAK_ASSERTION_TAXONOMIES,
  journeyRowDigest,
  parseJourneyConfirmationV1,
  validateJourneyCoverageV1,
  type JourneyBlockerV1,
  type JourneyConfirmationStateV1,
  type JourneyConfirmationV1,
  type JourneyCoverageV1,
  type JourneyGradeStatus,
  type JourneyGradeV1,
  type JourneyGradedGroupV1,
  type JourneyGradedJourneyV1,
  type JourneyGradedTestV1,
  type JourneyQualityCell,
  type JourneyQualityDimension,
  type JourneyTestIntentInputV1,
  type JourneyTestStatus,
  type JourneyTierV1,
} from "./journey-grade-schema.js";
import { sha256Text, validateJourneyRunArtifactV1, type JourneyHealthState, type JourneyRunArtifactV1, type JourneyRunReason, type JourneyRunTaskV1 } from "./journey-run-schema.js";
import { journeyCallTitle } from "./journey-title.js";
import { COSTLY_LINK_REASON } from "./fs-walk.js";
import { FRAMEWORK_BY_ADAPTER, parseJourneyInventoryV2, type JourneyInventoryV2, type JourneyLocation, type JourneyNotAssessedReason, type JourneyObservation, type JourneyTest } from "./journey-schema.js";
import { declarationNotUsed, isUnusedDeclaration } from "./workspaces.js";

/** A target file's text as it is now, by repository-relative path; undefined when it is not readable. */
type SourceReader = (path: string) => string | undefined;

interface JourneyGradeInput {
  /** The exact bytes of the run directory's inventory.json and journey-run.json. */
  inventoryText: string;
  runText: string;
  /** The client confirmation file's bytes, when one was supplied. */
  confirmationText?: string;
  /** The detect-static findings file's bytes, when the test-intent tier's output was supplied. */
  testIntentText?: string;
  /** Reads the target's test files, so a finding inside a test's body can be bound to that test. */
  readSource?: SourceReader;
}

/** The inputs were refused. The grader never recomputes a population to make an input fit. */
export class JourneyGradeInputError extends Error {
  constructor(readonly problems: string[]) {
    super(`Journey grade inputs refused:\n${problems.join("\n")}`);
    this.name = "JourneyGradeInputError";
  }
}

const TEST_STATUS_ORDER: readonly JourneyTestStatus[] = ["failing", "flaky", "not-assessed", "present-unrun", "weakly-asserted", "passing"];

function statusOf(health: JourneyHealthState): JourneyTestStatus {
  if (health === "passing" || health === "failing" || health === "flaky" || health === "present-unrun") return health;
  return "not-assessed";
}

function unowned(dimension: JourneyQualityDimension): JourneyQualityCell {
  return {
    status: "not-assessed",
    reason: `Not examined: ${JOURNEY_QUALITY_OWNERSHIP[dimension].source}.`,
    falsifier: `test -f src/journey-grade-schema.ts || exit 127; ! grep -Eq '"?${dimension}"?: \\{ owner: "unowned"' src/journey-grade-schema.ts`,
  };
}

function readFindings(text: string): Finding[] {
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new JourneyGradeInputError(["test-intent findings: not valid JSON"]); }
  if (!Array.isArray(value) || !value.every((row) => typeof row === "object" && row !== null && typeof (row as Finding).id === "string" && typeof (row as Finding).taxonomy === "string" && typeof (row as Finding).location === "string")) {
    throw new JourneyGradeInputError(["test-intent findings: expected the Finding[] array detect-static writes"]);
  }
  return value as Finding[];
}

function readRun(runText: string, inventory: JourneyInventoryV2, inventorySha256: string): JourneyRunArtifactV1 {
  let value: unknown;
  try { value = JSON.parse(runText); } catch { throw new JourneyGradeInputError(["run artifact: not valid JSON"]); }
  const problems = validateJourneyRunArtifactV1(value, inventory);
  const run = value as JourneyRunArtifactV1;
  if (problems.length === 0 && run.inventory.sha256 !== inventorySha256) problems.push("run artifact: bound to a different inventory than the one supplied");
  if (problems.length > 0) throw new JourneyGradeInputError(problems);
  return run;
}

function confirmationState(text: string | undefined, inventory: JourneyInventoryV2, inventorySha256: string): { state: JourneyConfirmationStateV1; confirmation?: JourneyConfirmationV1 } {
  if (text === undefined) {
    return { state: { state: "absent", reason: "No client confirmation was supplied, so every discovered test is an unconfirmed candidate and no journey can be called absent.", falsifier: `Have the client confirm its journeys in a harvey-journey-confirmation file bound to inventory ${inventorySha256} and rerun with --confirmation.` } };
  }
  let value: unknown;
  try { value = JSON.parse(text); } catch { value = undefined; }
  const parsed = parseJourneyConfirmationV1(value, inventory, inventorySha256);
  if (!parsed.ok) return { state: { state: "invalid", problems: parsed.problems, falsifier: `Correct the confirmation file so it validates against inventory ${inventorySha256} and rerun.` } };
  const confirmation = parsed.confirmation;
  return { confirmation, state: { state: "bound", sha256: sha256Text(text), confirmedBy: confirmation.confirmedBy, confirmedAt: confirmation.confirmedAt, source: confirmation.source, journeys: confirmation.journeys.length } };
}

type DiscoveryGap = Extract<JourneyObservation, { status: "not-assessed" }>;

/**
 * Discovery records why it did not assess something as a code and a scope: a workspace directory
 * ("." at the repository root), a config path or a glob. Printed as a reason, "." tells a client
 * nothing. Each code gets the sentence that says what was looked for and where; the record is
 * keyed by discovery's own reason type, so a new code does not compile until it has one.
 */
const DISCOVERY_REASON: Record<JourneyNotAssessedReason, (row: DiscoveryGap, framework: string, where: string) => string> = {
  "absent-suite": (_row, framework, where) => `Discovery looked for a ${framework} end-to-end suite in ${where} and found none.`,
  "ambiguous-test-owner": (row, _framework, where) => `The test file ${row.scope} in ${where} fits the naming convention of more than one end-to-end framework and no config says which one runs it, so its tests were counted for none of them.`,
  "unowned-test-file": (row, _framework, where) => `The test file ${row.scope} in ${where} was assigned to no end-to-end suite, so its tests were counted for none.`,
  "unsupported-framework": (row, _framework, where) => `Discovery found ${row.scope} in ${where}, a config for a test framework Harvey has no end-to-end adapter for, so no suite was read from it.`,
  "special-file": (row) => `Discovery did not read ${row.populationCount === 1 ? "an entry that is" : `${row.populationCount} entries that are`} not ${row.populationCount === 1 ? "a regular file" : "regular files"} (a FIFO, socket or device): ${row.scope}. No test, config or CI command in ${row.populationCount === 1 ? "it" : "them"} was read.`,
  "unfollowed-link": (row) => `Discovery did not follow ${row.populationCount === 1 ? "a link" : `${row.populationCount} links`}: ${row.scope}. ${row.populationCount === 1 ? "It" : "Each"} was not followed: ${COSTLY_LINK_REASON}.`,
  "unreadable-config": (row, framework, where) => `The ${framework} config ${row.scope} in ${where} could not be read as source, so no suite was read from it.`,
  "generated-config": (row, framework, where) => `The ${framework} config ${row.scope} in ${where} is a generated file, so no suite was read from it.`,
  "malformed-config": (row, framework, where) => `The ${framework} config ${row.scope} in ${where} could not be parsed, so no suite was read from it.`,
  "dynamic-config": (row, framework, where) => `The ${framework} config ${row.scope} in ${where} is computed when it runs, so its suite could not be read without executing it.`,
  "zero-tests": (row, framework, where) => `Discovery read the ${framework} config ${row.scope} in ${where} and found no test with a title under it.`,
  "missing-script": (row, framework, where) => `The ${framework} suite configured by ${row.scope} in ${where} has no package script that runs it, so there is no declared command to run.`,
  "package-manager-unresolved": (row) => `Discovery could not tell which package manager the repository uses (${/\(([^)]+)\)\s*$/.exec(row.scope)?.[1] ?? row.scope}), so no command to run a suite could be formed.`,
  // The scope is the manifest itself when it could not be read, and a glob when the glob matched nothing.
  "workspace-inventory-incomplete": (row) => (isUnusedDeclaration(row.scope)
    ? `T${declarationNotUsed(false).slice(1)}.`
    : row.provenance.some((evidence) => evidence.path === row.scope)
    ? `The workspace manifest ${row.scope} could not be read, so discovery could not list that workspace's end-to-end suites.`
    : `The workspace pattern ${row.scope} declared in ${row.provenance[0]?.path ?? "the workspace manifest"} matched no package in the repository, so discovery could not list the workspaces it names.`),
};

function discoveryReason(row: DiscoveryGap): string {
  const where = row.workspaceId === undefined || row.workspaceId === "workspace:root" ? "the repository root" : `the workspace ${row.workspaceId.slice("workspace:".length)}`;
  return DISCOVERY_REASON[row.reason](row, row.adapterId ? FRAMEWORK_BY_ADAPTER[row.adapterId] : "end-to-end", where);
}

function taskSource(task: JourneyRunTaskV1): JourneyBlockerV1["source"] {
  if (task.execution !== null) return "execution";
  return task.status === "rejected" ? "plan" : "admission";
}

const TEST_INTENT_ABSENT: Extract<JourneyTestIntentInputV1, { state: "absent" }> = {
  state: "absent",
  reason: "The test-intent tier's findings were not supplied to the grader, so no assertion finding could be linked to this test.",
  falsifier: "Rerun grade-journeys with --test-intent pointing at the detect-static findings file for this target, or run the audit with a findings capture.",
};

/**
 * The last line of the test call discovery recorded at `location`. Discovery took that position from
 * the start of the call in the same parse, so the outermost call starting there is the test. A file
 * with no call of that title at that position has changed since discovery, and yields nothing. The
 * title is read the way discovery read it, so a parametrised call is recognised by its source title.
 */
function testEndLine(text: string, location: JourneyLocation, title: string): number | undefined {
  const source = ts.createSourceFile(location.path, text, ts.ScriptTarget.Latest, true, location.path.endsWith("x") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  if (location.line > source.getLineStarts().length) return undefined;
  const start = source.getPositionOfLineAndCharacter(location.line - 1, location.column - 1);
  let found: ts.CallExpression | undefined;
  const visit = (node: ts.Node): void => {
    if (found || start < node.getStart(source) || start >= node.getEnd()) return;
    if (ts.isCallExpression(node) && node.getStart(source) === start) { found = node; return; }
    ts.forEachChild(node, visit);
  };
  visit(source);
  // A different call at the same position means the file was edited; its range is not this test's.
  if (!found || journeyCallTitle(found)?.text !== title) return undefined;
  return source.getLineAndCharacterOfPosition(found.getEnd()).line + 1;
}

/** `unread` is why the test's body could not be read, when it could not; `stale` when that is because the file changed since discovery. */
function assertionCell(linked: readonly Finding[], adapterId: string, unread: string | undefined, stale: boolean): JourneyQualityCell {
  const classes = [...new Set(linked.map((finding) => finding.taxonomy))].join("; ");
  const refs = linked.map((finding) => `${finding.id} (${finding.taxonomy}) at ${finding.location}`);
  // The recorded line may now hold another test or another test's body, so nothing on it is this test's.
  if (stale) return { status: "not-assessed", reason: `The test's body could not be read (${unread}), so no test-intent finding is attributed to this test: the line it was discovered on may now belong to other code.`, falsifier: "Rerun discovery and the run on the tree as it is now, then regrade." };
  if (unread !== undefined) {
    // Without the body only the declaration line can be matched, and that is never a clean result.
    if (linked.length === 0) return { status: "not-assessed", reason: `The test's body could not be read (${unread}), so a test-intent finding located inside it could not be attributed to this test; none is located at its declaration line.`, falsifier: "Regrade with the target's source readable: pass --target <dir> to grade-journeys, or grade through run-audit against the checkout the run was made from." };
    return { status: "examined", observation: `${linked.length} test-intent finding(s) are located at this test's declaration line: ${classes}. The test's body could not be read (${unread}), so a finding located inside the body is not attributed here.`, refs };
  }
  return {
    status: "examined",
    observation: `${linked.length === 0 ? "No test-intent finding is located inside this test." : `${linked.length} test-intent finding(s) are located inside this test: ${classes}.`}${adapterId === "playwright" ? " The assertion-free class stays silent on a file that imports the Playwright test module directly, so for such a file no finding here is not evidence of assertions." : ""}`,
    refs,
  };
}

function qualityFor(test: JourneyTest, row: JourneyRunArtifactV1["tests"][number], status: JourneyTestStatus, task: JourneyRunTaskV1 | undefined): JourneyGradedTestV1["quality"] {
  const notRun = (subject: string): JourneyQualityCell => ({
    status: "not-assessed",
    reason: `${subject} was not observed because this test has no executed result (${row.reason?.reasonCode ?? "no run task"}).`,
    falsifier: row.reason?.falsifier ?? "Run the suite to a per-test verdict with run-journeys, then regrade.",
  });
  const assertions: JourneyQualityCell = { status: "not-assessed", reason: TEST_INTENT_ABSENT.reason, falsifier: TEST_INTENT_ABSENT.falsifier };
  const evidence = row.evidence;
  const generated = row.generatedCases ? ` across ${row.generatedCases.length} generated test(s) of this parametrised call` : "";
  const retries: JourneyQualityCell = evidence.denominator > 0
    ? { status: "examined", observation: `${evidence.denominator} result(s)${generated} by ${evidence.mechanism}: ${evidence.passed} passed, ${evidence.failed} failed, ${evidence.timedOut} timed out, ${evidence.skipped} skipped, ${evidence.interrupted} interrupted.`, refs: [] }
    : notRun("Repetition and retry behaviour");
  const order = task?.execution?.order;
  const isolation: JourneyQualityCell = task && task.shuffle.mechanism === "sequence-shuffle" && order?.source === "verbose-reporter-stdout"
    ? { status: "examined", observation: `Ran in a shuffled order under seed ${task.shuffle.seed ?? "unrecorded"} with ${order.tests.length} test(s) observed in execution order; this test's state under that order is ${status}.`, refs: [] }
    : {
        status: "not-assessed",
        reason: !task ? "No run task covers this test's suite, so order dependence was not observed."
          : task.shuffle.mechanism === "not-requested" ? "No shuffled-order run was requested, so order dependence was not observed."
            : task.shuffle.mechanism === "unsupported" ? "A shuffled order was requested and this framework adapter does not provide one, so order dependence was not observed."
              : "A shuffled order was requested and the run recorded no execution order, so order dependence was not observed.",
        falsifier: task?.shuffle.falsifier ?? "Rerun run-journeys with --shuffle-seed <N> on a suite whose adapter supports a seeded order, then regrade.",
      };
  const labels = [...test.roles.map((role) => `role ${role}`), ...test.personas.map((persona) => `persona ${persona}`)];
  const personas: JourneyQualityCell = {
    status: "examined",
    observation: labels.length === 0 ? "Discovery found no role or persona word in this test's title path or fixture names." : `Discovery read ${labels.join(", ")} from this test's title path and fixture names; these are inferred labels, not client-confirmed.`,
    refs: [],
  };
  const execution = task?.execution;
  const artifacts: JourneyQualityCell = execution
    ? { status: "examined", observation: `${execution.artifacts.files.length} framework artifact file(s) retained for this test's suite run (${execution.artifacts.totalBytes} bytes${execution.artifacts.truncated ? ", truncated at the retention budget" : ""}); machine report ${execution.report.status}.`, refs: [] }
    : notRun("Framework artifacts");
  const ci: JourneyQualityCell = task
    ? { status: "examined", observation: task.selection.ciEvidenceCommandIds.length === 0 ? "Discovery bound no CI command to this test's suite." : `Discovery bound ${task.selection.ciEvidenceCommandIds.length} CI command(s) to this test's suite.`, refs: [...task.selection.ciEvidenceCommandIds] }
    : { status: "not-assessed", reason: "No run task covers this test's suite, so its CI binding was not read.", falsifier: "Rerun run-journeys so the planner emits a task for every suite, then regrade." };
  return {
    assertions, selectors: unowned("selectors"), "fixed-waits": unowned("fixed-waits"), retries, "state-isolation": isolation,
    "seed-cleanup": unowned("seed-cleanup"), personas, "error-paths": unowned("error-paths"), artifacts, "ci-invocation": ci,
  };
}

function journeyRow(journey: Pick<JourneyConfirmationV1["journeys"][number], "id" | "title" | "testIds">, tests: ReadonlyMap<string, JourneyGradedTestV1>): JourneyGradedJourneyV1 {
  const mapped = journey.testIds.map((id) => tests.get(id)!);
  const testStatuses: JourneyGradedJourneyV1["testStatuses"] = { "present-unrun": 0, passing: 0, failing: 0, flaky: 0, "weakly-asserted": 0, "not-assessed": 0 };
  for (const test of mapped) testStatuses[test.status] += 1;
  const base = { id: journey.id, title: journey.title, criticality: "client-confirmed" as const, testIds: [...journey.testIds].sort(), testStatuses };
  if (mapped.length === 0) {
    return { ...base, status: "absent", reason: { reasonCode: "no-mapped-test", reason: "The client confirmed this journey and mapped no discovered test to it.", falsifier: "Add an end-to-end test for this journey, rerun discovery and the run, and map the test's id in the confirmation file." } };
  }
  // The journey is as strong as its weakest mapped test: one passing test does not carry a journey
  // whose other test failed, was never run, or asserts nothing.
  const status: JourneyGradeStatus = TEST_STATUS_ORDER.find((candidate) => testStatuses[candidate] > 0)!;
  const deciding = mapped.filter((test) => test.status === status);
  const first = deciding.find((test) => test.reason !== null)?.reason ?? null;
  const reason: JourneyRunReason | null = status === "passing" ? null : {
    reasonCode: first?.reasonCode ?? `mapped-test-${status}`,
    reason: `${deciding.length} of ${mapped.length} mapped test(s) are ${status}${first ? `: ${first.reason}` : "."}`,
    falsifier: first?.falsifier ?? `Bring every mapped test to a passing run, then rerun run-journeys and regrade.`,
  };
  return { ...base, status, reason };
}

function tierOf(inventory: JourneyInventoryV2, tests: readonly JourneyGradedTestV1[], journeys: readonly JourneyGradedJourneyV1[], blockers: readonly JourneyBlockerV1[], confirmation: JourneyConfirmationStateV1, run: JourneyRunArtifactV1): JourneyTierV1 {
  const verdicts = tests.filter((test) => test.status !== "present-unrun" && test.status !== "not-assessed").length;
  const examinedUnits: JourneyTierV1["examinedUnits"] = [
    { subject: "workspaces", count: inventory.summary.workspaces },
    { subject: "suites", count: inventory.summary.suites },
    { subject: "projects", count: inventory.summary.projects },
    { subject: "tests", count: tests.length },
    { subject: "tests-with-verdict", count: verdicts },
    { subject: "confirmed-journeys", count: journeys.length },
  ];
  // A discovery reason already says what and where; a run reason is prefixed with the task it belongs to.
  const reasons: JourneyTierV1["reasons"] = blockers.filter((row) => row.degradesTier).map((row) => ({ reasonCode: row.reasonCode, reason: row.source === "discovery" ? row.reason : `${row.subject}: ${row.reason}`, falsifier: row.falsifier, population: row.population }));
  // A test can lack a verdict with no task-level blocker above it (skipped by the suite, or never
  // observed in a report that otherwise parsed); those reasons are the tests' own.
  const covered = new Set(reasons.map((row) => `${row.reasonCode}\0${row.falsifier}`));
  const own = new Map<string, { reason: JourneyRunReason; population: number }>();
  for (const test of tests) {
    if ((test.status !== "present-unrun" && test.status !== "not-assessed") || test.reason === null) continue;
    const key = `${test.reason.reasonCode}\0${test.reason.falsifier}`;
    if (covered.has(key)) continue;
    const entry = own.get(key) ?? { reason: test.reason, population: 0 };
    entry.population += 1;
    own.set(key, entry);
  }
  for (const { reason, population } of own.values()) reasons.push({ reasonCode: reason.reasonCode, reason: reason.reason, falsifier: reason.falsifier, population });
  if (confirmation.state === "invalid") reasons.push({ reasonCode: "confirmation-invalid", reason: `The client confirmation file was refused, so no journey was graded against it: ${confirmation.problems.join("; ")}`, falsifier: confirmation.falsifier, population: 1 });
  // No test and a discovery gap is its own state: "not run" would say there was something to run.
  const blockedAtDiscovery = tests.length === 0 && blockers.some((row) => row.source === "discovery" && row.degradesTier);
  const execution: JourneyTierV1["execution"] = reasons.length === 0 ? (tests.length === 0 ? "no-suites" : "complete")
    : blockedAtDiscovery ? "discovery-blocked" : run.summary.tasks.executed === 0 && tests.length > 0 ? "not-run" : "partial";
  return { execution, examinedUnits, reasons };
}

/** Convert one run directory's artifacts into the graded artifact. Throws JourneyGradeInputError when an input is refused. */
export function gradeJourneys(input: JourneyGradeInput): JourneyGradeV1 {
  let inventory: JourneyInventoryV2;
  try { inventory = parseJourneyInventoryV2(input.inventoryText); }
  catch (error) { throw new JourneyGradeInputError([error instanceof Error ? error.message : String(error)]); }
  const inventorySha256 = sha256Text(input.inventoryText);
  const run = readRun(input.runText, inventory, inventorySha256);
  const { state: confirmation, confirmation: bound } = confirmationState(input.confirmationText, inventory, inventorySha256);

  const taskBySuite = new Map<string, JourneyRunTaskV1>();
  for (const task of run.tasks) for (const suiteId of task.suiteIds) taskBySuite.set(suiteId, task);
  const suiteById = new Map(inventory.suites.map((suite) => [suite.id as string, suite]));
  const runTests = new Map(run.tests.map((row) => [row.id as string, row]));
  const journeysByTest = new Map<string, string[]>();
  for (const journey of bound?.journeys ?? []) for (const id of journey.testIds) journeysByTest.set(id, [...(journeysByTest.get(id) ?? []), journey.id]);

  const tests: JourneyGradedTestV1[] = inventory.tests.map((test) => {
    const row = runTests.get(test.id)!;
    const status = statusOf(row.health);
    const journeyIds = [...(journeysByTest.get(test.id) ?? [])].sort();
    return {
      id: test.id, suiteId: test.suiteId, projectIds: [...test.projectIds], titlePath: [...test.titlePath], location: { ...test.location },
      criticality: journeyIds.length > 0 ? "client-confirmed" : "unconfirmed", journeyIds, status, runHealth: row.health, reason: row.reason, evidence: { ...row.evidence }, diagnostics: [...row.diagnostics],
      quality: qualityFor(test, row, status, taskBySuite.get(test.suiteId)),
      ...(test.parametrised ? { parametrised: { form: test.parametrised.form, generatedCases: (row.generatedCases ?? []).map((entry) => ({ titlePath: [...entry.titlePath], projectName: entry.projectName, runHealth: entry.health })) } } : {}),
    };
  });
  const testById = new Map(tests.map((test) => [test.id as string, test]));
  const journeys = (bound?.journeys ?? []).map((journey) => journeyRow(journey, testById)).sort((a, b) => a.id.localeCompare(b.id));

  const group = (id: JourneyGradedGroupV1["id"], suiteId: JourneyGradedGroupV1["suiteId"], title: string, health: Pick<JourneyRunArtifactV1["suites"][number], "taskId" | "health" | "reason" | "evidence">): JourneyGradedGroupV1 => ({
    id, suiteId, title, adapterId: suiteById.get(suiteId)!.adapterId, taskId: health.taskId, status: statusOf(health.health), runHealth: health.health, reason: health.reason, evidence: { ...health.evidence },
  });
  const runSuites = new Map(run.suites.map((row) => [row.id as string, row]));
  const runProjects = new Map(run.projects.map((row) => [row.id as string, row]));
  const suites = inventory.suites.map((suite) => group(suite.id, suite.id, suite.title, runSuites.get(suite.id)!));
  const projects = inventory.projects.map((project) => group(project.id, project.suiteId, project.name, runProjects.get(project.id)!));

  const discoveryBlockers = inventory.observations.flatMap((row) => (row.status === "not-assessed" ? [row] : []));
  const blockers: JourneyBlockerV1[] = discoveryBlockers.map((row) => ({
    id: `journey-blocker:${journeyRowDigest(["discovery", JSON.stringify(row)])}`, source: "discovery" as const,
    subject: `${row.subject}${row.workspaceId ? ` in ${row.workspaceId}` : ""}${row.adapterId ? ` (${row.adapterId})` : ""}`,
    reasonCode: row.reason, reason: discoveryReason(row), discoveryScope: row.scope, falsifier: row.falsifier, population: row.populationCount,
    // A workspace with no suite had nothing to assess. An unresolved package manager blocks RUNNING a
    // suite, so with no suite discovered it blocked nothing. Every other discovery gap may hide a suite.
    degradesTier: row.reason === "absent-suite" ? false : row.reason === "package-manager-unresolved" ? inventory.suites.length > 0 : true,
  }));
  const blockedTasks = run.tasks.filter((task) => task.healthReason !== null && task.health !== "passing" && task.health !== "failing" && task.health !== "flaky");
  for (const task of blockedTasks) {
    blockers.push({
      id: `journey-blocker:${journeyRowDigest(["task", task.id])}`, source: taskSource(task), subject: `task ${task.id} (${task.adapterId})`,
      reasonCode: task.healthReason!.reasonCode, reason: task.healthReason!.reason, falsifier: task.healthReason!.falsifier,
      population: Math.max(1, task.testIds.length), degradesTier: true,
    });
  }
  const unauthorized = run.authorization.status === "bound" ? 0 : 1;
  if (run.authorization.status === "absent") blockers.push({ id: `journey-blocker:${journeyRowDigest(["authorization"])}`, source: "authorization", subject: "journey run authorization", reasonCode: "authorization-absent", reason: run.authorization.reason, falsifier: run.authorization.falsifier, population: Math.max(1, run.tasks.length), degradesTier: run.tasks.length > 0 });
  if (run.authorization.status === "invalid") blockers.push({ id: `journey-blocker:${journeyRowDigest(["authorization"])}`, source: "authorization", subject: "journey run authorization", reasonCode: "authorization-invalid", reason: run.authorization.problems.join("; "), falsifier: run.authorization.falsifier, population: Math.max(1, run.tasks.length), degradesTier: run.tasks.length > 0 });

  const repetitions = run.tasks.map((task) => ({
    taskId: task.id, adapterId: task.adapterId, suiteIds: [...task.suiteIds], executed: task.execution !== null,
    repetition: { ...task.repetition }, shuffle: { ...task.shuffle }, orderObserved: task.execution?.order?.tests.length ?? 0,
  }));
  const reportOnlyTests = run.reportOnlyTests.map((row, index) => ({
    id: `journey-report-only:${journeyRowDigest([row.taskId, row.path, row.projectName, ...row.titlePath, String(index)])}`,
    taskId: row.taskId, path: row.path, titlePath: [...row.titlePath], projectName: row.projectName, runHealth: row.health,
  }));

  const ledger: JourneyGradeV1["ledger"] = {
    suites: { input: inventory.suites.length, graded: suites.length },
    projects: { input: inventory.projects.length, graded: projects.length },
    tests: { input: inventory.tests.length, graded: tests.length },
    repetitions: { input: run.tasks.length, graded: repetitions.length },
    blockers: { input: discoveryBlockers.length + blockedTasks.length + unauthorized, graded: blockers.length },
    reportOnlyTests: { input: run.reportOnlyTests.length, graded: reportOnlyTests.length },
    ok: true, problems: [],
  };
  for (const name of ["suites", "projects", "tests", "repetitions", "blockers", "reportOnlyTests"] as const) {
    if (ledger[name].input !== ledger[name].graded) ledger.problems.push(`${name}: ${ledger[name].input} input row(s) became ${ledger[name].graded} graded row(s)`);
  }
  if (new Set(blockers.map((row) => row.id)).size !== blockers.length) ledger.problems.push("blockers: two inputs produced the same blocker identity");
  ledger.ok = ledger.problems.length === 0;

  const grade: JourneyGradeV1 = {
    schemaVersion: 1, kind: "harvey-journey-grade", state: "graded",
    inputs: { inventorySha256, runSha256: sha256Text(input.runText), run: { startedAt: run.startedAt, endedAt: run.endedAt }, testIntent: TEST_INTENT_ABSENT },
    confirmation, subject: { assesses: "client-existing-tests", independentProof: false },
    tier: tierOf(inventory, tests, journeys, blockers, confirmation, run),
    journeys, tests, suites, projects, blockers, repetitions, reportOnlyTests, ledger,
  };
  const problems = validateJourneyCoverageV1(grade);
  if (problems.length > 0) throw new Error(`Journey grading produced an invalid artifact:\n${problems.join("\n")}`);
  return input.testIntentText === undefined ? grade : linkTestIntentFindings(grade, readFindings(input.testIntentText), sha256Text(input.testIntentText), input.readSource);
}

/**
 * Bind the test-intent tier's findings to the graded tests they are located in. A passing test with
 * a weak-assertion finding inside its call becomes `weakly-asserted`; nothing else changes state.
 * The findings are the detectors' own output, so the grader neither re-detects a class nor disagrees
 * with one. A finding belongs to a test when its line falls inside that test's call, read from the
 * target's source; where the source is not readable only the declaration line can be matched, and
 * the cell says the body was not read.
 */
export function linkTestIntentFindings(grade: JourneyGradeV1, findings: readonly Finding[], sha256: string, readSource: SourceReader = () => undefined): JourneyGradeV1 {
  const weak = new Map<string, { line: number; finding: Finding }[]>();
  for (const finding of findings) {
    const at = /^(.+):(\d+)$/.exec(finding.location);
    if (!at || !WEAK_ASSERTION_TAXONOMIES.includes(finding.taxonomy)) continue;
    weak.set(at[1]!, [...(weak.get(at[1]!) ?? []), { line: Number(at[2]), finding }]);
  }
  const texts = new Map<string, string | undefined>();
  const textOf = (path: string): string | undefined => {
    if (!texts.has(path)) texts.set(path, readSource(path));
    return texts.get(path);
  };
  const adapterBySuite = new Map(grade.suites.map((suite) => [suite.suiteId as string, suite.adapterId]));
  let linkedCount = 0;
  const tests = grade.tests.map((test): JourneyGradedTestV1 => {
    const { path, line, column } = test.location;
    const text = textOf(path);
    const endLine = text === undefined ? undefined : testEndLine(text, test.location, test.titlePath.at(-1) ?? "");
    const unread = endLine !== undefined ? undefined : text === undefined ? `${path} is not readable from the graded target` : `the discovered test no longer starts at ${path}:${line}:${column}`;
    // Readable but not where discovery found it: the file changed, and the old declaration line is not evidence.
    const stale = text !== undefined && endLine === undefined;
    const linked = stale ? [] : (weak.get(path) ?? []).filter((entry) => (endLine === undefined ? entry.line === line : entry.line >= line && entry.line <= endLine)).map((entry) => entry.finding);
    linkedCount += linked.length;
    const quality = { ...test.quality, assertions: assertionCell(linked, adapterBySuite.get(test.suiteId) ?? "", unread, stale) };
    if (test.runHealth !== "passing") return { ...test, quality };
    // A passing run carries no runner reason, so the grader's own is the only one this row can hold.
    if (linked.length === 0) return { ...test, status: "passing", reason: null, quality };
    return {
      ...test, status: "weakly-asserted", quality,
      reason: { reasonCode: "weak-assertion-finding", reason: `The test passed, and the test-intent tier reports ${[...new Set(linked.map((finding) => finding.taxonomy))].join("; ")} at this test, so the pass is weak evidence for the journey.`, falsifier: `Resolve the linked finding(s) so detect-static no longer reports them at ${test.location.path}:${test.location.line}, then rerun and regrade.` },
    };
  });
  const testById = new Map(tests.map((test) => [test.id as string, test]));
  const linkedGrade: JourneyGradeV1 = {
    ...grade, tests,
    journeys: grade.journeys.map((journey) => journeyRow(journey, testById)),
    inputs: { ...grade.inputs, testIntent: { state: "consumed", sha256, findings: findings.length, linked: linkedCount } },
  };
  const problems = validateJourneyCoverageV1(linkedGrade);
  if (problems.length > 0) throw new Error(`Linking test-intent findings produced an invalid artifact:\n${problems.join("\n")}`);
  return linkedGrade;
}

export function serializeJourneyGradeV1(grade: JourneyGradeV1): string {
  return `${JSON.stringify(grade, null, 2)}\n`;
}

/**
 * What the journey tier contributes to M8's own verdict. `note` is present exactly when the tier
 * fell short, so a blocked or unrun journey tier can never leave M8 reading as fully run; a tier
 * that reached every verdict, or found no suite to run, adds nothing.
 */
export function journeyTierVerdict(coverage: JourneyCoverageV1): { scope: string; note?: string } {
  if (coverage.state === "not-assessed") {
    return { scope: "journey tier not assessed", note: `journey tier not assessed (${coverage.reasonCode}): ${coverage.reason} [${coverage.provenance}; falsifier: ${coverage.falsifier}]` };
  }
  const count = (subject: JourneyTierV1["examinedUnits"][number]["subject"]): number => coverage.tier.examinedUnits.find((unit) => unit.subject === subject)?.count ?? 0;
  const total = count("tests");
  const scope = coverage.tier.execution === "no-suites"
    ? `journey tier examined ${count("workspaces")} workspace(s) and discovered no end-to-end suite`
    : total === 0
      ? `journey tier examined ${count("workspaces")} workspace(s) and discovered no end-to-end test`
      : `journey tier graded ${total} discovered end-to-end test(s) in ${count("suites")} suite(s), ${count("tests-with-verdict")} with a run verdict`;
  if (coverage.tier.reasons.length === 0) return { scope };
  const [first] = coverage.tier.reasons;
  const more = coverage.tier.reasons.length - 1;
  // With nothing discovered there is no count to give; the reason is what blocked discovery.
  const further = more > 0 ? `; ${more} further reason(s) are listed in the Journey Coverage section` : "";
  if (coverage.tier.execution === "discovery-blocked") {
    return { scope, note: `journey tier blocked at discovery: no end-to-end test was discovered. ${first!.reason} [${first!.reasonCode}; falsifier: ${first!.falsifier}]${further}` };
  }
  const lead = total === 0
    ? `journey tier partial: no end-to-end test was discovered; ${first!.reasonCode} — ${first!.reason}`
    : `journey tier ${coverage.tier.execution === "not-run" ? "not run" : "partial"}: ${total - count("tests-with-verdict")} of ${total} discovered end-to-end test(s) have no run verdict; ${first!.reasonCode} — ${first!.reason}`;
  return { scope, note: `${lead} [falsifier: ${first!.falsifier}]${further}` };
}
